"""
Incident service — queries OpenSearch for alerts matching the 148 important rules,
runs agentic LLM analysis on each, and creates Incident records.

LLM up   → agentic multi-turn analysis → verdict (threat / false_positive / benign)
           only "threat" verdicts become open incidents; FP/benign stored as false_positive
LLM down → static fallback, all matched alerts become open incidents immediately
"""
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

import httpx
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from sqlalchemy import select as sa_select

from app.models.db_models import Incident, WazuhManager
from app.models.knowledge_models import RulePlaybook, InvestigationTemplate
from app.knowledge_database import KnowledgeSessionLocal
from app.services.important_rules import IMPORTANT_RULES, IMPORTANT_RULE_IDS
from app.services.agentic_analysis_service import analyze_alert
from app.services.opensearch_service import _auth
from app.services import triage_service
from app.services import cloud_client

logger = logging.getLogger(__name__)

VALID_STATUSES = {"open", "investigating", "resolved", "false_positive"}


async def sync_incidents_for_manager(
    manager: WazuhManager,
    db: AsyncSession,
    lookback_hours: Optional[float] = None,   # None = all time (no lower bound)
    organization_id=None,
) -> dict:
    """
    Pull alerts from OpenSearch, run agentic analysis, create Incident rows.

    lookback_hours: float hours to look back, or None for all available history.
    Returns {"created": N, "false_positives": N, "skipped": N, "errors": N}.
    """
    base_url, auth = _auth(manager)

    time_filter: list[dict] = []
    if lookback_hours is not None:
        since = datetime.now(timezone.utc) - timedelta(hours=float(lookback_hours))
        time_filter = [{"range": {"@timestamp": {"gte": since.strftime("%Y-%m-%dT%H:%M:%SZ")}}}]

    body = {
        "size": 500,
        "query": {
            "bool": {
                "must": [
                    {"terms": {"rule.id": list(IMPORTANT_RULE_IDS)}},
                    *time_filter,
                ]
            }
        },
        "sort": [{"@timestamp": {"order": "asc"}}],
    }

    try:
        async with httpx.AsyncClient(verify=False, timeout=20.0) as client:
            r = await client.post(
                f"{base_url}/wazuh-alerts-4.x-*/_search",
                json=body,
                auth=auth,
            )
            if r.status_code == 404:
                return {"created": 0, "false_positives": 0, "skipped": 0, "errors": 0}
            r.raise_for_status()
            hits = r.json()["hits"]["hits"]
    except Exception as exc:
        logger.warning("OpenSearch query failed during incident sync: %s", exc)
        return {"created": 0, "false_positives": 0, "skipped": 0, "errors": 1}

    # Pre-extract creds once — avoids SQLAlchemy lazy-load inside async tool coroutines
    manager_creds = _auth(manager)

    # Load playbooks — cloud API first, local knowledge DB as fallback
    playbooks: dict[str, dict] = {}
    try:
        cloud_pbs = await cloud_client.batch_playbooks(list(IMPORTANT_RULE_IDS))
        if cloud_pbs:
            playbooks = cloud_pbs
            logger.debug("Loaded %d playbooks from cloud API", len(playbooks))
    except Exception as exc:
        logger.debug("Cloud playbook fetch failed: %s", exc)

    if not playbooks:
        logger.debug("Falling back to local knowledge DB for playbooks")
        async with KnowledgeSessionLocal() as kdb:
            pb_rows = (await kdb.execute(sa_select(RulePlaybook))).scalars().all()
        playbooks = {
            p.rule_id: {"steps": p.steps, "mitre_ids": p.mitre_ids}
            for p in pb_rows
        }

    triage_configs = await triage_service.load_triage_configs()

    # Load investigation templates — cloud first, local DB fallback
    from app.services.cloud_client import get_all_investigation_templates
    investigation_templates: dict[str, dict] = await get_all_investigation_templates()
    if not investigation_templates:
        async with KnowledgeSessionLocal() as kdb:
            tmpl_rows = (await kdb.execute(sa_select(InvestigationTemplate))).scalars().all()
            for tmpl in tmpl_rows:
                investigation_templates[tmpl.rule_group] = {
                    "rule_group":               tmpl.rule_group,
                    "display_name":             tmpl.display_name,
                    "threat_description":       tmpl.threat_description,
                    "kill_chain_phase":         tmpl.kill_chain_phase,
                    "investigation_questions":  tmpl.investigation_questions,
                    "threat_indicators":        tmpl.threat_indicators,
                    "benign_indicators":        tmpl.benign_indicators,
                    "required_tool_calls":      tmpl.required_tool_calls,
                    "threat_types":             tmpl.threat_types,
                    "escalation_criteria":      tmpl.escalation_criteria,
                }

    created = skipped = errors = false_positives = 0

    for hit in hits:
        alert_id = hit["_id"]
        src = hit.get("_source", {})

        # Dedup check
        existing = await db.execute(
            select(Incident).where(Incident.alert_id == alert_id)
        )
        if existing.scalar_one_or_none():
            skipped += 1
            continue

        rule = src.get("rule", {})
        rule_id = str(rule.get("id", ""))
        meta = IMPORTANT_RULES.get(rule_id)
        if not meta:
            skipped += 1
            continue

        agent = src.get("agent", {})
        agent_id = agent.get("id")
        agent_name = agent.get("name")

        org_id = organization_id

        ts_str = src.get("@timestamp")
        alert_timestamp = None
        if ts_str:
            try:
                alert_timestamp = datetime.fromisoformat(ts_str.replace("Z", "+00:00")).replace(tzinfo=None)
            except ValueError:
                pass

        alert_data_obj = {
            "rule": rule,
            "data": src.get("data", {}),
            "agent": agent,
            "manager": src.get("manager", {}),
            "location": src.get("location"),
            "full_log": src.get("full_log"),
            "syscheck": src.get("syscheck"),
            "timestamp": ts_str,
        }

        # Steps from cloud/local knowledge; fall back to hardcoded if not seeded yet
        playbook = playbooks.get(rule_id)
        if playbook:
            raw_steps = playbook.get("steps") or playbook.get("analysis_steps")
            steps_json = raw_steps if isinstance(raw_steps, str) else json.dumps(raw_steps or [])
            mitre_ids = playbook.get("mitre_ids")
        else:
            mitre_ids = ",".join(meta["mitre"]) if meta["mitre"] else None
            steps_json = json.dumps(meta["analysis_steps"])

        rule_config = triage_configs.get(rule_id)
        severity = meta["severity"]

        # Pick the investigation template that best matches this alert's rule groups
        alert_rule_groups = rule.get("groups", [])
        matched_template: dict | None = None
        for grp in alert_rule_groups:
            if grp in investigation_templates:
                matched_template = investigation_templates[grp]
                break

        # ── 1. Pre-LLM deterministic check ───────────────────────────────────
        pre_verdict = triage_service.pre_llm_check(rule_config, src)

        if pre_verdict is not None:
            # Hard rule fired — no LLM needed
            verdict = pre_verdict
            escalation_note = rule_config.escalation_note if rule_config else None
            reasoning = (
                f"Hard triage rule: {escalation_note}"
                if escalation_note
                else f"Hard triage rule matched for rule {rule_id}."
            )
            final_result = {
                "verdict": verdict,
                "confidence": 99,
                "reasoning": reasoning,
                "iterations": 0,
                "method": "triage",
                "threat_type": None,
                "kill_chain_phase": matched_template.get("kill_chain_phase") if matched_template else None,
                "affected_assets": [],
                "indicators": [],
                "immediate_actions": [],
                "escalate_to_l2": False,
                "summary": reasoning,
            }
        else:
            # ── 2. Agentic LLM analysis ──────────────────────────────────────
            llm_result = await analyze_alert(src, manager_creds, investigation_template=matched_template)

            if llm_result is not None:
                # Apply post-LLM guards (confidence / iteration thresholds)
                guarded = triage_service.post_llm_guard(rule_config, llm_result, severity)
                guarded["method"] = "llm"
                final_result = guarded
            else:
                # LLM unavailable — static fallback
                final_result = {
                    "verdict": "threat",
                    "confidence": None,
                    "reasoning": "LLM unavailable — static rule match escalation.",
                    "iterations": None,
                    "method": "static",
                    "threat_type": None,
                    "kill_chain_phase": matched_template.get("kill_chain_phase") if matched_template else None,
                    "affected_assets": [],
                    "indicators": [],
                    "immediate_actions": ["Manually review this alert."],
                    "escalate_to_l2": True,
                    "summary": "LLM unavailable. Static rule match — manual review required.",
                }

        verdict = final_result["verdict"]
        incident_status = "open" if verdict == "threat" else "false_positive"
        if verdict in ("false_positive", "benign"):
            false_positives += 1

        try:
            l1_assets = final_result.get("affected_assets", [])
            l1_indicators = final_result.get("indicators", [])
            l1_actions = final_result.get("immediate_actions", [])

            incident = Incident(
                organization_id=org_id,
                title=meta["description"],
                severity=severity,
                status=incident_status,
                rule_id=rule_id,
                rule_description=rule.get("description") or meta["description"],
                category=meta["category"],
                agent_id=agent_id,
                agent_name=agent_name,
                alert_id=alert_id,
                alert_timestamp=alert_timestamp,
                alert_data=json.dumps(alert_data_obj),
                mitre_ids=mitre_ids,
                analysis_steps=steps_json,
                analysis_verdict=verdict,
                analysis_confidence=final_result.get("confidence"),
                analysis_reasoning=final_result.get("reasoning"),
                analysis_method=final_result.get("method"),
                analysis_iterations=final_result.get("iterations"),
                # Structured L1 report
                l1_threat_type=final_result.get("threat_type"),
                l1_kill_chain_phase=final_result.get("kill_chain_phase"),
                l1_affected_assets=json.dumps(l1_assets) if l1_assets else None,
                l1_indicators=json.dumps(l1_indicators) if l1_indicators else None,
                l1_immediate_actions=json.dumps(l1_actions) if l1_actions else None,
                l1_escalate_to_l2=final_result.get("escalate_to_l2", False),
                l1_summary=final_result.get("summary"),
            )
            db.add(incident)
            await db.flush()
            if verdict == "threat":
                created += 1
        except Exception as exc:
            logger.warning("Failed to save incident %s: %s", alert_id, exc)
            await db.rollback()
            errors += 1

    await db.commit()
    return {
        "created": created,
        "false_positives": false_positives,
        "skipped": skipped,
        "errors": errors,
    }
