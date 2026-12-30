"""
Triage service — applies per-rule deterministic logic before the LLM is called.

Decision order for each alert:
  1. Load RuleTriageConfig for this rule_id from DB (cached per sync run)
  2. If bypass_llm=True  → return override_verdict immediately, no LLM
  3. Evaluate conditions (external_ip_is_threat, target_privileged_user_is_threat)
     → if matched, return 'threat' immediately, no LLM
  4. Call LLM
  5. Guard: if LLM returns FP/benign with confidence < min_fp_confidence
     OR iterations < min_iterations for a high/critical rule → override to 'threat'
"""
import ipaddress
import json
import logging
from dataclasses import dataclass
from typing import Optional

from sqlalchemy import select

from app.knowledge_database import KnowledgeSessionLocal
from app.models.knowledge_models import RuleTriageConfig

logger = logging.getLogger(__name__)

PRIVILEGED_USERS = {"root", "admin", "administrator", "system", "daemon", "nobody"}


@dataclass
class TriageConfigData:
    """Plain-data equivalent of RuleTriageConfig — works with both cloud API and local DB."""
    rule_id: str
    bypass_llm: bool = False
    override_verdict: Optional[str] = None
    min_fp_confidence: int = 85
    min_iterations: int = 1
    conditions: Optional[str] = None
    escalation_note: Optional[str] = None
    priority: Optional[str] = None

    @classmethod
    def from_cloud(cls, d: dict) -> "TriageConfigData":
        return cls(
            rule_id=d["rule_id"],
            bypass_llm=d.get("bypass_llm", False),
            override_verdict=d.get("override_verdict"),
            min_fp_confidence=d.get("min_fp_confidence", 85),
            min_iterations=d.get("min_iterations", 1),
            conditions=d.get("conditions"),
            escalation_note=d.get("escalation_note"),
            priority=d.get("priority"),
        )

# ── RFC-1918 / loopback / link-local ─────────────────────────────────────────
_PRIVATE = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
]


def _is_internal_ip(ip_str: str) -> bool:
    if not ip_str:
        return True
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return any(addr in net for net in _PRIVATE)
    except ValueError:
        return True  # unparseable → treat as internal (conservative)


# ── Cache ─────────────────────────────────────────────────────────────────────

async def load_triage_configs() -> dict[str, TriageConfigData]:
    """
    Load all RuleTriageConfig rows, cloud API first with local DB fallback.
    Returns a dict keyed by rule_id with TriageConfigData objects.
    """
    from app.services import cloud_client
    from app.services.important_rules import IMPORTANT_RULE_IDS

    # Try cloud API first
    try:
        cloud_data = await cloud_client.batch_triage(list(IMPORTANT_RULE_IDS))
        if cloud_data:
            logger.debug("Loaded %d triage configs from cloud API", len(cloud_data))
            return {rid: TriageConfigData.from_cloud(d) for rid, d in cloud_data.items()}
    except Exception as exc:
        logger.debug("Cloud triage fetch failed, falling back to local DB: %s", exc)

    # Fall back to local knowledge DB
    logger.debug("Loading triage configs from local knowledge DB")
    async with KnowledgeSessionLocal() as db:
        result = await db.execute(select(RuleTriageConfig))
        rows = result.scalars().all()
        return {
            r.rule_id: TriageConfigData(
                rule_id=r.rule_id,
                bypass_llm=r.bypass_llm,
                override_verdict=r.override_verdict,
                min_fp_confidence=r.min_fp_confidence,
                min_iterations=r.min_iterations,
                conditions=r.conditions,
                escalation_note=r.escalation_note,
                priority=r.priority,
            )
            for r in rows
        }


# ── Pre-LLM check ─────────────────────────────────────────────────────────────

def pre_llm_check(
    config: Optional[TriageConfigData],
    alert_source: dict,
) -> Optional[str]:
    """
    Returns a verdict string ('threat' | 'false_positive') if the rule can be
    decided without the LLM, or None to proceed to LLM analysis.
    """
    if config is None:
        return None  # no config → let LLM decide

    # Hard bypass
    if config.bypass_llm and config.override_verdict:
        logger.debug(
            "Rule %s: LLM bypassed, verdict=%s", config.rule_id, config.override_verdict
        )
        return config.override_verdict

    # Evaluate field-level conditions
    if config.conditions:
        try:
            conds = json.loads(config.conditions)
        except Exception:
            conds = {}

        data = alert_source.get("data", {})
        srcip = str(data.get("srcip") or data.get("src_ip") or "")
        dstuser = str(
            data.get("dstuser") or data.get("win", {}).get("eventdata", {}).get("targetUserName") or ""
        ).lower()

        if conds.get("external_ip_is_threat") and srcip:
            if not _is_internal_ip(srcip):
                logger.info(
                    "Rule %s: external srcip %s → threat (no LLM)", config.rule_id, srcip
                )
                return "threat"

        if conds.get("target_privileged_user_is_threat"):
            privileged = {
                u.lower()
                for u in conds.get("privileged_users", list(PRIVILEGED_USERS))
            }
            if dstuser and dstuser in privileged:
                logger.info(
                    "Rule %s: target privileged user '%s' → threat (no LLM)",
                    config.rule_id, dstuser,
                )
                return "threat"

    return None  # proceed to LLM


# ── Post-LLM guard ────────────────────────────────────────────────────────────

def post_llm_guard(
    config: Optional[TriageConfigData],
    llm_result: dict,
    severity: str,
) -> dict:
    """
    Applies confidence and iteration guards after LLM returns a result.
    If the LLM verdict is too uncertain or came from too few iterations,
    overrides to 'threat' for high/critical alerts.
    """
    verdict = llm_result.get("verdict", "threat")
    confidence = int(llm_result.get("confidence", 0))
    iterations = int(llm_result.get("iterations", 0))

    if verdict not in ("false_positive", "benign"):
        return llm_result  # threat is always accepted as-is

    min_fp_conf = 85
    min_iters = 1
    if config is not None:
        min_fp_conf = config.min_fp_confidence
        min_iters = config.min_iterations

    # For high/critical: raise the bar even if no specific config
    if severity in ("critical", "high"):
        min_fp_conf = max(min_fp_conf, 85)
        min_iters = max(min_iters, 2)

    if confidence < min_fp_conf:
        logger.info(
            "LLM said %s with confidence %d%% < required %d%% → overriding to threat",
            verdict, confidence, min_fp_conf,
        )
        return {
            **llm_result,
            "verdict": "threat",
            "reasoning": (
                f"LLM verdict '{verdict}' overridden: confidence {confidence}% "
                f"below required {min_fp_conf}% threshold for this rule. "
                f"Original reasoning: {llm_result.get('reasoning', '')}"
            ),
        }

    if iterations < min_iters:
        logger.info(
            "LLM used %d iterations < required %d → overriding FP to threat",
            iterations, min_iters,
        )
        return {
            **llm_result,
            "verdict": "threat",
            "reasoning": (
                f"LLM verdict '{verdict}' overridden: only {iterations} iteration(s) used, "
                f"minimum {min_iters} required for this rule. "
                f"Original reasoning: {llm_result.get('reasoning', '')}"
            ),
        }

    return llm_result
