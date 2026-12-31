"""
Agentic L1 SOC analysis for Wazuh alerts.

The LLM is given the alert, an investigation template specific to the alert's
rule group, and four tools it can call to gather evidence:

  - query_opensearch(index, query, size)       — raw DSL search
  - get_related_alerts(agent_id, hours)        — recent alerts from same agent
  - get_agent_history(agent_id)               — 7-day alert count / rule breakdown
  - get_similar_rule_alerts(rule_id, hours)   — recent alerts for the same rule across all agents

The loop runs until the LLM outputs a structured final verdict block.
If Ollama and Claude are both unavailable the function returns None so the
caller falls back to the static analysis path.
"""
import json
import logging
import re
from datetime import datetime, timedelta, timezone

import httpx

from app.services.opensearch_service import _auth
from app.settings import settings

logger = logging.getLogger(__name__)

MAX_ITERATIONS = 8
OLLAMA_TIMEOUT = 90.0
CLAUDE_TIMEOUT = 60.0
CLAUDE_MODEL = "claude-haiku-4-5-20251001"


# ── LLM backends ─────────────────────────────────────────────────────────────

async def _call_ollama(messages: list[dict]) -> str | None:
    body = {
        "model": settings.ollama_model,
        "messages": messages,
        "stream": False,
    }
    try:
        async with httpx.AsyncClient(timeout=OLLAMA_TIMEOUT) as client:
            r = await client.post(f"{settings.ollama_url}/api/chat", json=body)
            r.raise_for_status()
            return r.json()["message"]["content"]
    except Exception as exc:
        logger.warning("Ollama call failed: %s", exc)
        return None


async def _call_claude(messages: list[dict]) -> str | None:
    api_key = settings.anthropic_api_key
    if not api_key:
        return None
    system_msg = next((m["content"] for m in messages if m["role"] == "system"), "")
    user_messages = [m for m in messages if m["role"] != "system"]
    body = {
        "model": CLAUDE_MODEL,
        "max_tokens": 1024,
        "system": system_msg,
        "messages": user_messages,
    }
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }
    try:
        async with httpx.AsyncClient(timeout=CLAUDE_TIMEOUT) as client:
            r = await client.post("https://api.anthropic.com/v1/messages", headers=headers, json=body)
            r.raise_for_status()
            data = r.json()
            return data["content"][0]["text"]
    except Exception as exc:
        logger.warning("Claude API call failed: %s", exc)
        return None


async def _call_llm(messages: list[dict]) -> str | None:
    """Call Claude if key is set, otherwise fall back to Ollama."""
    if settings.anthropic_api_key:
        result = await _call_claude(messages)
        if result is not None:
            return result
    return await _call_ollama(messages)


async def _llm_available() -> bool:
    if settings.anthropic_api_key:
        return True
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await client.get(f"{settings.ollama_url}/api/tags")
            return r.status_code == 200
    except Exception:
        return False


# ── Tool implementations ──────────────────────────────────────────────────────

async def _tool_query_opensearch(creds: tuple, args: dict) -> str:
    base_url, auth = creds
    index = args.get("index", "wazuh-alerts-4.x-*")
    query = args.get("query", {"match_all": {}})
    size = min(int(args.get("size", 10)), 50)
    body = {"size": size, "query": query, "sort": [{"@timestamp": {"order": "desc"}}]}
    try:
        async with httpx.AsyncClient(verify=False, timeout=20.0) as client:
            r = await client.post(f"{base_url}/{index}/_search", json=body, auth=auth)
            if r.status_code == 404:
                return json.dumps({"hits": [], "total": 0})
            r.raise_for_status()
            data = r.json()
            hits = data["hits"]["hits"]
            total = data["hits"]["total"]["value"]
            # Return lightweight summaries to keep token usage reasonable
            summaries = []
            for h in hits:
                s = h["_source"]
                summaries.append({
                    "timestamp": s.get("@timestamp"),
                    "rule_id": s.get("rule", {}).get("id"),
                    "rule_desc": s.get("rule", {}).get("description"),
                    "rule_level": s.get("rule", {}).get("level"),
                    "agent": s.get("agent", {}).get("name"),
                    "data": s.get("data", {}),
                    "full_log": (s.get("full_log") or "")[:200],
                })
            return json.dumps({"total": total, "hits": summaries}, default=str)
    except Exception as exc:
        return json.dumps({"error": str(exc)})


async def _tool_get_related_alerts(creds: tuple, args: dict) -> str:
    agent_id = str(args.get("agent_id", ""))
    hours = int(args.get("hours", 2))
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    query = {
        "bool": {
            "must": [
                {"term": {"agent.id": agent_id}},
                {"range": {"@timestamp": {"gte": since}}},
            ]
        }
    }
    return await _tool_query_opensearch(creds, {"query": query, "size": 25})


async def _tool_get_agent_history(creds: tuple, args: dict) -> str:
    agent_id = str(args.get("agent_id", ""))
    since = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    base_url, auth = creds
    body = {
        "size": 0,
        "query": {
            "bool": {
                "must": [
                    {"term": {"agent.id": agent_id}},
                    {"range": {"@timestamp": {"gte": since}}},
                ]
            }
        },
        "aggs": {
            "by_rule": {
                "terms": {"field": "rule.id", "size": 20},
                "aggs": {
                    "rule_desc": {"top_hits": {"size": 1, "_source": ["rule.description", "rule.level"]}}
                },
            }
        },
    }
    try:
        async with httpx.AsyncClient(verify=False, timeout=20.0) as client:
            r = await client.post(f"{base_url}/wazuh-alerts-4.x-*/_search", json=body, auth=auth)
            r.raise_for_status()
            data = r.json()
            buckets = data.get("aggregations", {}).get("by_rule", {}).get("buckets", [])
            summary = [
                {
                    "rule_id": b["key"],
                    "count": b["doc_count"],
                    "description": b["rule_desc"]["hits"]["hits"][0]["_source"].get("rule", {}).get("description", ""),
                    "level": b["rule_desc"]["hits"]["hits"][0]["_source"].get("rule", {}).get("level", 0),
                }
                for b in buckets
            ]
            return json.dumps({"agent_id": agent_id, "last_7_days": summary}, default=str)
    except Exception as exc:
        return json.dumps({"error": str(exc)})


async def _tool_get_similar_rule_alerts(creds: tuple, args: dict) -> str:
    """Find recent alerts for the same rule across all agents — useful for detecting sprays."""
    rule_id = str(args.get("rule_id", ""))
    hours = int(args.get("hours", 24))
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    query = {
        "bool": {
            "must": [
                {"term": {"rule.id": rule_id}},
                {"range": {"@timestamp": {"gte": since}}},
            ]
        }
    }
    return await _tool_query_opensearch(creds, {"query": query, "size": 20})


TOOLS = {
    "query_opensearch": _tool_query_opensearch,
    "get_related_alerts": _tool_get_related_alerts,
    "get_agent_history": _tool_get_agent_history,
    "get_similar_rule_alerts": _tool_get_similar_rule_alerts,
}


# ── Prompt building ───────────────────────────────────────────────────────────

def _build_system_prompt(template: dict | None) -> str:
    base = """You are CyAI, an autonomous Level-1 SOC analyst embedded in the Cyguru SIEM platform.

Your job is to investigate a Wazuh security alert, gather evidence using the available tools, and produce a structured L1 analysis report.

AVAILABLE TOOLS — call them by outputting a JSON block:
{"tool": "get_related_alerts", "args": {"agent_id": "001", "hours": 2}}

1. query_opensearch
   args: {"index": "wazuh-alerts-4.x-*", "query": <ES DSL>, "size": 10}
   → Raw OpenSearch query. Use for correlation, pattern detection, C2 lookups.

2. get_related_alerts
   args: {"agent_id": "<id>", "hours": <number>}
   → All alerts from this agent in the last N hours.

3. get_agent_history
   args: {"agent_id": "<id>"}
   → Alert count per rule for this agent over the last 7 days.

4. get_similar_rule_alerts
   args: {"rule_id": "<id>", "hours": <number>}
   → Recent alerts for the same rule across ALL agents — detects sprays and campaigns.

INVESTIGATION PROCESS:
1. Read the alert carefully — understand what happened.
2. Call tools to gather corroborating or disconfirming evidence.
3. Apply the investigation framework below if one is provided.
4. When you have enough evidence, output your FINAL REPORT as a JSON block.

SECURITY BIAS:
- For credential dumping, log clearing, privilege escalation, LOLBin execution, lateral movement, or defense evasion — bias toward "threat" unless you find STRONG evidence of authorized activity.
- For brute force: check if any authentication succeeded; if yes, that changes everything.
- Never close as false_positive with less than 2 tool calls for high/critical severity alerts.
"""

    if template:
        questions = json.loads(template.get("investigation_questions", "[]"))
        threat_indicators = json.loads(template.get("threat_indicators", "[]"))
        benign_indicators = json.loads(template.get("benign_indicators", "[]"))
        threat_types = json.loads(template.get("threat_types", "[]"))

        base += f"""
━━━ INVESTIGATION FRAMEWORK: {template.get("display_name", "").upper()} ━━━

CONTEXT:
{template.get("threat_description", "")}

Typical kill chain phase: {template.get("kill_chain_phase", "unknown")}

REQUIRED QUESTIONS — answer ALL of these before giving your verdict:
{chr(10).join(f"  {i+1}. {q}" for i, q in enumerate(questions))}

THREAT INDICATORS (any of these → lean toward "threat"):
{chr(10).join(f"  • {ind}" for ind in threat_indicators)}

BENIGN INDICATORS (these support "false_positive"):
{chr(10).join(f"  • {ind}" for ind in benign_indicators)}

POSSIBLE THREAT CLASSIFICATIONS: {", ".join(threat_types) if threat_types else "see context"}

ESCALATION CRITERIA:
{template.get("escalation_criteria", "Escalate to L2 if in doubt.")}
"""

    base += """
━━━ FINAL REPORT FORMAT ━━━

When you have gathered sufficient evidence, output ONLY this JSON block as your final message.
Do NOT wrap it in markdown. Output the raw JSON object:

{
  "verdict": "threat" or "false_positive" or "benign",
  "confidence": <0-100>,
  "threat_type": "<classification from the threat_types list, or 'unknown'>",
  "kill_chain_phase": "<phase>",
  "affected_assets": ["<hostname/ip/username>", ...],
  "indicators": ["<specific evidence string>", ...],
  "immediate_actions": ["<concrete action>", ...],
  "escalate_to_l2": <true or false>,
  "reasoning": "<2-4 sentence summary of decisive evidence>",
  "summary": "<1 paragraph structured narrative of what happened, what was found, and recommended response>"
}

IMPORTANT: Output this JSON block ONLY when you are confident. Use tool calls to gather evidence first.
"""
    return base


# ── Parsing ───────────────────────────────────────────────────────────────────

def _parse_final_report(text: str) -> dict | None:
    """Extract the structured final report JSON from LLM output."""
    # Try to find a JSON block containing "verdict"
    # First try: JSON in a code block
    code_block = re.search(r'```(?:json)?\s*(\{.*?"verdict".*?\})\s*```', text, re.DOTALL)
    if code_block:
        try:
            d = json.loads(code_block.group(1))
            if d.get("verdict") in ("threat", "false_positive", "benign"):
                return d
        except Exception:
            pass

    # Second try: bare JSON object anywhere in text
    matches = re.findall(r'\{[^{}]*"verdict"[^{}]*\}', text, re.DOTALL)
    for m in reversed(matches):
        try:
            d = json.loads(m)
            if d.get("verdict") in ("threat", "false_positive", "benign"):
                return d
        except Exception:
            continue

    # Third try: larger nested JSON (arrays inside)
    start = text.find('{"verdict"')
    if start == -1:
        start = text.find('{\n  "verdict"')
    if start == -1:
        start = text.find('{\n    "verdict"')
    if start != -1:
        depth = 0
        for i, ch in enumerate(text[start:], start):
            if ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0:
                    candidate = text[start:i+1]
                    try:
                        d = json.loads(candidate)
                        if d.get("verdict") in ("threat", "false_positive", "benign"):
                            return d
                    except Exception:
                        break

    return None


def _parse_tool_call(text: str) -> dict | None:
    """Extract the first tool call JSON from LLM output (handles nested args dicts)."""
    i = 0
    while i < len(text):
        if text[i] != '{':
            i += 1
            continue
        depth = 0
        start = i
        end = i
        for j in range(i, len(text)):
            if text[j] == '{':
                depth += 1
            elif text[j] == '}':
                depth -= 1
                if depth == 0:
                    end = j
                    break
        candidate = text[start:end + 1]
        try:
            d = json.loads(candidate)
            if d.get("tool") in TOOLS:
                return d
        except Exception:
            pass
        i = end + 1
    return None


# ── Main entry point ─────────────────────────────────────────────────────────

async def analyze_alert(
    alert_source: dict,
    manager_creds: tuple,
    investigation_template: dict | None = None,
) -> dict | None:
    """
    Run agentic L1 analysis on a single alert.

    Returns a structured dict:
      {
        "verdict":           "threat" | "false_positive" | "benign",
        "confidence":        0-100,
        "threat_type":       str,
        "kill_chain_phase":  str,
        "affected_assets":   list[str],
        "indicators":        list[str],
        "immediate_actions": list[str],
        "escalate_to_l2":    bool,
        "reasoning":         str,
        "summary":           str,
        "method":            "llm",
        "iterations":        int,
      }
    or None if no LLM is available.
    """
    if not await _llm_available():
        return None

    # Compact alert summary — avoids flooding the context window
    alert_summary = {
        "rule_id":     alert_source.get("rule", {}).get("id"),
        "rule_level":  alert_source.get("rule", {}).get("level"),
        "rule_desc":   alert_source.get("rule", {}).get("description"),
        "rule_groups": alert_source.get("rule", {}).get("groups", []),
        "agent_id":    alert_source.get("agent", {}).get("id"),
        "agent_name":  alert_source.get("agent", {}).get("name"),
        "agent_ip":    alert_source.get("agent", {}).get("ip"),
        "timestamp":   alert_source.get("@timestamp"),
        "location":    alert_source.get("location"),
        "data":        alert_source.get("data", {}),
        "full_log":    (alert_source.get("full_log") or "")[:600],
        "syscheck":    alert_source.get("syscheck"),
        "mitre":       alert_source.get("rule", {}).get("mitre", {}),
    }

    system_prompt = _build_system_prompt(investigation_template)

    messages = [
        {"role": "system", "content": system_prompt},
        {
            "role": "user",
            "content": (
                "Investigate the following Wazuh alert and produce a structured L1 analysis report.\n\n"
                f"ALERT:\n{json.dumps(alert_summary, indent=2, default=str)}\n\n"
                "Begin your investigation. Use the available tools to gather evidence. "
                "Answer all required questions from the investigation framework before giving your verdict."
            ),
        },
    ]

    iterations = 0
    while iterations < MAX_ITERATIONS:
        iterations += 1
        response_text = await _call_llm(messages)
        if response_text is None:
            return None

        messages.append({"role": "assistant", "content": response_text})
        logger.debug("LLM iter %d: %s", iterations, response_text[:300])

        # Check for final report first
        report = _parse_final_report(response_text)
        if report:
            return _normalise_report(report, iterations)

        # Check for tool call
        tool_call = _parse_tool_call(response_text)
        if tool_call:
            tool_name = tool_call["tool"]
            tool_args = tool_call.get("args", {})
            logger.info("LLM iter %d: calling tool %s %s", iterations, tool_name, tool_args)
            try:
                tool_result = await TOOLS[tool_name](manager_creds, tool_args)
            except Exception as exc:
                tool_result = json.dumps({"error": str(exc)})
            messages.append({
                "role": "user",
                "content": (
                    f"Tool result for {tool_name}:\n{tool_result}\n\n"
                    "Continue your investigation. If you have enough evidence, output your FINAL REPORT JSON now."
                ),
            })
        else:
            # LLM gave narrative but no tool call and no verdict — nudge
            messages.append({
                "role": "user",
                "content": (
                    "Please either call a tool to gather more evidence, "
                    "or output your FINAL REPORT JSON block now. "
                    "Remember to include all required fields: verdict, confidence, threat_type, "
                    "kill_chain_phase, affected_assets, indicators, immediate_actions, "
                    "escalate_to_l2, reasoning, and summary."
                ),
            })

    # Hit max iterations — conservative escalation
    logger.warning("LLM hit MAX_ITERATIONS (%d) without report", MAX_ITERATIONS)
    return {
        "verdict": "threat",
        "confidence": 50,
        "threat_type": "unknown",
        "kill_chain_phase": "unknown",
        "affected_assets": [],
        "indicators": ["Analysis reached iteration limit — conservative escalation."],
        "immediate_actions": ["Manually review this alert.", "Escalate to L2 analyst."],
        "escalate_to_l2": True,
        "reasoning": "Analysis reached iteration limit without a confident verdict. Escalated conservatively.",
        "summary": "Automated analysis did not reach a conclusion within the allowed iterations. Manual review required.",
        "method": "llm",
        "iterations": iterations,
    }


def _normalise_report(report: dict, iterations: int) -> dict:
    """Ensure all expected fields are present with sensible defaults."""
    def _ensure_list(v) -> list:
        if isinstance(v, list):
            return v
        if isinstance(v, str) and v:
            return [v]
        return []

    verdict = report.get("verdict", "threat")
    if verdict not in ("threat", "false_positive", "benign"):
        verdict = "threat"

    return {
        "verdict":           verdict,
        "confidence":        int(report.get("confidence", 70)),
        "threat_type":       str(report.get("threat_type") or "unknown"),
        "kill_chain_phase":  str(report.get("kill_chain_phase") or "unknown"),
        "affected_assets":   _ensure_list(report.get("affected_assets")),
        "indicators":        _ensure_list(report.get("indicators")),
        "immediate_actions": _ensure_list(report.get("immediate_actions")),
        "escalate_to_l2":    bool(report.get("escalate_to_l2", False)),
        "reasoning":         str(report.get("reasoning") or ""),
        "summary":           str(report.get("summary") or report.get("reasoning") or ""),
        "method":            "llm",
        "iterations":        iterations,
    }
