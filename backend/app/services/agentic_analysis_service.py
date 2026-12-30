"""
Agentic LLM analysis for Wazuh alerts.

The LLM is given the alert and three tools it can call:
  - query_opensearch(index, query_json)  — raw DSL search
  - get_related_alerts(agent_id, hours)  — recent alerts from same agent
  - get_agent_history(agent_id)          — alert count / rule breakdown for agent

The loop continues until the LLM outputs a final verdict block:
  {"verdict": "threat"|"false_positive"|"benign", "confidence": 0-100, "reasoning": "..."}

If Ollama is unreachable the function returns None so the caller falls back to
the static analysis path.
"""
import json
import logging
import re
from datetime import datetime, timedelta, timezone

import httpx

from app.services.opensearch_service import _auth
from app.settings import settings

logger = logging.getLogger(__name__)

MAX_ITERATIONS = 8  # hard cap so we never loop forever
OLLAMA_TIMEOUT = 90.0

SYSTEM_PROMPT = """You are CyAI, an autonomous SOC threat-analysis agent embedded in the Cyguru SIEM platform.

You are given a Wazuh alert. Your job is to decide, through evidence-based investigation, whether this alert represents a REAL THREAT or a FALSE POSITIVE / BENIGN event.

You have three investigation tools available. Call them by outputting a JSON block like:
{"tool": "get_related_alerts", "args": {"agent_id": "001", "hours": 2}}

Available tools:
1. query_opensearch
   args: {"index": "wazuh-alerts-4.x-*", "query": <ES DSL query object>, "size": 10}
   → Returns matching alert documents. Use this to look for lateral movement, correlated events, C2 patterns, etc.

2. get_related_alerts
   args: {"agent_id": "<agent id>", "hours": <number>}
   → Returns all alerts from this agent in the last N hours. Use to understand the broader context.

3. get_agent_history
   args: {"agent_id": "<agent id>"}
   → Returns alert counts by rule for this agent over the last 7 days.

PROCESS:
- Think step by step. First understand what the alert says.
- Call tools to gather evidence. You may call tools multiple times.
- When you have enough evidence, output your FINAL VERDICT as a JSON block:
  {"verdict": "threat", "confidence": 85, "reasoning": "...short explanation..."}
  OR
  {"verdict": "false_positive", "confidence": 90, "reasoning": "..."}
  OR
  {"verdict": "benign", "confidence": 80, "reasoning": "..."}

IMPORTANT:
- If the alert involves credential dumping, log clearing, privilege escalation, LOLBin execution, lateral movement, or defense evasion — bias toward "threat" unless you find strong evidence it is authorized activity.
- Do NOT output a verdict until you have gathered sufficient evidence. Use at least one tool call.
- Keep reasoning concise (2-4 sentences). Focus on the decisive evidence.
"""


async def _call_ollama(messages: list[dict]) -> str | None:
    """Call Ollama chat API (non-streaming). Returns the assistant message text or None on failure."""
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


async def _ollama_available() -> bool:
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
            return json.dumps({"total": total, "hits": [h["_source"] for h in hits]}, default=str)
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
    return await _tool_query_opensearch(creds, {"query": query, "size": 20})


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
                "aggs": {"rule_desc": {"top_hits": {"size": 1, "_source": ["rule.description", "rule.level"]}}},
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


TOOLS = {
    "query_opensearch": _tool_query_opensearch,
    "get_related_alerts": _tool_get_related_alerts,
    "get_agent_history": _tool_get_agent_history,
}


# ── Verdict parsing ───────────────────────────────────────────────────────────

def _parse_verdict(text: str) -> dict | None:
    """Extract the final verdict JSON from LLM output."""
    # Look for {"verdict": ...} block
    matches = re.findall(r'\{[^{}]*"verdict"[^{}]*\}', text, re.DOTALL)
    for m in reversed(matches):  # take the last one
        try:
            d = json.loads(m)
            if d.get("verdict") in ("threat", "false_positive", "benign"):
                return d
        except Exception:
            continue
    return None


def _parse_tool_call(text: str) -> dict | None:
    """Extract the first tool call JSON from LLM output."""
    matches = re.findall(r'\{[^{}]*"tool"[^{}]*\}', text, re.DOTALL)
    for m in matches:
        try:
            d = json.loads(m)
            if d.get("tool") in TOOLS:
                return d
        except Exception:
            continue
    return None


# ── Main entry point ─────────────────────────────────────────────────────────

async def analyze_alert(alert_source: dict, manager_creds: tuple) -> dict | None:
    """
    Run agentic LLM analysis on a single alert.

    Returns:
        {
            "verdict":    "threat" | "false_positive" | "benign",
            "confidence": 0-100,
            "reasoning":  str,
            "method":     "llm",
            "iterations": N,
        }
    or None if LLM is unavailable (caller should use static fallback).
    """
    if not await _ollama_available():
        return None

    alert_summary = {
        "rule_id":      alert_source.get("rule", {}).get("id"),
        "rule_level":   alert_source.get("rule", {}).get("level"),
        "rule_desc":    alert_source.get("rule", {}).get("description"),
        "rule_groups":  alert_source.get("rule", {}).get("groups", []),
        "agent_id":     alert_source.get("agent", {}).get("id"),
        "agent_name":   alert_source.get("agent", {}).get("name"),
        "agent_ip":     alert_source.get("agent", {}).get("ip"),
        "timestamp":    alert_source.get("@timestamp"),
        "location":     alert_source.get("location"),
        "data":         alert_source.get("data", {}),
        "full_log":     alert_source.get("full_log", "")[:500],  # truncate
        "syscheck":     alert_source.get("syscheck"),
        "mitre":        alert_source.get("rule", {}).get("mitre", {}),
    }

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                "Analyze the following Wazuh alert and determine whether it is a real threat.\n\n"
                f"ALERT:\n{json.dumps(alert_summary, indent=2, default=str)}\n\n"
                "Begin your investigation. Use the available tools to gather evidence before giving your verdict."
            ),
        },
    ]

    iterations = 0
    while iterations < MAX_ITERATIONS:
        iterations += 1
        response_text = await _call_ollama(messages)
        if response_text is None:
            return None  # Ollama went down mid-loop

        messages.append({"role": "assistant", "content": response_text})
        logger.debug("LLM iter %d: %s", iterations, response_text[:200])

        # Check for final verdict first
        verdict = _parse_verdict(response_text)
        if verdict:
            return {
                "verdict":    verdict["verdict"],
                "confidence": int(verdict.get("confidence", 70)),
                "reasoning":  verdict.get("reasoning", response_text[:400]),
                "method":     "llm",
                "iterations": iterations,
            }

        # Check for tool call
        tool_call = _parse_tool_call(response_text)
        if tool_call:
            tool_name = tool_call["tool"]
            tool_args = tool_call.get("args", {})
            tool_fn = TOOLS[tool_name]
            logger.info("LLM calling tool %s with args %s", tool_name, tool_args)
            try:
                tool_result = await tool_fn(manager_creds, tool_args)
            except Exception as exc:
                tool_result = json.dumps({"error": str(exc)})
            messages.append({
                "role": "user",
                "content": f"Tool result for {tool_name}:\n{tool_result}\n\nContinue your analysis.",
            })
        else:
            # LLM gave narrative but no tool call and no verdict — nudge it
            messages.append({
                "role": "user",
                "content": (
                    "Please either call a tool to gather more evidence, "
                    "or output your final verdict JSON: "
                    '{"verdict": "threat"|"false_positive"|"benign", "confidence": 0-100, "reasoning": "..."}'
                ),
            })

    # Reached max iterations without a verdict — default to conservative
    logger.warning("LLM analysis hit MAX_ITERATIONS (%d) without verdict", MAX_ITERATIONS)
    return {
        "verdict":    "threat",
        "confidence": 50,
        "reasoning":  "Analysis reached iteration limit. Conservative escalation to analyst.",
        "method":     "llm",
        "iterations": iterations,
    }
