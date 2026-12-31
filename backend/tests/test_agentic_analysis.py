"""
Unit tests for agentic_analysis_service — prompt building, report parsing,
tool call extraction, and report normalisation.

These tests run entirely in-process (no LLM, no OpenSearch calls).
"""
import json
import pytest

from app.services.agentic_analysis_service import (
    _build_system_prompt,
    _normalise_report,
    _parse_final_report,
    _parse_tool_call,
    TOOLS,
)


# ── _build_system_prompt ──────────────────────────────────────────────────────

def test_build_prompt_without_template_contains_core_instructions():
    prompt = _build_system_prompt(None)
    assert "CyAI" in prompt
    assert "AVAILABLE TOOLS" in prompt
    assert "FINAL REPORT FORMAT" in prompt
    assert "verdict" in prompt


def test_build_prompt_without_template_lists_all_tools():
    prompt = _build_system_prompt(None)
    for tool in TOOLS:
        assert tool in prompt


def test_build_prompt_with_template_injects_rule_group_name():
    template = {
        "rule_group": "authentication",
        "display_name": "Authentication Failures",
        "threat_description": "Failed SSH authentication attempts.",
        "kill_chain_phase": "credential_access",
        "investigation_questions": json.dumps(["Q1?", "Q2?", "Q3?", "Q4?"]),
        "threat_indicators": json.dumps(["External IP", "Targeting root"]),
        "benign_indicators": json.dumps(["Internal IP", "Known host"]),
        "required_tool_calls": json.dumps(["get_related_alerts"]),
        "threat_types": json.dumps(["brute_force"]),
        "escalation_criteria": "Escalate if any login succeeded.",
    }
    prompt = _build_system_prompt(template)
    assert "AUTHENTICATION FAILURES" in prompt.upper()
    assert "credential_access" in prompt
    assert "Q1?" in prompt
    assert "External IP" in prompt
    assert "Internal IP" in prompt
    assert "Escalate if any login succeeded" in prompt


def test_build_prompt_with_template_injects_all_questions():
    questions = ["Q1 first?", "Q2 second?", "Q3 third?", "Q4 fourth?", "Q5 fifth?"]
    template = {
        "rule_group": "malware",
        "display_name": "Malware Detection",
        "threat_description": "Malware detected.",
        "kill_chain_phase": "execution",
        "investigation_questions": json.dumps(questions),
        "threat_indicators": json.dumps(["Active malware"]),
        "benign_indicators": json.dumps(["Quarantined"]),
        "required_tool_calls": json.dumps([]),
        "threat_types": json.dumps(["ransomware"]),
        "escalation_criteria": "Escalate always.",
    }
    prompt = _build_system_prompt(template)
    for q in questions:
        assert q in prompt


def test_build_prompt_with_no_kill_chain_phase():
    template = {
        "rule_group": "syscheck",
        "display_name": "FIM",
        "threat_description": "File changes.",
        "kill_chain_phase": None,
        "investigation_questions": json.dumps(["Q1?", "Q2?", "Q3?", "Q4?"]),
        "threat_indicators": json.dumps(["System binary changed"]),
        "benign_indicators": json.dumps(["Package manager"]),
        "required_tool_calls": json.dumps([]),
        "threat_types": json.dumps(["file_tampering"]),
        "escalation_criteria": "Escalate if binary changed.",
    }
    # Must not raise
    prompt = _build_system_prompt(template)
    assert "FIM" in prompt.upper() or "SYSCHECK" in prompt.upper() or "FILE" in prompt.upper()


# ── _parse_final_report ───────────────────────────────────────────────────────

def test_parse_report_bare_json_block():
    text = '''
I have gathered sufficient evidence. Here is my verdict:
{"verdict": "threat", "confidence": 85, "threat_type": "brute_force", "kill_chain_phase": "credential_access", "affected_assets": ["192.168.1.5"], "indicators": ["47 failed attempts"], "immediate_actions": ["Block source IP"], "escalate_to_l2": false, "reasoning": "External brute force.", "summary": "Brute force from 1.2.3.4."}
    '''
    result = _parse_final_report(text)
    assert result is not None
    assert result["verdict"] == "threat"
    assert result["confidence"] == 85
    assert result["threat_type"] == "brute_force"


def test_parse_report_in_code_block():
    text = '''
Based on my investigation:
```json
{"verdict": "false_positive", "confidence": 92, "threat_type": "unknown", "kill_chain_phase": "unknown", "affected_assets": [], "indicators": ["Known backup tool"], "immediate_actions": [], "escalate_to_l2": false, "reasoning": "It is a backup.", "summary": "Authorized backup activity."}
```
    '''
    result = _parse_final_report(text)
    assert result is not None
    assert result["verdict"] == "false_positive"
    assert result["confidence"] == 92


def test_parse_report_takes_last_verdict():
    """When multiple JSON blocks are present, the last one with 'verdict' wins."""
    text = '''
Let me reconsider.
{"verdict": "benign", "confidence": 60}
Actually, more evidence changes things:
{"verdict": "threat", "confidence": 88, "threat_type": "credential_dumping", "kill_chain_phase": "credential_access", "affected_assets": [], "indicators": [], "immediate_actions": [], "escalate_to_l2": true, "reasoning": "LSASS accessed.", "summary": "Credential dump."}
    '''
    result = _parse_final_report(text)
    assert result is not None
    assert result["verdict"] == "threat"


def test_parse_report_returns_none_for_no_match():
    text = "I am still investigating. Let me call another tool."
    result = _parse_final_report(text)
    assert result is None


def test_parse_report_returns_none_for_invalid_verdict():
    text = '{"verdict": "unknown_bad_value", "confidence": 70}'
    result = _parse_final_report(text)
    assert result is None


def test_parse_report_handles_multiline_json():
    text = '''
{
  "verdict": "threat",
  "confidence": 78,
  "threat_type": "ransomware",
  "kill_chain_phase": "impact",
  "affected_assets": ["fileserver-01", "user:jdoe"],
  "indicators": ["Mass file rename", "Shadow copies deleted"],
  "immediate_actions": ["Isolate host immediately", "Engage IR team"],
  "escalate_to_l2": true,
  "reasoning": "Ransomware confirmed.",
  "summary": "Active ransomware detected on fileserver-01."
}
    '''
    result = _parse_final_report(text)
    assert result is not None
    assert result["verdict"] == "threat"
    assert result["kill_chain_phase"] == "impact"
    assert len(result["affected_assets"]) == 2
    assert result["escalate_to_l2"] is True


def test_parse_report_benign_verdict():
    text = '{"verdict": "benign", "confidence": 95, "reasoning": "Normal backup."}'
    result = _parse_final_report(text)
    assert result is not None
    assert result["verdict"] == "benign"


# ── _parse_tool_call ──────────────────────────────────────────────────────────

def test_parse_tool_call_get_related_alerts():
    text = 'I need to gather more context. {"tool": "get_related_alerts", "args": {"agent_id": "001", "hours": 2}}'
    result = _parse_tool_call(text)
    assert result is not None
    assert result["tool"] == "get_related_alerts"
    assert result["args"]["agent_id"] == "001"
    assert result["args"]["hours"] == 2


def test_parse_tool_call_query_opensearch():
    text = '{"tool": "query_opensearch", "args": {"index": "wazuh-alerts-4.x-*", "query": {"match_all": {}}, "size": 5}}'
    result = _parse_tool_call(text)
    assert result is not None
    assert result["tool"] == "query_opensearch"


def test_parse_tool_call_get_agent_history():
    text = 'Let me check history. {"tool": "get_agent_history", "args": {"agent_id": "002"}}'
    result = _parse_tool_call(text)
    assert result is not None
    assert result["tool"] == "get_agent_history"


def test_parse_tool_call_get_similar_rule_alerts():
    text = '{"tool": "get_similar_rule_alerts", "args": {"rule_id": "5720", "hours": 24}}'
    result = _parse_tool_call(text)
    assert result is not None
    assert result["tool"] == "get_similar_rule_alerts"


def test_parse_tool_call_returns_none_for_unknown_tool():
    text = '{"tool": "nonexistent_tool", "args": {}}'
    result = _parse_tool_call(text)
    assert result is None


def test_parse_tool_call_returns_none_when_no_tool():
    text = "I am thinking about the alert. It seems suspicious."
    result = _parse_tool_call(text)
    assert result is None


def test_parse_tool_call_prefers_first_occurrence():
    text = (
        '{"tool": "get_related_alerts", "args": {"agent_id": "001", "hours": 1}} '
        '{"tool": "get_agent_history", "args": {"agent_id": "001"}}'
    )
    result = _parse_tool_call(text)
    assert result is not None
    assert result["tool"] == "get_related_alerts"


# ── _normalise_report ─────────────────────────────────────────────────────────

def test_normalise_full_report():
    report = {
        "verdict": "threat",
        "confidence": 87,
        "threat_type": "brute_force",
        "kill_chain_phase": "credential_access",
        "affected_assets": ["192.168.1.5", "user:root"],
        "indicators": ["External IP made 47 attempts"],
        "immediate_actions": ["Block source IP"],
        "escalate_to_l2": False,
        "reasoning": "External brute force.",
        "summary": "Brute force from 1.2.3.4.",
    }
    result = _normalise_report(report, 3)
    assert result["verdict"] == "threat"
    assert result["confidence"] == 87
    assert result["threat_type"] == "brute_force"
    assert result["kill_chain_phase"] == "credential_access"
    assert result["affected_assets"] == ["192.168.1.5", "user:root"]
    assert result["indicators"] == ["External IP made 47 attempts"]
    assert result["immediate_actions"] == ["Block source IP"]
    assert result["escalate_to_l2"] is False
    assert result["reasoning"] == "External brute force."
    assert result["summary"] == "Brute force from 1.2.3.4."
    assert result["method"] == "llm"
    assert result["iterations"] == 3


def test_normalise_minimal_report_fills_defaults():
    report = {"verdict": "benign", "confidence": 80}
    result = _normalise_report(report, 1)
    assert result["verdict"] == "benign"
    assert result["confidence"] == 80
    assert result["threat_type"] == "unknown"
    assert result["kill_chain_phase"] == "unknown"
    assert result["affected_assets"] == []
    assert result["indicators"] == []
    assert result["immediate_actions"] == []
    assert result["escalate_to_l2"] is False
    assert result["reasoning"] == ""
    assert result["method"] == "llm"


def test_normalise_bad_verdict_becomes_threat():
    report = {"verdict": "maybe", "confidence": 50}
    result = _normalise_report(report, 1)
    assert result["verdict"] == "threat"


def test_normalise_string_assets_becomes_list():
    report = {"verdict": "threat", "affected_assets": "192.168.1.1"}
    result = _normalise_report(report, 1)
    assert isinstance(result["affected_assets"], list)
    assert "192.168.1.1" in result["affected_assets"]


def test_normalise_none_assets_becomes_empty_list():
    report = {"verdict": "false_positive", "affected_assets": None}
    result = _normalise_report(report, 2)
    assert result["affected_assets"] == []


def test_normalise_summary_falls_back_to_reasoning():
    report = {"verdict": "threat", "reasoning": "LSASS accessed.", "summary": ""}
    result = _normalise_report(report, 1)
    assert result["summary"] == "LSASS accessed."


def test_normalise_escalate_to_l2_coerced_to_bool():
    report = {"verdict": "threat", "escalate_to_l2": 1}
    result = _normalise_report(report, 1)
    assert result["escalate_to_l2"] is True


def test_normalise_confidence_coerced_to_int():
    report = {"verdict": "threat", "confidence": "75"}
    result = _normalise_report(report, 1)
    assert result["confidence"] == 75
    assert isinstance(result["confidence"], int)


# ── TOOLS registry ────────────────────────────────────────────────────────────

def test_tools_registry_has_expected_tools():
    expected = {"query_opensearch", "get_related_alerts", "get_agent_history", "get_similar_rule_alerts"}
    assert expected == set(TOOLS.keys()), f"Unexpected tools registry: {set(TOOLS.keys())}"


def test_all_tools_are_callable():
    import asyncio
    for name, fn in TOOLS.items():
        assert callable(fn), f"Tool '{name}' is not callable"
        assert asyncio.iscoroutinefunction(fn), f"Tool '{name}' is not async"
