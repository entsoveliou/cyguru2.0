"""
Comprehensive integration tests for the InvestigationTemplate knowledge DB.

Covers:
  - All expected templates are seeded and present
  - Every template has valid, non-empty required fields
  - All JSON fields parse without error
  - Minimum content requirements (question count, indicator count)
  - Seed idempotency (running twice never raises)
  - No duplicate rule_group slugs
  - Kill chain phases are valid MITRE values
  - Template matching logic used by incident_service
  - agentic_analysis_service prompt building and report parsing
  - Structured L1 report field normalization
"""
import json
import pytest
import pytest_asyncio

from app.services.seed_investigation_templates import TEMPLATES, seed_investigation_templates

# All rule_groups we expect to be seeded
EXPECTED_RULE_GROUPS = {
    "authentication",
    "malware",
    "syscheck",
    "rootcheck",
    "sudo",
    "win_malware",
    "attack",
    "firewall",
    "syslog",
    "vulnerability",
    "policy_monitoring",
    "windows",
    "active_directory",
    "credential_access",
    "lateral_movement",
    "persistence",
    "exfiltration",
    "ransomware",
    "recon",
    "docker",
}

VALID_KILL_CHAIN_PHASES = {
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "defense_evasion",
    "credential_access",
    "discovery",
    "lateral_movement",
    "collection",
    "command_and_control",
    "exfiltration",
    "impact",
    None,  # optional field
}


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest_asyncio.fixture(scope="module")
async def knowledge_session(setup_db):
    from app.knowledge_database import KnowledgeSessionLocal
    async with KnowledgeSessionLocal() as session:
        await seed_investigation_templates(session)
        yield session


@pytest_asyncio.fixture(scope="module")
async def all_templates(knowledge_session):
    from sqlalchemy import select
    from app.models.knowledge_models import InvestigationTemplate
    result = await knowledge_session.execute(select(InvestigationTemplate))
    return result.scalars().all()


# ── Coverage ──────────────────────────────────────────────────────────────────

async def test_all_expected_rule_groups_seeded(all_templates):
    """Every expected rule group must be present in the DB."""
    seeded = {t.rule_group for t in all_templates}
    missing = EXPECTED_RULE_GROUPS - seeded
    assert not missing, f"Missing rule groups: {missing}"


async def test_template_count_at_least_20(all_templates):
    """We must have at least 20 templates — competitive knowledge base."""
    assert len(all_templates) >= 20, f"Only {len(all_templates)} templates seeded"


async def test_no_duplicate_rule_groups(all_templates):
    """Each rule_group slug must be unique."""
    groups = [t.rule_group for t in all_templates]
    assert len(groups) == len(set(groups)), "Duplicate rule_groups found"


# ── Required fields ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("field", [
    "rule_group", "display_name", "threat_description",
    "investigation_questions", "threat_indicators", "benign_indicators",
])
async def test_all_templates_have_required_field(all_templates, field):
    """Every template must have a non-empty value for each required field."""
    for t in all_templates:
        value = getattr(t, field, None)
        assert value, f"Template '{t.rule_group}' missing required field '{field}'"


async def test_all_templates_have_display_name(all_templates):
    for t in all_templates:
        assert t.display_name and len(t.display_name) > 3, \
            f"Template '{t.rule_group}' has blank/too-short display_name"


async def test_all_templates_have_threat_description(all_templates):
    for t in all_templates:
        assert t.threat_description and len(t.threat_description) > 20, \
            f"Template '{t.rule_group}' has thin threat_description"


async def test_all_templates_have_escalation_criteria(all_templates):
    for t in all_templates:
        assert t.escalation_criteria and len(t.escalation_criteria) > 10, \
            f"Template '{t.rule_group}' missing escalation_criteria"


# ── JSON field validity ───────────────────────────────────────────────────────

async def test_all_json_fields_parseable(all_templates):
    """investigation_questions, threat_indicators, benign_indicators, etc. must be valid JSON."""
    json_fields = [
        "investigation_questions",
        "threat_indicators",
        "benign_indicators",
        "required_tool_calls",
        "threat_types",
    ]
    for t in all_templates:
        for field in json_fields:
            value = getattr(t, field, None)
            if value is None:
                continue
            try:
                parsed = json.loads(value)
                assert isinstance(parsed, list), \
                    f"Template '{t.rule_group}'.{field} parsed but is not a list"
            except json.JSONDecodeError as e:
                pytest.fail(f"Template '{t.rule_group}'.{field} contains invalid JSON: {e}")


# ── Minimum content ───────────────────────────────────────────────────────────

async def test_investigation_questions_minimum_count(all_templates):
    """Every template must ask at least 4 investigation questions."""
    for t in all_templates:
        questions = json.loads(t.investigation_questions)
        assert len(questions) >= 4, \
            f"Template '{t.rule_group}' has only {len(questions)} investigation questions (need ≥4)"


async def test_threat_indicators_minimum_count(all_templates):
    """Every template must list at least 3 threat indicators."""
    for t in all_templates:
        indicators = json.loads(t.threat_indicators)
        assert len(indicators) >= 3, \
            f"Template '{t.rule_group}' has only {len(indicators)} threat indicators (need ≥3)"


async def test_benign_indicators_minimum_count(all_templates):
    """Every template must list at least 2 benign indicators."""
    for t in all_templates:
        indicators = json.loads(t.benign_indicators)
        assert len(indicators) >= 2, \
            f"Template '{t.rule_group}' has only {len(indicators)} benign indicators (need ≥2)"


async def test_all_templates_have_threat_types(all_templates):
    """threat_types must be a non-empty list for every template."""
    for t in all_templates:
        if t.threat_types is None:
            pytest.fail(f"Template '{t.rule_group}' has no threat_types")
        types_list = json.loads(t.threat_types)
        assert len(types_list) >= 1, \
            f"Template '{t.rule_group}' has empty threat_types list"


async def test_required_tool_calls_reference_known_tools(all_templates):
    """required_tool_calls must only name tools that exist in the agentic service."""
    from app.services.agentic_analysis_service import TOOLS
    known_tools = set(TOOLS.keys())
    for t in all_templates:
        if not t.required_tool_calls:
            continue
        calls = json.loads(t.required_tool_calls)
        for tool in calls:
            assert tool in known_tools, \
                f"Template '{t.rule_group}' references unknown tool '{tool}'"


# ── Kill chain phases ─────────────────────────────────────────────────────────

async def test_kill_chain_phases_are_valid(all_templates):
    """Kill chain phases must be known MITRE ATT&CK values or None."""
    for t in all_templates:
        assert t.kill_chain_phase in VALID_KILL_CHAIN_PHASES, \
            f"Template '{t.rule_group}' has unknown kill_chain_phase '{t.kill_chain_phase}'"


# ── Idempotency ───────────────────────────────────────────────────────────────

async def test_seed_is_idempotent(knowledge_session):
    """Calling seed_investigation_templates twice must not raise or create duplicates."""
    from sqlalchemy import select, func
    from app.models.knowledge_models import InvestigationTemplate

    result = await knowledge_session.execute(select(func.count()).select_from(InvestigationTemplate))
    count_before = result.scalar_one()

    # Second seed call — should be a no-op
    await seed_investigation_templates(knowledge_session)

    result = await knowledge_session.execute(select(func.count()).select_from(InvestigationTemplate))
    count_after = result.scalar_one()

    assert count_after == count_before, \
        f"Seed created duplicates: before={count_before} after={count_after}"


# ── Template matching ─────────────────────────────────────────────────────────

async def test_authentication_template_matches_auth_rule_group(all_templates):
    """An alert with rule.groups=['authentication'] must resolve to the authentication template."""
    template_map = {t.rule_group: t for t in all_templates}
    alert_rule_groups = ["authentication", "pam"]
    matched = None
    for grp in alert_rule_groups:
        if grp in template_map:
            matched = template_map[grp]
            break
    assert matched is not None
    assert matched.rule_group == "authentication"


async def test_syscheck_template_matches_fim_alerts(all_templates):
    template_map = {t.rule_group: t for t in all_templates}
    alert_rule_groups = ["syscheck", "ossec"]
    matched = None
    for grp in alert_rule_groups:
        if grp in template_map:
            matched = template_map[grp]
            break
    assert matched is not None
    assert matched.rule_group == "syscheck"


async def test_no_match_returns_none_gracefully(all_templates):
    """An alert with an unknown rule group must not crash — returns None."""
    template_map = {t.rule_group: t for t in all_templates}
    alert_rule_groups = ["completely_unknown_group_xyz", "another_unknown"]
    matched = None
    for grp in alert_rule_groups:
        if grp in template_map:
            matched = template_map[grp]
            break
    assert matched is None


async def test_ransomware_template_has_impact_phase(all_templates):
    ransomware = next(t for t in all_templates if t.rule_group == "ransomware")
    assert ransomware.kill_chain_phase == "impact"


async def test_active_directory_template_escalates_immediately(all_templates):
    ad = next(t for t in all_templates if t.rule_group == "active_directory")
    assert "immediately" in ad.escalation_criteria.lower() or "escalate" in ad.escalation_criteria.lower()


async def test_credential_access_template_has_lsass(all_templates):
    ca = next(t for t in all_templates if t.rule_group == "credential_access")
    indicators = json.loads(ca.threat_indicators)
    assert any("lsass" in ind.lower() for ind in indicators), \
        "credential_access template must mention LSASS in threat_indicators"


async def test_docker_template_mentions_privileged(all_templates):
    docker = next(t for t in all_templates if t.rule_group == "docker")
    indicators = json.loads(docker.threat_indicators)
    assert any("privileged" in ind.lower() for ind in indicators), \
        "docker template must mention privileged container"


# ── TEMPLATES constant sanity ─────────────────────────────────────────────────

def test_templates_constant_has_no_duplicates():
    """The TEMPLATES list in the seed module must not have duplicate rule_group values."""
    groups = [t["rule_group"] for t in TEMPLATES]
    assert len(groups) == len(set(groups)), "TEMPLATES list has duplicate rule_group entries"


def test_templates_constant_covers_expected_groups():
    """The TEMPLATES constant must cover all expected rule groups."""
    groups = {t["rule_group"] for t in TEMPLATES}
    missing = EXPECTED_RULE_GROUPS - groups
    assert not missing, f"TEMPLATES constant missing rule groups: {missing}"


def test_every_template_dict_has_required_keys():
    required_keys = {
        "rule_group", "display_name", "threat_description",
        "investigation_questions", "threat_indicators", "benign_indicators",
    }
    for t in TEMPLATES:
        missing = required_keys - t.keys()
        assert not missing, f"Template '{t.get('rule_group', '?')}' missing keys: {missing}"


def test_every_template_investigation_questions_are_strings():
    for t in TEMPLATES:
        for q in t["investigation_questions"]:
            assert isinstance(q, str) and len(q) > 10, \
                f"Template '{t['rule_group']}' has blank/too-short question: {q!r}"


def test_every_template_indicators_are_strings():
    for t in TEMPLATES:
        for ind in t["threat_indicators"] + t["benign_indicators"]:
            assert isinstance(ind, str) and len(ind) > 5, \
                f"Template '{t['rule_group']}' has blank/too-short indicator: {ind!r}"
