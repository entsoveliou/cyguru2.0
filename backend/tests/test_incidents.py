"""Integration tests for the Incidents & Alerts endpoint."""
import json
import uuid
from datetime import datetime

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.models.db_models import Incident


# ── helpers ───────────────────────────────────────────────────────────────────

async def _seed_incident(
    db,
    org_id=None,
    severity="high",
    status="open",
    rule_id="5720",
    alert_id=None,
    with_l1=False,
):
    kwargs = dict(
        organization_id=org_id,
        title="SSH brute force detected",
        severity=severity,
        status=status,
        rule_id=rule_id,
        rule_description="Multiple SSH authentication failures",
        category="Brute Force",
        agent_id="001",
        agent_name="test-host",
        alert_id=alert_id or str(uuid.uuid4()),
        alert_timestamp=datetime.utcnow(),
        alert_data=json.dumps({"rule": {"id": rule_id}, "data": {"srcip": "192.168.1.100"}}),
        mitre_ids="T1110",
        analysis_steps=json.dumps(["Step 1", "Step 2"]),
        analysis_verdict="threat",
        analysis_confidence=85,
        analysis_reasoning="External source brute-forcing SSH.",
        analysis_method="llm",
        analysis_iterations=3,
    )
    if with_l1:
        kwargs.update(
            l1_threat_type="brute_force",
            l1_kill_chain_phase="credential_access",
            l1_affected_assets=json.dumps(["192.168.1.100", "user:root"]),
            l1_indicators=json.dumps(["47 failed attempts in 2 min", "External source IP"]),
            l1_immediate_actions=json.dumps(["Block 1.2.3.4 at firewall", "Audit successful logins"]),
            l1_escalate_to_l2=False,
            l1_summary="Brute force attack from external IP 1.2.3.4 targeting root.",
        )
    inc = Incident(**kwargs)
    db.add(inc)
    await db.commit()
    await db.refresh(inc)
    return inc


@pytest_asyncio.fixture
async def db_session(setup_db):
    from app.database import AsyncSessionLocal
    async with AsyncSessionLocal() as session:
        yield session


@pytest_asyncio.fixture
async def seeded_incident(db_session):
    inc = await _seed_incident(db_session)
    return inc


@pytest_asyncio.fixture
async def l1_incident(db_session):
    """Incident seeded with all L1 structured report fields."""
    return await _seed_incident(db_session, with_l1=True)


# ── list ──────────────────────────────────────────────────────────────────────

async def test_list_returns_200(admin_client):
    resp = await admin_client.get("/api/v1/incidents")
    assert resp.status_code == 200
    body = resp.json()
    assert "items" in body
    assert "total" in body
    assert "open_counts" in body
    assert set(body["open_counts"]) == {"critical", "high", "medium"}


async def test_list_requires_auth(client):
    resp = await client.get("/api/v1/incidents")
    assert resp.status_code in (401, 403)


async def test_list_includes_open_counts(admin_client, db_session):
    # Seed a critical open incident
    await _seed_incident(db_session, severity="critical", status="open")
    resp = await admin_client.get("/api/v1/incidents")
    assert resp.status_code == 200
    body = resp.json()
    assert body["open_counts"]["critical"] >= 1


async def test_severity_filter(admin_client, db_session):
    await _seed_incident(db_session, severity="medium", rule_id="60115")
    resp = await admin_client.get("/api/v1/incidents?severity=medium")
    assert resp.status_code == 200
    items = resp.json()["items"]
    assert all(i["severity"] == "medium" for i in items)


async def test_status_filter(admin_client, db_session):
    await _seed_incident(db_session, status="investigating")
    resp = await admin_client.get("/api/v1/incidents?status=investigating")
    assert resp.status_code == 200
    items = resp.json()["items"]
    assert all(i["status"] == "investigating" for i in items)


async def test_rule_id_filter(admin_client, db_session):
    await _seed_incident(db_session, rule_id="92026")
    resp = await admin_client.get("/api/v1/incidents?rule_id=92026")
    assert resp.status_code == 200
    items = resp.json()["items"]
    assert all(i["rule_id"] == "92026" for i in items)


# ── get by id ─────────────────────────────────────────────────────────────────

async def test_get_by_id(admin_client, seeded_incident):
    resp = await admin_client.get(f"/api/v1/incidents/{seeded_incident.id}")
    assert resp.status_code == 200
    body = resp.json()
    assert body["id"] == str(seeded_incident.id)
    assert body["severity"] == seeded_incident.severity
    assert isinstance(body["analysis_steps"], list)
    assert isinstance(body["mitre_ids"], list)


async def test_nonexistent_incident_404(admin_client):
    fake_id = str(uuid.uuid4())
    resp = await admin_client.get(f"/api/v1/incidents/{fake_id}")
    assert resp.status_code == 404


# ── create via model ──────────────────────────────────────────────────────────

async def test_create_via_model(db_session):
    inc = await _seed_incident(db_session, severity="critical", rule_id="31168")
    result = await db_session.execute(select(Incident).where(Incident.id == inc.id))
    fetched = result.scalar_one_or_none()
    assert fetched is not None
    assert fetched.rule_id == "31168"
    assert fetched.severity == "critical"


# ── update ────────────────────────────────────────────────────────────────────

async def test_update_status(admin_client, seeded_incident):
    resp = await admin_client.patch(
        f"/api/v1/incidents/{seeded_incident.id}",
        json={"status": "investigating"},
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "investigating"


async def test_invalid_status_400(admin_client, seeded_incident):
    resp = await admin_client.patch(
        f"/api/v1/incidents/{seeded_incident.id}",
        json={"status": "not_a_real_status"},
    )
    assert resp.status_code == 400


async def test_update_notes(admin_client, seeded_incident):
    resp = await admin_client.patch(
        f"/api/v1/incidents/{seeded_incident.id}",
        json={"notes": "Investigated. Source IP blocked at firewall."},
    )
    assert resp.status_code == 200
    assert "Investigated" in resp.json()["notes"]


async def test_resolved_sets_resolved_at(admin_client, seeded_incident):
    resp = await admin_client.patch(
        f"/api/v1/incidents/{seeded_incident.id}",
        json={"status": "resolved"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "resolved"
    assert body["resolved_at"] is not None


# ── deduplication ─────────────────────────────────────────────────────────────

async def test_dedup_same_alert_id(db_session):
    shared_alert_id = f"dedup-test-{uuid.uuid4()}"
    await _seed_incident(db_session, alert_id=shared_alert_id)

    # Second attempt with same alert_id should raise IntegrityError / be blocked
    inc2 = Incident(
        title="Duplicate",
        severity="high",
        status="open",
        rule_id="5720",
        alert_id=shared_alert_id,
    )
    db_session.add(inc2)
    with pytest.raises(Exception):
        await db_session.flush()
    await db_session.rollback()


# ── sync endpoint ─────────────────────────────────────────────────────────────

async def test_sync_requires_auth(client):
    resp = await client.post("/api/v1/incidents/sync")
    assert resp.status_code in (401, 403)


# ── L1 structured report fields ───────────────────────────────────────────────

async def test_l1_fields_present_in_serialized_response(admin_client, l1_incident):
    """GET /incidents/{id} must return all L1 report fields."""
    resp = await admin_client.get(f"/api/v1/incidents/{l1_incident.id}")
    assert resp.status_code == 200
    body = resp.json()
    assert body["l1_threat_type"] == "brute_force"
    assert body["l1_kill_chain_phase"] == "credential_access"
    assert isinstance(body["l1_affected_assets"], list)
    assert "192.168.1.100" in body["l1_affected_assets"]
    assert isinstance(body["l1_indicators"], list)
    assert len(body["l1_indicators"]) == 2
    assert isinstance(body["l1_immediate_actions"], list)
    assert len(body["l1_immediate_actions"]) == 2
    assert body["l1_escalate_to_l2"] is False
    assert "Brute force" in body["l1_summary"]


async def test_l1_fields_in_list_response(admin_client, l1_incident):
    """GET /incidents must include L1 fields in each item."""
    resp = await admin_client.get("/api/v1/incidents")
    assert resp.status_code == 200
    items = resp.json()["items"]
    # Find our L1 incident
    matching = [i for i in items if i["id"] == str(l1_incident.id)]
    assert matching, "L1 incident not found in list response"
    item = matching[0]
    assert item["l1_threat_type"] == "brute_force"
    assert isinstance(item["l1_indicators"], list)
    assert isinstance(item["l1_immediate_actions"], list)


async def test_l1_fields_null_safe_for_legacy_incident(admin_client, seeded_incident):
    """An incident without L1 fields must return null/empty lists — not crash."""
    resp = await admin_client.get(f"/api/v1/incidents/{seeded_incident.id}")
    assert resp.status_code == 200
    body = resp.json()
    # These may be null or empty list — both are acceptable
    assert body["l1_threat_type"] is None or isinstance(body["l1_threat_type"], str)
    assert isinstance(body["l1_affected_assets"], list)
    assert isinstance(body["l1_indicators"], list)
    assert isinstance(body["l1_immediate_actions"], list)
    assert body["l1_escalate_to_l2"] is None or isinstance(body["l1_escalate_to_l2"], bool)


async def test_l1_escalate_to_l2_is_boolean_type(admin_client, l1_incident):
    resp = await admin_client.get(f"/api/v1/incidents/{l1_incident.id}")
    assert resp.status_code == 200
    body = resp.json()
    assert isinstance(body["l1_escalate_to_l2"], bool), \
        f"l1_escalate_to_l2 should be bool, got {type(body['l1_escalate_to_l2'])}"


async def test_l1_affected_assets_is_list_not_string(admin_client, l1_incident):
    resp = await admin_client.get(f"/api/v1/incidents/{l1_incident.id}")
    assert resp.status_code == 200
    body = resp.json()
    assets = body["l1_affected_assets"]
    assert isinstance(assets, list), f"l1_affected_assets should be list, got {type(assets)}"
    for asset in assets:
        assert isinstance(asset, str), f"Each asset should be a string, got {type(asset)}"


async def test_l1_indicators_are_list_of_strings(admin_client, l1_incident):
    resp = await admin_client.get(f"/api/v1/incidents/{l1_incident.id}")
    body = resp.json()
    for ind in body["l1_indicators"]:
        assert isinstance(ind, str)


async def test_l1_immediate_actions_are_list_of_strings(admin_client, l1_incident):
    resp = await admin_client.get(f"/api/v1/incidents/{l1_incident.id}")
    body = resp.json()
    for action in body["l1_immediate_actions"]:
        assert isinstance(action, str)


async def test_l1_incident_with_escalate_true(db_session, admin_client):
    """Test that l1_escalate_to_l2=True is correctly stored and returned."""
    inc = Incident(
        title="Ransomware detected",
        severity="critical",
        status="open",
        rule_id="87105",
        alert_id=str(uuid.uuid4()),
        analysis_verdict="threat",
        analysis_method="llm",
        l1_threat_type="ransomware",
        l1_kill_chain_phase="impact",
        l1_affected_assets=json.dumps(["fileserver-01"]),
        l1_indicators=json.dumps(["Mass file rename", "Shadow copies deleted"]),
        l1_immediate_actions=json.dumps(["Isolate host NOW", "Engage IR"]),
        l1_escalate_to_l2=True,
        l1_summary="Active ransomware on fileserver-01.",
    )
    db_session.add(inc)
    await db_session.commit()
    await db_session.refresh(inc)

    resp = await admin_client.get(f"/api/v1/incidents/{inc.id}")
    assert resp.status_code == 200
    body = resp.json()
    assert body["l1_escalate_to_l2"] is True
    assert body["l1_threat_type"] == "ransomware"
    assert body["l1_kill_chain_phase"] == "impact"
    assert "Isolate host NOW" in body["l1_immediate_actions"]


async def test_l1_incident_stored_and_retrieved_roundtrip(db_session, admin_client):
    """Full roundtrip: seed L1 data → retrieve via API → verify every field."""
    assets = ["10.0.0.5", "user:john.doe", "fileserver-prod"]
    indicators = ["Credential dump from LSASS", "Pass-the-hash attempt to DC"]
    actions = ["Isolate endpoint", "Rotate all domain credentials", "Review DC event logs"]
    summary = "LSASS credential dump detected on endpoint. PtH movement to DC observed."

    inc = Incident(
        title="LSASS credential dump",
        severity="critical",
        status="open",
        rule_id="61143",
        alert_id=str(uuid.uuid4()),
        analysis_verdict="threat",
        analysis_confidence=94,
        analysis_method="llm",
        analysis_iterations=5,
        l1_threat_type="credential_dumping",
        l1_kill_chain_phase="credential_access",
        l1_affected_assets=json.dumps(assets),
        l1_indicators=json.dumps(indicators),
        l1_immediate_actions=json.dumps(actions),
        l1_escalate_to_l2=True,
        l1_summary=summary,
    )
    db_session.add(inc)
    await db_session.commit()
    await db_session.refresh(inc)

    resp = await admin_client.get(f"/api/v1/incidents/{inc.id}")
    assert resp.status_code == 200
    body = resp.json()

    assert body["l1_threat_type"] == "credential_dumping"
    assert body["l1_kill_chain_phase"] == "credential_access"
    assert set(body["l1_affected_assets"]) == set(assets)
    assert set(body["l1_indicators"]) == set(indicators)
    assert set(body["l1_immediate_actions"]) == set(actions)
    assert body["l1_escalate_to_l2"] is True
    assert body["l1_summary"] == summary
    assert body["analysis_confidence"] == 94
    assert body["analysis_iterations"] == 5


async def test_sync_no_manager_returns_400(admin_client, client):
    # Create a fresh org with no manager — isolated from test_org which may
    # get a wazuh_manager_id patched onto it by test_agents.py during the session.
    from httpx import AsyncClient, ASGITransport
    from app.main import app

    org_resp = await admin_client.post(
        "/api/v1/admin/organizations",
        json={"name": "No Manager Org", "slug": "no-manager-org-incidents"},
    )
    assert org_resp.status_code == 201
    org = org_resp.json()

    user_resp = await admin_client.post(
        "/api/v1/admin/users",
        json={
            "email": "nomanager_incidents@test.com",
            "password": "NoManager123!",
            "full_name": "No Manager User",
            "role": "ORG_ADMIN",
            "organization_id": org["id"],
        },
    )
    assert user_resp.status_code == 201

    login = await client.post(
        "/api/v1/auth/login",
        json={"email": "nomanager_incidents@test.com", "password": "NoManager123!"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
        headers={"Authorization": f"Bearer {token}"},
    ) as fresh_client:
        resp = await fresh_client.post("/api/v1/incidents/sync")
        assert resp.status_code == 400
