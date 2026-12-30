"""Integration tests for the Incidents & Alerts endpoint."""
import json
import uuid
from datetime import datetime

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.models.db_models import Incident


# ── helpers ───────────────────────────────────────────────────────────────────

async def _seed_incident(db, org_id=None, severity="high", status="open", rule_id="5720", alert_id=None):
    inc = Incident(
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
    )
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
