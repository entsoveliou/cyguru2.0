"""Integration tests for alert blacklist and analysis endpoints."""
import pytest
from datetime import datetime, timedelta


# ── Blacklist ─────────────────────────────────────────────────────────────────

async def test_list_blacklist_empty(org_client):
    resp = await org_client.get("/api/v1/alerts/blacklist")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


async def test_add_to_blacklist(org_client):
    resp = await org_client.post(
        "/api/v1/alerts/blacklist",
        json={"rule_id": "5503", "reason": "Known false positive in this environment"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["rule_id"] == "5503"
    assert body["reason"] == "Known false positive in this environment"


async def test_blacklist_duplicate_rejected(org_client):
    # First add
    await org_client.post(
        "/api/v1/alerts/blacklist",
        json={"rule_id": "5504"},
    )
    # Second add of same rule
    resp = await org_client.post(
        "/api/v1/alerts/blacklist",
        json={"rule_id": "5504"},
    )
    assert resp.status_code == 409


async def test_blacklist_with_expiry(org_client):
    expires = (datetime.utcnow() + timedelta(days=7)).isoformat()
    resp = await org_client.post(
        "/api/v1/alerts/blacklist",
        json={"rule_id": "5505", "reason": "Temp", "expires_at": expires},
    )
    assert resp.status_code == 200
    assert resp.json()["expires_at"] is not None


async def test_blacklist_appears_in_list(org_client):
    await org_client.post("/api/v1/alerts/blacklist", json={"rule_id": "5506"})
    resp = await org_client.get("/api/v1/alerts/blacklist")
    rule_ids = [b["rule_id"] for b in resp.json()]
    assert "5506" in rule_ids


async def test_remove_from_blacklist(org_client):
    await org_client.post("/api/v1/alerts/blacklist", json={"rule_id": "5507"})
    resp = await org_client.delete("/api/v1/alerts/blacklist/5507")
    assert resp.status_code == 204

    # Should no longer appear
    list_resp = await org_client.get("/api/v1/alerts/blacklist")
    rule_ids = [b["rule_id"] for b in list_resp.json()]
    assert "5507" not in rule_ids


async def test_viewer_cannot_add_to_blacklist(client):
    viewer_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "viewer@test.com", "password": "Viewer123!"},
    )
    if viewer_resp.status_code != 200:
        pytest.skip("viewer@test.com not in this session")
    token = viewer_resp.json()["access_token"]

    from httpx import AsyncClient, ASGITransport
    from app.main import app
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
        headers={"Authorization": f"Bearer {token}"},
    ) as vc:
        resp = await vc.post("/api/v1/alerts/blacklist", json={"rule_id": "9999"})
    assert resp.status_code == 403


# ── Alert analysis ────────────────────────────────────────────────────────────

async def test_analysis_unknown_rule_excel_only(org_client):
    # In EXCEL_ONLY mode with no data loaded, unknown rules return null
    resp = await org_client.get("/api/v1/alerts/analysis/99999")
    assert resp.status_code == 200
    assert resp.json() is None


async def test_analysis_known_rule(org_client):
    # Seed a rule directly into the DB, then query it
    from app.database import AsyncSessionLocal
    from app.models.db_models import AlertAnalysis
    from sqlalchemy import select

    async with AsyncSessionLocal() as db:
        # Check if already exists
        result = await db.execute(
            select(AlertAnalysis).where(AlertAnalysis.rule_id == "5501")
        )
        if not result.scalar_one_or_none():
            rule = AlertAnalysis(
                rule_id="5501",
                description="SSH login attempt detected",
                recommended_actions="Review SSH logs and check for brute force",
                severity_label="medium",
            )
            db.add(rule)
            await db.commit()

    resp = await org_client.get("/api/v1/alerts/analysis/5501")
    assert resp.status_code == 200
    body = resp.json()
    assert body["rule_id"] == "5501"
    assert body["description"] == "SSH login attempt detected"
    assert body["severity_label"] == "medium"
