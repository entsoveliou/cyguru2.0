"""Integration tests for the super admin endpoints."""
import pytest


# ── Stats ─────────────────────────────────────────────────────────────────────

async def test_platform_stats(admin_client):
    resp = await admin_client.get("/api/v1/admin/stats")
    assert resp.status_code == 200
    body = resp.json()
    assert "organizations" in body
    assert "users" in body
    assert "agents" in body
    assert isinstance(body["organizations"], int)


async def test_stats_forbidden_for_org_user(org_client):
    resp = await org_client.get("/api/v1/admin/stats")
    assert resp.status_code == 403


# ── Organizations ─────────────────────────────────────────────────────────────

async def test_list_organizations(admin_client, test_org):
    resp = await admin_client.get("/api/v1/admin/organizations")
    assert resp.status_code == 200
    orgs = resp.json()
    assert isinstance(orgs, list)
    slugs = [o["slug"] for o in orgs]
    assert "test-corp" in slugs


async def test_create_organization(admin_client):
    resp = await admin_client.post(
        "/api/v1/admin/organizations",
        json={"name": "New Company", "slug": "new-company"},
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["slug"] == "new-company"
    assert body["is_active"] is True


async def test_create_organization_duplicate_slug(admin_client):
    resp = await admin_client.post(
        "/api/v1/admin/organizations",
        json={"name": "Duplicate", "slug": "test-corp"},
    )
    assert resp.status_code == 409


async def test_create_organization_forbidden_for_non_admin(org_client):
    resp = await org_client.post(
        "/api/v1/admin/organizations",
        json={"name": "Hack", "slug": "hack"},
    )
    assert resp.status_code == 403


# ── Users ─────────────────────────────────────────────────────────────────────

async def test_list_all_users(admin_client, test_user):
    resp = await admin_client.get("/api/v1/admin/users")
    assert resp.status_code == 200
    users = resp.json()
    emails = [u["email"] for u in users]
    assert "admin@cyguru.dev" in emails
    assert "orgadmin@test.com" in emails


async def test_create_user_as_super_admin(admin_client, test_org):
    resp = await admin_client.post(
        "/api/v1/admin/users",
        json={
            "email": "viewer@test.com",
            "password": "Viewer123!",
            "full_name": "Viewer User",
            "role": "ORG_VIEWER",
            "organization_id": test_org["id"],
        },
    )
    assert resp.status_code == 201
    assert resp.json()["role"] == "ORG_VIEWER"


async def test_create_user_duplicate_email(admin_client, test_org):
    resp = await admin_client.post(
        "/api/v1/admin/users",
        json={
            "email": "orgadmin@test.com",
            "password": "Whatever123!",
            "full_name": "Duplicate",
            "role": "ORG_VIEWER",
            "organization_id": test_org["id"],
        },
    )
    assert resp.status_code == 409


# ── Wazuh Managers ────────────────────────────────────────────────────────────

async def test_list_wazuh_managers(admin_client):
    resp = await admin_client.get("/api/v1/admin/wazuh-managers")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


async def test_create_wazuh_manager(admin_client):
    resp = await admin_client.post(
        "/api/v1/admin/wazuh-managers",
        json={
            "name": "Test Wazuh",
            "internal_ip": "192.168.1.100",
            "opensearch_ip": "192.168.1.100",
            "api_username": "wazuh-wui",
            "api_password": "SecretPassword1",
            "opensearch_username": "admin",
            "opensearch_password": "SecretPassword1",
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["name"] == "Test Wazuh"
    assert body["internal_ip"] == "192.168.1.100"
    # Password must NOT appear in the response
    assert "api_password" not in body
    assert "opensearch_password" not in body
