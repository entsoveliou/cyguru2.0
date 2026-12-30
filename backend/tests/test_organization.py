"""Integration tests for organization management endpoints."""
import pytest


# ── My organization ───────────────────────────────────────────────────────────

async def test_get_my_org(org_client, test_org):
    resp = await org_client.get("/api/v1/organization/me")
    assert resp.status_code == 200
    assert resp.json()["slug"] == "test-corp"


async def test_get_my_org_no_org(admin_client):
    # Super admin has no org assigned
    resp = await admin_client.get("/api/v1/organization/me")
    assert resp.status_code == 404


# ── User management within org ────────────────────────────────────────────────

async def test_list_org_users(org_client, test_user):
    resp = await org_client.get("/api/v1/organization/users")
    assert resp.status_code == 200
    emails = [u["email"] for u in resp.json()]
    assert "orgadmin@test.com" in emails


async def test_create_user_in_org(org_client):
    resp = await org_client.post(
        "/api/v1/organization/users",
        json={
            "email": "analyst@test.com",
            "password": "Analyst123!",
            "full_name": "SOC Analyst",
            "role": "ORG_ANALYST",
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["role"] == "ORG_ANALYST"
    assert body["email"] == "analyst@test.com"


async def test_cannot_create_super_admin_via_org(org_client):
    resp = await org_client.post(
        "/api/v1/organization/users",
        json={
            "email": "fakesuperadmin@test.com",
            "password": "Whatever123!",
            "full_name": "Fake",
            "role": "SUPER_ADMIN",
        },
    )
    assert resp.status_code == 403


async def test_update_user_role(org_client):
    # Create a user, then change their role
    create_resp = await org_client.post(
        "/api/v1/organization/users",
        json={
            "email": "updateme@test.com",
            "password": "Password123!",
            "full_name": "Update Me",
            "role": "ORG_VIEWER",
        },
    )
    user_id = create_resp.json()["id"]

    update_resp = await org_client.patch(
        f"/api/v1/organization/users/{user_id}",
        json={"role": "ORG_ANALYST"},
    )
    assert update_resp.status_code == 200
    assert update_resp.json()["role"] == "ORG_ANALYST"


async def test_delete_user_from_org(org_client):
    create_resp = await org_client.post(
        "/api/v1/organization/users",
        json={
            "email": "deleteme@test.com",
            "password": "Password123!",
            "full_name": "Delete Me",
            "role": "ORG_VIEWER",
        },
    )
    user_id = create_resp.json()["id"]

    delete_resp = await org_client.delete(f"/api/v1/organization/users/{user_id}")
    assert delete_resp.status_code == 204


async def test_cannot_delete_self(org_client, test_user):
    resp = await org_client.delete(f"/api/v1/organization/users/{test_user['id']}")
    assert resp.status_code == 400
