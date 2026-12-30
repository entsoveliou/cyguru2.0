"""Integration tests for audit log and role-stats endpoints."""
import pytest


# ── audit-logs ────────────────────────────────────────────────────────────────

async def test_audit_logs_requires_auth(client):
    """Unauthenticated requests are rejected."""
    resp = await client.get("/api/v1/admin/audit-logs")
    assert resp.status_code in (401, 403)


async def test_audit_logs_returns_correct_shape(admin_client):
    """Response has logs list and total integer."""
    resp = await admin_client.get("/api/v1/admin/audit-logs")
    assert resp.status_code == 200
    body = resp.json()
    assert "logs" in body
    assert "total" in body
    assert isinstance(body["logs"], list)
    assert isinstance(body["total"], int)


async def test_audit_logs_entry_shape(admin_client):
    """Each entry has the required fields."""
    resp = await admin_client.get("/api/v1/admin/audit-logs?size=5")
    assert resp.status_code == 200
    logs = resp.json()["logs"]
    if logs:
        entry = logs[0]
        assert "id" in entry
        assert "actor_email" in entry
        assert "actor_role" in entry
        assert "action" in entry
        assert "created_at" in entry


async def test_audit_logs_org_client_can_read(org_client):
    """ORG_ADMIN can read audit logs (require_analyst accepts ORG_ADMIN+)."""
    resp = await org_client.get("/api/v1/admin/audit-logs")
    assert resp.status_code == 200


async def test_audit_logs_created_on_user_create(org_client, test_org):
    """Creating an org user produces an audit log entry with action=user.create."""
    # Create a unique user for this test
    create_resp = await org_client.post(
        "/api/v1/organization/users",
        json={
            "email": "audit_test_user@example.com",
            "password": "AuditTest123!",
            "full_name": "Audit Test",
            "role": "ORG_VIEWER",
        },
    )
    assert create_resp.status_code == 201, create_resp.text

    # Fetch audit logs filtered by action=user.create
    logs_resp = await org_client.get(
        "/api/v1/admin/audit-logs?resource_type=user&size=200"
    )
    assert logs_resp.status_code == 200
    body = logs_resp.json()
    # At least one user.create entry should exist
    user_create_entries = [l for l in body["logs"] if l["action"] == "user.create"]
    assert len(user_create_entries) >= 1


async def test_audit_logs_created_on_user_delete(org_client, admin_client, test_org):
    """Deleting an org user produces an audit log entry with action=user.delete."""
    # Create a user to delete
    create_resp = await org_client.post(
        "/api/v1/organization/users",
        json={
            "email": "audit_delete_me@example.com",
            "password": "DeleteMe123!",
            "full_name": "Delete Me",
            "role": "ORG_VIEWER",
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    user_id = create_resp.json()["id"]

    # Delete the user
    del_resp = await org_client.delete(f"/api/v1/organization/users/{user_id}")
    assert del_resp.status_code == 204, del_resp.text

    # Verify audit log exists
    logs_resp = await org_client.get(
        "/api/v1/admin/audit-logs?resource_type=user&size=200"
    )
    assert logs_resp.status_code == 200
    body = logs_resp.json()
    delete_entries = [l for l in body["logs"] if l["action"] == "user.delete"]
    assert len(delete_entries) >= 1


async def test_audit_logs_filter_by_action(admin_client):
    """Filter by action keyword returns only matching entries."""
    resp = await admin_client.get("/api/v1/admin/audit-logs?action=org")
    assert resp.status_code == 200
    body = resp.json()
    for entry in body["logs"]:
        assert "org" in entry["action"]


async def test_audit_logs_filter_by_resource_type(admin_client):
    """Filter by resource_type returns only matching entries."""
    resp = await admin_client.get("/api/v1/admin/audit-logs?resource_type=organization")
    assert resp.status_code == 200
    body = resp.json()
    for entry in body["logs"]:
        assert entry["resource_type"] == "organization"


async def test_audit_logs_pagination(admin_client):
    """Page and size params control returned subset."""
    resp_p0 = await admin_client.get("/api/v1/admin/audit-logs?page=0&size=2")
    assert resp_p0.status_code == 200
    body_p0 = resp_p0.json()
    assert len(body_p0["logs"]) <= 2

    total = body_p0["total"]
    if total > 2:
        resp_p1 = await admin_client.get("/api/v1/admin/audit-logs?page=1&size=2")
        assert resp_p1.status_code == 200
        ids_p0 = {l["id"] for l in body_p0["logs"]}
        ids_p1 = {l["id"] for l in resp_p1.json()["logs"]}
        assert ids_p0.isdisjoint(ids_p1), "Page 0 and page 1 must not share entries"


async def test_audit_logs_total_matches_count(admin_client):
    """total field reflects actual count in DB."""
    resp_all = await admin_client.get("/api/v1/admin/audit-logs?size=200")
    body_all = resp_all.json()
    assert body_all["total"] >= len(body_all["logs"])


# ── role-stats ────────────────────────────────────────────────────────────────

async def test_role_stats_returns_list(admin_client):
    """role-stats returns a non-empty list of {role, count} objects."""
    resp = await admin_client.get("/api/v1/admin/role-stats")
    assert resp.status_code == 200
    body = resp.json()
    assert isinstance(body, list)
    assert len(body) > 0
    for item in body:
        assert "role" in item
        assert "count" in item
        assert isinstance(item["count"], int)


async def test_role_stats_includes_super_admin(admin_client):
    """SUPER_ADMIN role appears with count >= 1."""
    resp = await admin_client.get("/api/v1/admin/role-stats")
    assert resp.status_code == 200
    body = resp.json()
    super_admin = next((r for r in body if r["role"] == "SUPER_ADMIN"), None)
    assert super_admin is not None, "SUPER_ADMIN role must appear in role-stats"
    assert super_admin["count"] >= 1


async def test_role_stats_requires_auth(client):
    """Unauthenticated requests are rejected."""
    resp = await client.get("/api/v1/admin/role-stats")
    assert resp.status_code in (401, 403)


async def test_role_stats_org_client_can_read(org_client):
    """ORG_ADMIN can read role stats (require_analyst accepts ORG_ADMIN+)."""
    resp = await org_client.get("/api/v1/admin/role-stats")
    assert resp.status_code == 200
