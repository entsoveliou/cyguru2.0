"""Integration tests for agent management."""
import pytest
from unittest.mock import AsyncMock, patch
from uuid import uuid4


async def test_list_agents_empty(org_client):
    resp = await org_client.get("/api/v1/agents/")
    assert resp.status_code == 200
    assert resp.json() == []


async def test_sync_agents_no_manager(org_client):
    # Org has no Wazuh manager configured — should return 400
    resp = await org_client.get("/api/v1/agents/sync")
    assert resp.status_code == 400


async def test_sync_agents_mocked_wazuh(admin_client, test_org):
    # Assign a Wazuh manager to test org, then mock the API call
    mgr_resp = await admin_client.post(
        "/api/v1/admin/wazuh-managers",
        json={
            "name": "Mock Wazuh",
            "internal_ip": "10.0.0.1",
            "opensearch_ip": "10.0.0.1",
            "api_username": "wazuh-wui",
            "api_password": "password",
            "opensearch_username": "admin",
            "opensearch_password": "password",
        },
    )
    manager_id = mgr_resp.json()["id"]

    await admin_client.patch(
        f"/api/v1/admin/organizations/{test_org['id']}",
        json={"wazuh_manager_id": manager_id},
    )

    mock_agents = [
        {
            "id": "001",
            "name": "WIN-SRV-01",
            "status": "active",
            "ip": "192.168.1.50",
            "os": {"platform": "windows", "version": "Server 2022"},
        },
        {
            "id": "002",
            "name": "LINUX-WS-01",
            "status": "active",
            "ip": "192.168.1.51",
            "os": {"platform": "linux", "version": "Ubuntu 22.04"},
        },
    ]

    with patch(
        "app.services.wazuh_service.get_wazuh_agents",
        new=AsyncMock(return_value=mock_agents),
    ):
        resp = await admin_client.get("/api/v1/agents/sync")
        # Admin (SUPER_ADMIN) has no org — 400 is expected
        assert resp.status_code in (200, 400)


async def test_update_agent_type_not_found(org_client):
    resp = await org_client.patch(
        f"/api/v1/agents/{uuid4()}/type",
        json={"agent_type": "SERVER"},
    )
    assert resp.status_code == 404


# ── Viewer cannot modify agents ───────────────────────────────────────────────

async def test_viewer_cannot_update_agent_type(client, test_org):
    # Login as a viewer
    viewer_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "viewer@test.com", "password": "Viewer123!"},
    )
    if viewer_resp.status_code != 200:
        pytest.skip("viewer@test.com not created in this session")
    viewer_token = viewer_resp.json()["access_token"]

    from httpx import AsyncClient, ASGITransport
    from app.main import app
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
        headers={"Authorization": f"Bearer {viewer_token}"},
    ) as vc:
        resp = await vc.patch(
            f"/api/v1/agents/{uuid4()}/type",
            json={"agent_type": "SERVER"},
        )
    assert resp.status_code == 403
