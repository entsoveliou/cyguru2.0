"""Verify the API starts up and all subsystems connect."""


async def test_health_endpoint(client):
    resp = await client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["version"] == "2.0.0"


async def test_docs_available(client):
    resp = await client.get("/docs")
    assert resp.status_code == 200


async def test_openapi_schema(client):
    resp = await client.get("/openapi.json")
    assert resp.status_code == 200
    schema = resp.json()
    assert schema["info"]["title"] == "Cyguru API"
    # Verify all our routers are registered
    paths = schema["paths"]
    assert "/api/v1/auth/login" in paths
    assert "/api/v1/admin/organizations" in paths
    assert "/api/v1/agents/" in paths
    assert "/api/v1/alerts/blacklist" in paths
    # Wazuh endpoints
    assert "/api/v1/wazuh/alerts" in paths
    assert "/api/v1/wazuh/alerts/stats" in paths
    assert "/api/v1/wazuh/vulnerabilities" in paths
    assert "/api/v1/wazuh/summary" in paths
    assert "/api/v1/wazuh/agent-info" in paths
    assert "/api/v1/wazuh/mitre" in paths
    # Chat endpoints
    assert "/api/v1/chat/stream" in paths
    assert "/api/v1/chat/status" in paths
    # Email endpoints
    assert "/api/v1/email/status" in paths
    assert "/api/v1/email/test" in paths
    assert "/api/v1/email/inbox" in paths
    # Notifications
    assert "/api/v1/notifications" in paths
    # Redis UI
    assert "/api/v1/redis/info" in paths
    assert "/api/v1/redis/keys" in paths
    assert "/api/v1/redis/flush" in paths
    # Integrations
    assert "/api/v1/integrations" in paths
    assert "/api/v1/integrations/active-smtp" in paths
    # Audit + role-stats
    assert "/api/v1/admin/audit-logs" in paths
    assert "/api/v1/admin/role-stats" in paths
    # Wazuh new endpoints
    assert "/api/v1/wazuh/sca" in paths
    assert "/api/v1/wazuh/threat-intel" in paths
    assert "/api/v1/wazuh/syscollector/{agent_id}/hardware" in paths
    assert "/api/v1/wazuh/syscollector/{agent_id}/packages" in paths
    assert "/api/v1/wazuh/syscollector/{agent_id}/ports" in paths
