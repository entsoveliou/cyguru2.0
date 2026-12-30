"""Integration tests for the caching service."""
import pytest
import asyncio
from unittest.mock import AsyncMock, patch, MagicMock


INTERNAL_KEY = "test-internal-api-key"
HEADERS = {"X-Internal-Key": INTERNAL_KEY}

# Common mock params for OpenSearch-backed endpoints
MOCK_OS_PARAMS = {
    "opensearch_ip": "localhost",
    "opensearch_port": "9200",
    "opensearch_username": "admin",
    "opensearch_password_encrypted": "",  # decrypt will fail — we mock the client
    "org_id": "test-org-123",
}


# ── Health ───────────────────────────────────────────────────────────────────

async def test_health_redis_connected(client):
    resp = await client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["redis"] == "connected"


# ── Authorization ────────────────────────────────────────────────────────────

async def test_missing_internal_key_rejected(client):
    resp = await client.get(
        "/api/cache/security-events",
        params={**MOCK_OS_PARAMS, "hours": "1"},
    )
    assert resp.status_code == 403


async def test_wrong_internal_key_rejected(client):
    resp = await client.get(
        "/api/cache/security-events",
        params={**MOCK_OS_PARAMS, "hours": "1"},
        headers={"X-Internal-Key": "wrong-key"},
    )
    assert resp.status_code == 403


# ── Redis cache get/set ──────────────────────────────────────────────────────

async def test_cache_set_and_get():
    from app.redis_client import get_cached, set_cached
    await set_cached("test-key", {"value": 42}, ttl=10)
    result = await get_cached("test-key")
    assert result == {"value": 42}


async def test_cache_miss_returns_none():
    from app.redis_client import get_cached
    result = await get_cached("nonexistent-key")
    assert result is None


async def test_cache_ttl_expiry():
    from app.redis_client import set_cached, get_cached
    await set_cached("ttl-key", {"data": "expires"}, ttl=1)
    await asyncio.sleep(1.1)
    result = await get_cached("ttl-key")
    assert result is None


async def test_cache_invalidate():
    from app.redis_client import set_cached, get_cached, invalidate
    await set_cached("del-key", {"keep": False})
    await invalidate("del-key")
    result = await get_cached("del-key")
    assert result is None


# ── Security events endpoint ─────────────────────────────────────────────────

async def test_security_events_cache_miss_then_hit(client):
    mock_response = {
        "hits": {"total": {"value": 100}},
        "aggregations": {
            "by_severity": {"buckets": []},
            "by_hour": {"buckets": []},
            "top_rules": {"buckets": []},
            "top_agents": {"buckets": []},
        },
    }

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.search = AsyncMock(return_value=mock_response)
    mock_client.close = AsyncMock()

    with patch("app.routers.security_events._decrypt", return_value="admin_password"), \
         patch("app.routers.security_events.AsyncOpenSearch", return_value=mock_client):

        # First request — cache miss, hits OpenSearch
        resp1 = await client.get(
            "/api/cache/security-events",
            params={**MOCK_OS_PARAMS, "hours": "24"},
            headers=HEADERS,
        )
        assert resp1.status_code == 200
        body1 = resp1.json()
        assert body1["cached"] is False
        assert body1["total"] == 100

        # Second request — cache hit, OpenSearch NOT called again
        mock_client.search.reset_mock()
        resp2 = await client.get(
            "/api/cache/security-events",
            params={**MOCK_OS_PARAMS, "hours": "24"},
            headers=HEADERS,
        )
        assert resp2.status_code == 200
        body2 = resp2.json()
        assert body2["cached"] is True
        mock_client.search.assert_not_called()


async def test_different_orgs_have_separate_caches(client):
    """Cache keys are org-scoped — different orgs don't share cached data."""
    from app.redis_client import set_cached, get_cached

    await set_cached("security_events:org-A:24h", {"total": 10, "aggregations": {}})
    await set_cached("security_events:org-B:24h", {"total": 99, "aggregations": {}})

    result_a = await get_cached("security_events:org-A:24h")
    result_b = await get_cached("security_events:org-B:24h")

    assert result_a["total"] == 10
    assert result_b["total"] == 99
    assert result_a != result_b
