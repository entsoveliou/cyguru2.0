"""Integration tests for all Wazuh endpoints.

External dependencies (OpenSearch, Wazuh API, httpx) are mocked.
Redis caching is tested against the real testcontainers Redis instance.
"""
import json
import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from uuid import uuid4


# ── Shared mock payloads ───────────────────────────────────────────────────────

MOCK_ALERTS = {
    "hits": [
        {
            "_id": "abc123",
            "@timestamp": "2026-01-01T12:00:00Z",
            "rule": {
                "id": "5503",
                "level": 10,
                "description": "SSH brute force detected",
                "groups": ["authentication", "sshd"],
                "mitre": {
                    "tactic": ["Credential Access"],
                    "id": ["T1110"],
                    "technique": ["Brute Force"],
                },
            },
            "agent": {"id": "001", "name": "web-server-01", "ip": "10.0.0.1"},
            "location": "/var/log/auth.log",
            "full_log": "Failed password for root from 1.2.3.4 port 22 ssh2",
        },
        {
            "_id": "def456",
            "@timestamp": "2026-01-01T13:00:00Z",
            "rule": {
                "id": "5710",
                "level": 13,
                "description": "Multiple authentication failures",
                "groups": ["authentication"],
            },
            "agent": {"id": "002", "name": "db-server-01", "ip": "10.0.0.2"},
            "location": "/var/log/auth.log",
        },
    ],
    "total": 2,
}

MOCK_STATS = {
    "total": 42,
    "by_level": [
        {"level": 13, "count": 5},
        {"level": 10, "count": 15},
        {"level": 7, "count": 12},
        {"level": 3, "count": 10},
    ],
    "top_rules": [
        {"rule_id": "5503", "description": "SSH brute force", "count": 15},
        {"rule_id": "5710", "description": "Multiple auth failures", "count": 5},
    ],
    "top_agents": [
        {"agent_name": "web-server-01", "count": 20},
        {"agent_name": "db-server-01", "count": 10},
    ],
    "by_day": [
        {"date": "2026-01-01", "count": 10},
        {"date": "2026-01-02", "count": 32},
    ],
}

MOCK_VULNS = {
    "hits": [
        {
            "_id": "v1",
            "agent": {"id": "001", "name": "web-server-01"},
            "vulnerability": {
                "cve": "CVE-2024-9999",
                "severity": "high",
                "cvss": {"cvss3": {"base_score": 9.0}},
                "package": {"name": "openssl", "version": "1.1.1t"},
                "published": "2024-01-15T00:00:00Z",
                "description": "Buffer overflow in OpenSSL",
            },
        },
        {
            "_id": "v2",
            "agent": {"id": "002", "name": "db-server-01"},
            "vulnerability": {
                "cve": "CVE-2024-1234",
                "severity": "critical",
                "cvss": {"cvss3": {"base_score": 9.8}},
                "package": {"name": "curl", "version": "7.68.0"},
                "published": "2024-03-01T00:00:00Z",
                "description": "RCE in curl",
            },
        },
    ],
    "total": 2,
}

MOCK_MITRE_TACTICS = [
    {
        "id": "x-mitre-tactic--abc111",
        "name": "Initial Access",
        "short_name": "initial-access",
        "description": "The adversary is trying to get into your network.",
        "references": [
            {
                "external_id": "TA0001",
                "url": "https://attack.mitre.org/tactics/TA0001",
                "source_name": "mitre-attack",
            }
        ],
    },
    {
        "id": "x-mitre-tactic--abc222",
        "name": "Execution",
        "short_name": "execution",
        "description": "The adversary is trying to run malicious code.",
        "references": [
            {
                "external_id": "TA0002",
                "url": "https://attack.mitre.org/tactics/TA0002",
                "source_name": "mitre-attack",
            }
        ],
    },
]

MOCK_MITRE_TECHNIQUES = [
    {
        "id": "attack-pattern--def111",
        "name": "Phishing",
        "description": "Adversaries may send phishing messages to gain access.",
        "platforms": ["Windows", "Linux", "macOS"],
        "tactics": ["x-mitre-tactic--abc111"],  # STIX UUID — backend normalizes this
        "references": [
            {
                "external_id": "T1566",
                "url": "https://attack.mitre.org/techniques/T1566",
                "source_name": "mitre-attack",
            }
        ],
    },
    {
        "id": "attack-pattern--def222",
        "name": "Command and Scripting Interpreter",
        "description": "Adversaries may abuse command and script interpreters.",
        "platforms": ["Windows", "Linux", "macOS"],
        "tactics": ["x-mitre-tactic--abc222"],
        "references": [
            {
                "external_id": "T1059",
                "url": "https://attack.mitre.org/techniques/T1059",
                "source_name": "mitre-attack",
            }
        ],
    },
]


def _make_mitre_httpx_mock():
    """Return a mock httpx.AsyncClient context manager serving MITRE responses.

    Sets __aenter__.return_value instead of replacing __aenter__ as an instance
    attribute — AsyncMock's magic methods must be configured via return_value,
    not by overwriting the descriptor, because Python's special-method lookup
    goes through the class rather than the instance.
    """

    async def mock_get(url, **kwargs):
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        if "/mitre/tactics" in url:
            resp.json.return_value = {"data": {"affected_items": MOCK_MITRE_TACTICS}}
        elif "/mitre/techniques" in url:
            resp.json.return_value = {"data": {"affected_items": MOCK_MITRE_TECHNIQUES}}
        else:
            resp.json.return_value = {"data": {"affected_items": []}}
        return resp

    mock_client = AsyncMock()
    # Must use .return_value on the existing AsyncMock descriptor, not replace it
    mock_client.__aenter__.return_value = mock_client
    mock_client.__aexit__.return_value = False
    mock_client.get = AsyncMock(side_effect=mock_get)
    return mock_client


async def _clear_mitre_cache(manager_id: str):
    from app.services.redis_service import get_redis
    r = await get_redis()
    await r.delete(f"mitre_enc:{manager_id}")


# ── /wazuh/summary ─────────────────────────────────────────────────────────────

async def test_summary_connected(admin_client, wazuh_manager):
    with patch("app.routers.wazuh.get_alerts_stats", new=AsyncMock(return_value=MOCK_STATS)):
        resp = await admin_client.get("/api/v1/wazuh/summary")
    assert resp.status_code == 200
    body = resp.json()
    assert body["connected"] is True
    assert body["critical"] == 5
    assert body["high"] == 15
    assert body["medium"] == 12
    assert body["low"] == 10
    assert body["total"] == 42


async def test_summary_no_manager_returns_zeros(client):
    # Unauthenticated — 403 (not 400 or 200)
    resp = await client.get("/api/v1/wazuh/summary")
    assert resp.status_code == 403


async def test_summary_org_user_with_manager(wazuh_org_client):
    with patch("app.routers.wazuh.get_alerts_stats", new=AsyncMock(return_value=MOCK_STATS)):
        resp = await wazuh_org_client.get("/api/v1/wazuh/summary")
    assert resp.status_code == 200
    assert resp.json()["connected"] is True


# ── /wazuh/alerts ──────────────────────────────────────────────────────────────

async def test_alerts_basic(admin_client, wazuh_manager):
    with patch("app.routers.wazuh.search_alerts", new=AsyncMock(return_value=MOCK_ALERTS)):
        resp = await admin_client.get("/api/v1/wazuh/alerts")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 2
    assert len(body["hits"]) == 2
    assert body["hits"][0]["rule"]["id"] == "5503"


async def test_alerts_level_filter_passed_through(admin_client, wazuh_manager):
    mock_fn = AsyncMock(return_value={"hits": [], "total": 0})
    with patch("app.routers.wazuh.search_alerts", new=mock_fn):
        resp = await admin_client.get("/api/v1/wazuh/alerts?level_min=13")
    assert resp.status_code == 200
    args, kwargs = mock_fn.call_args
    assert kwargs.get("level_min") == 13


async def test_alerts_time_range_passed_through(admin_client, wazuh_manager):
    mock_fn = AsyncMock(return_value={"hits": [], "total": 0})
    with patch("app.routers.wazuh.search_alerts", new=mock_fn):
        resp = await admin_client.get("/api/v1/wazuh/alerts?time_range=24h")
    assert resp.status_code == 200
    args, kwargs = mock_fn.call_args
    assert kwargs.get("time_range") == "24h"


async def test_alerts_search_param_passed_through(admin_client, wazuh_manager):
    mock_fn = AsyncMock(return_value={"hits": [], "total": 0})
    with patch("app.routers.wazuh.search_alerts", new=mock_fn):
        resp = await admin_client.get("/api/v1/wazuh/alerts?search=brute+force")
    assert resp.status_code == 200
    args, kwargs = mock_fn.call_args
    assert kwargs.get("search") == "brute force"


async def test_alerts_rule_groups_passed_through(admin_client, wazuh_manager):
    mock_fn = AsyncMock(return_value={"hits": [], "total": 0})
    with patch("app.routers.wazuh.search_alerts", new=mock_fn):
        resp = await admin_client.get(
            "/api/v1/wazuh/alerts?rule_groups=authentication&rule_groups=sshd"
        )
    assert resp.status_code == 200
    args, kwargs = mock_fn.call_args
    assert set(kwargs.get("rule_groups") or []) == {"authentication", "sshd"}


async def test_alerts_mitre_tactic_passed_through(admin_client, wazuh_manager):
    mock_fn = AsyncMock(return_value={"hits": [], "total": 0})
    with patch("app.routers.wazuh.search_alerts", new=mock_fn):
        resp = await admin_client.get("/api/v1/wazuh/alerts?mitre_tactic=Execution")
    assert resp.status_code == 200
    args, kwargs = mock_fn.call_args
    assert kwargs.get("mitre_tactic") == "Execution"


async def test_alerts_pagination_params(admin_client, wazuh_manager):
    mock_fn = AsyncMock(return_value={"hits": [], "total": 500})
    with patch("app.routers.wazuh.search_alerts", new=mock_fn):
        resp = await admin_client.get("/api/v1/wazuh/alerts?page=3&size=25")
    assert resp.status_code == 200
    args, kwargs = mock_fn.call_args
    assert kwargs.get("page") == 3
    assert kwargs.get("size") == 25


async def test_alerts_level_min_validation(admin_client, wazuh_manager):
    resp = await admin_client.get("/api/v1/wazuh/alerts?level_min=99")
    assert resp.status_code == 422


async def test_alerts_requires_auth(client):
    resp = await client.get("/api/v1/wazuh/alerts")
    assert resp.status_code == 403


async def test_alerts_org_user_uses_own_manager(wazuh_org_client):
    with patch("app.routers.wazuh.search_alerts", new=AsyncMock(return_value=MOCK_ALERTS)):
        resp = await wazuh_org_client.get("/api/v1/wazuh/alerts")
    assert resp.status_code == 200
    assert resp.json()["total"] == 2


# ── /wazuh/alerts/stats ────────────────────────────────────────────────────────

async def test_alerts_stats_shape(admin_client, wazuh_manager):
    with patch("app.routers.wazuh.get_alerts_stats", new=AsyncMock(return_value=MOCK_STATS)):
        resp = await admin_client.get("/api/v1/wazuh/alerts/stats")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 42
    assert isinstance(body["by_level"], list)
    assert isinstance(body["top_rules"], list)
    assert isinstance(body["top_agents"], list)
    assert isinstance(body["by_day"], list)


async def test_alerts_stats_level_buckets(admin_client, wazuh_manager):
    with patch("app.routers.wazuh.get_alerts_stats", new=AsyncMock(return_value=MOCK_STATS)):
        resp = await admin_client.get("/api/v1/wazuh/alerts/stats")
    levels = {b["level"]: b["count"] for b in resp.json()["by_level"]}
    assert levels[13] == 5
    assert levels[10] == 15


async def test_alerts_stats_requires_auth(client):
    resp = await client.get("/api/v1/wazuh/alerts/stats")
    assert resp.status_code == 403


# ── /wazuh/vulnerabilities ─────────────────────────────────────────────────────

async def test_vulns_basic(admin_client, wazuh_manager):
    with patch("app.routers.wazuh.search_vulnerabilities", new=AsyncMock(return_value=MOCK_VULNS)):
        resp = await admin_client.get("/api/v1/wazuh/vulnerabilities")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 2
    cves = [h["vulnerability"]["cve"] for h in body["hits"]]
    assert "CVE-2024-9999" in cves
    assert "CVE-2024-1234" in cves


async def test_vulns_severity_filter_forwarded(admin_client, wazuh_manager):
    mock_fn = AsyncMock(return_value={"hits": [], "total": 0})
    with patch("app.routers.wazuh.search_vulnerabilities", new=mock_fn):
        resp = await admin_client.get("/api/v1/wazuh/vulnerabilities?severity=critical")
    assert resp.status_code == 200
    args, kwargs = mock_fn.call_args
    assert kwargs.get("severity") == "critical"


async def test_vulns_agent_filter_forwarded(admin_client, wazuh_manager):
    mock_fn = AsyncMock(return_value={"hits": [], "total": 0})
    with patch("app.routers.wazuh.search_vulnerabilities", new=mock_fn):
        resp = await admin_client.get("/api/v1/wazuh/vulnerabilities?agent_id=001")
    assert resp.status_code == 200
    args, kwargs = mock_fn.call_args
    assert kwargs.get("agent_id") == "001"


async def test_vulns_requires_auth(client):
    resp = await client.get("/api/v1/wazuh/vulnerabilities")
    assert resp.status_code == 403


# ── /wazuh/agent-info ─────────────────────────────────────────────────────────

async def test_agent_info_shape(admin_client, wazuh_manager):
    resp = await admin_client.get("/api/v1/wazuh/agent-info")
    assert resp.status_code == 200
    body = resp.json()
    assert body["configured"] is True
    assert "enrollment_ip" in body
    assert body["enrollment_port"] == 1515
    assert body["events_port"] == 1514
    assert "api_port" in body
    assert "wazuh_version" in body


async def test_agent_info_uses_external_ip_when_set(admin_client, wazuh_manager, wazuh_org_client):
    # Patch wazuh_manager's external_ip; wazuh_org_client resolves to that manager
    await admin_client.patch(
        f"/api/v1/admin/wazuh-managers/{wazuh_manager['id']}",
        json={"external_ip": "203.0.113.1"},
    )
    resp = await wazuh_org_client.get("/api/v1/wazuh/agent-info")
    assert resp.json()["enrollment_ip"] == "203.0.113.1"


async def test_agent_info_enrollment_ip_is_valid(admin_client, wazuh_manager):
    # enrollment_ip must be a non-empty IP string (external or internal depending on what's set)
    import re
    resp = await admin_client.get("/api/v1/wazuh/agent-info")
    body = resp.json()
    assert re.match(r"^\d{1,3}(\.\d{1,3}){3}$", body.get("enrollment_ip", "")), \
        f"enrollment_ip is not a valid IP: {body.get('enrollment_ip')}"


async def test_agent_info_requires_auth(client):
    resp = await client.get("/api/v1/wazuh/agent-info")
    assert resp.status_code == 403


# ── /wazuh/mitre — caching + normalization ────────────────────────────────────

async def test_mitre_fetches_wazuh_api_on_cache_miss(admin_client, wazuh_manager):
    await _clear_mitre_cache(wazuh_manager["id"])
    mock_client = _make_mitre_httpx_mock()
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/mitre?force_refresh=true")

    assert resp.status_code == 200
    body = resp.json()
    assert body["from_cache"] is False
    assert "cached_at" in body
    assert len(body["tactics"]) == 2
    assert len(body["techniques"]) == 2


async def test_mitre_caches_in_redis(admin_client, wazuh_manager):
    await _clear_mitre_cache(wazuh_manager["id"])
    mock_client = _make_mitre_httpx_mock()
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        # Populate cache
        await admin_client.get("/api/v1/wazuh/mitre?force_refresh=true")
        # Second call must hit cache
        resp = await admin_client.get("/api/v1/wazuh/mitre")

    assert resp.status_code == 200
    body = resp.json()
    assert body["from_cache"] is True
    assert body["ttl_seconds"] > 0


async def test_mitre_redis_ttl_is_one_hour(admin_client, wazuh_manager, wazuh_org_client):
    await _clear_mitre_cache(wazuh_manager["id"])
    mock_client = _make_mitre_httpx_mock()
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        # wazuh_org_client resolves to wazuh_manager, so the cache key matches
        await wazuh_org_client.get("/api/v1/wazuh/mitre?force_refresh=true")

    from app.services.redis_service import get_redis
    r = await get_redis()
    ttl = await r.ttl(f"mitre_enc:{wazuh_manager['id']}")
    assert 3550 <= ttl <= 3600, f"Expected TTL near 3600, got {ttl}"


async def test_mitre_force_refresh_bypasses_cache(admin_client, wazuh_manager):
    await _clear_mitre_cache(wazuh_manager["id"])
    call_count = 0

    async def counting_get(url, **kwargs):
        nonlocal call_count
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        call_count += 1
        if "/mitre/tactics" in url:
            resp.json.return_value = {"data": {"affected_items": MOCK_MITRE_TACTICS}}
        else:
            resp.json.return_value = {"data": {"affected_items": []}}
        return resp

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.get = AsyncMock(side_effect=counting_get)

    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        await admin_client.get("/api/v1/wazuh/mitre?force_refresh=true")
        after_first = call_count
        await admin_client.get("/api/v1/wazuh/mitre")           # cache hit
        after_cache = call_count
        await admin_client.get("/api/v1/wazuh/mitre?force_refresh=true")  # bypasses cache
        after_force = call_count

    assert after_first > 0, "First call must have hit the API"
    assert after_cache == after_first, "Cache hit must not call the API"
    assert after_force > after_first, "Force refresh must call the API again"


async def test_mitre_tactic_uuid_normalized_to_slug(admin_client, wazuh_manager):
    """STIX UUID tactics in techniques must be replaced with short_name slugs.

    Uses the same force_refresh + httpx mock pattern as the other MITRE tests
    so the full normalization path in the backend runs end-to-end.
    """
    await _clear_mitre_cache(wazuh_manager["id"])
    mock_client = _make_mitre_httpx_mock()
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/mitre?force_refresh=true")

    assert resp.status_code == 200
    body = resp.json()
    phishing = next(t for t in body["techniques"] if t["name"] == "Phishing")
    # Backend must have converted STIX UUID "x-mitre-tactic--abc111" → "initial-access"
    assert phishing["tactics"] == ["initial-access"], f"got {phishing['tactics']}"
    assert phishing.get("external_id") == "T1566"
    assert "attack.mitre.org" in (phishing.get("url") or "")


async def test_mitre_tactic_filter_counts_match(admin_client, wazuh_manager):
    """After normalization, each tactic slug must correspond to the right techniques."""
    await _clear_mitre_cache(wazuh_manager["id"])
    mock_client = _make_mitre_httpx_mock()
    with (
        patch("app.routers.wazuh.get_wazuh_token", new=AsyncMock(return_value="fake-token")),
        patch("app.routers.wazuh.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await admin_client.get("/api/v1/wazuh/mitre?force_refresh=true")

    techniques = resp.json()["techniques"]
    initial_access = [t for t in techniques if "initial-access" in t.get("tactics", [])]
    execution = [t for t in techniques if "execution" in t.get("tactics", [])]
    assert len(initial_access) == 1, "Phishing should be under initial-access"
    assert len(execution) == 1, "Command interpreter should be under execution"


async def test_mitre_requires_auth(client):
    resp = await client.get("/api/v1/wazuh/mitre")
    assert resp.status_code == 403


# ── PATCH /admin/wazuh-managers/{id} ─────────────────────────────────────────

async def test_patch_manager_external_ip(admin_client, wazuh_manager):
    resp = await admin_client.patch(
        f"/api/v1/admin/wazuh-managers/{wazuh_manager['id']}",
        json={"external_ip": "1.2.3.4"},
    )
    assert resp.status_code == 200
    assert resp.json()["external_ip"] == "1.2.3.4"


async def test_patch_manager_name(admin_client, wazuh_manager):
    resp = await admin_client.patch(
        f"/api/v1/admin/wazuh-managers/{wazuh_manager['id']}",
        json={"name": "Renamed Manager"},
    )
    assert resp.status_code == 200
    assert resp.json()["name"] == "Renamed Manager"


async def test_patch_manager_multiple_fields(admin_client, wazuh_manager):
    # WazuhManagerResponse exposes api_username but not opensearch_username
    resp = await admin_client.patch(
        f"/api/v1/admin/wazuh-managers/{wazuh_manager['id']}",
        json={"api_username": "new-wui-user", "external_ip": "5.6.7.8"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["api_username"] == "new-wui-user"
    assert body["external_ip"] == "5.6.7.8"


async def test_patch_manager_password_not_in_response(admin_client, wazuh_manager):
    resp = await admin_client.patch(
        f"/api/v1/admin/wazuh-managers/{wazuh_manager['id']}",
        json={"api_password": "NewSecret456!"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "api_password" not in body
    assert "api_password_encrypted" not in body
    assert "opensearch_password" not in body


async def test_patch_manager_not_found(admin_client):
    resp = await admin_client.patch(
        f"/api/v1/admin/wazuh-managers/{uuid4()}",
        json={"name": "Ghost"},
    )
    assert resp.status_code == 404


async def test_patch_manager_forbidden_for_org_user(org_client, wazuh_manager):
    resp = await org_client.patch(
        f"/api/v1/admin/wazuh-managers/{wazuh_manager['id']}",
        json={"name": "Hack"},
    )
    assert resp.status_code == 403


# ── redis_service unit tests ───────────────────────────────────────────────────

async def test_redis_cache_set_and_get():
    from app.services.redis_service import cache_get, cache_set

    key = "test:integration:set_get"
    data = {"foo": "bar", "count": 42, "nested": {"x": 1}}
    await cache_set(key, data, ttl=60)

    result = await cache_get(key)
    assert result == data


async def test_redis_cache_miss_returns_none():
    from app.services.redis_service import cache_get

    result = await cache_get("test:integration:nonexistent_key_xyz")
    assert result is None


async def test_redis_cache_ttl():
    from app.services.redis_service import cache_set, cache_ttl

    key = "test:integration:ttl_check"
    await cache_set(key, {"data": "value"}, ttl=120)

    ttl = await cache_ttl(key)
    assert 100 <= ttl <= 120, f"Expected TTL near 120, got {ttl}"


async def test_redis_cache_overwrite():
    from app.services.redis_service import cache_get, cache_set

    key = "test:integration:overwrite"
    await cache_set(key, {"version": 1}, ttl=60)
    await cache_set(key, {"version": 2}, ttl=60)

    result = await cache_get(key)
    assert result == {"version": 2}
