"""Integration tests for the notifications router.

The OpenSearch search_alerts call is always mocked.
"""
from unittest.mock import AsyncMock, patch
from datetime import datetime, timezone, timedelta


def _iso(offset_minutes: int = 0) -> str:
    dt = datetime.now(timezone.utc) - timedelta(minutes=offset_minutes)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


MOCK_HIGH_ALERTS = {
    "hits": [
        {
            "_id": "notif-001",
            "@timestamp": _iso(2),
            "rule": {
                "id": "5503",
                "level": 12,
                "description": "SSH brute force detected",
                "groups": ["authentication", "sshd"],
            },
            "agent": {"id": "001", "name": "web-server-01", "ip": "10.0.0.1"},
        },
        {
            "_id": "notif-002",
            "@timestamp": _iso(10),
            "rule": {
                "id": "5710",
                "level": 10,
                "description": "Multiple authentication failures",
                "groups": ["authentication"],
            },
            "agent": {"id": "002", "name": "db-server-01", "ip": "10.0.0.2"},
        },
    ],
    "total": 2,
}


# ── Basic list ────────────────────────────────────────────────────────────────

async def test_notifications_shape(wazuh_org_client):
    with patch("app.routers.notifications.search_alerts", new=AsyncMock(return_value=MOCK_HIGH_ALERTS)):
        resp = await wazuh_org_client.get("/api/v1/notifications")
    assert resp.status_code == 200
    body = resp.json()
    assert "notifications" in body
    assert "total" in body
    assert isinstance(body["notifications"], list)


async def test_notifications_count_matches_hits(wazuh_org_client):
    with patch("app.routers.notifications.search_alerts", new=AsyncMock(return_value=MOCK_HIGH_ALERTS)):
        resp = await wazuh_org_client.get("/api/v1/notifications")
    assert len(resp.json()["notifications"]) == 2


async def test_notifications_fields_present(wazuh_org_client):
    with patch("app.routers.notifications.search_alerts", new=AsyncMock(return_value=MOCK_HIGH_ALERTS)):
        resp = await wazuh_org_client.get("/api/v1/notifications")
    n = resp.json()["notifications"][0]
    assert "id" in n
    assert "text" in n
    assert "time" in n
    assert "severity" in n
    assert "timestamp" in n


async def test_notifications_severity_critical(wazuh_org_client):
    with patch("app.routers.notifications.search_alerts", new=AsyncMock(return_value=MOCK_HIGH_ALERTS)):
        resp = await wazuh_org_client.get("/api/v1/notifications")
    # level 12 → critical
    n0 = resp.json()["notifications"][0]
    assert n0["severity"] == "critical"


async def test_notifications_severity_high(wazuh_org_client):
    with patch("app.routers.notifications.search_alerts", new=AsyncMock(return_value=MOCK_HIGH_ALERTS)):
        resp = await wazuh_org_client.get("/api/v1/notifications")
    # level 10 → high
    n1 = resp.json()["notifications"][1]
    assert n1["severity"] == "high"


async def test_notifications_text_includes_agent_name(wazuh_org_client):
    with patch("app.routers.notifications.search_alerts", new=AsyncMock(return_value=MOCK_HIGH_ALERTS)):
        resp = await wazuh_org_client.get("/api/v1/notifications")
    n = resp.json()["notifications"][0]
    assert "web-server-01" in n["text"]


async def test_notifications_time_format(wazuh_org_client):
    """time field must be a human-readable relative string like '2m ago'."""
    with patch("app.routers.notifications.search_alerts", new=AsyncMock(return_value=MOCK_HIGH_ALERTS)):
        resp = await wazuh_org_client.get("/api/v1/notifications")
    t = resp.json()["notifications"][0]["time"]
    assert "ago" in t or "just now" in t, f"unexpected time format: {t!r}"


async def test_notifications_id_matches_hit_id(wazuh_org_client):
    with patch("app.routers.notifications.search_alerts", new=AsyncMock(return_value=MOCK_HIGH_ALERTS)):
        resp = await wazuh_org_client.get("/api/v1/notifications")
    ids = {n["id"] for n in resp.json()["notifications"]}
    assert "notif-001" in ids
    assert "notif-002" in ids


# ── Empty / edge cases ────────────────────────────────────────────────────────

async def test_notifications_empty_when_no_alerts(wazuh_org_client):
    with patch("app.routers.notifications.search_alerts", new=AsyncMock(return_value={"hits": [], "total": 0})):
        resp = await wazuh_org_client.get("/api/v1/notifications")
    assert resp.status_code == 200
    assert resp.json()["notifications"] == []
    assert resp.json()["total"] == 0


async def test_notifications_no_org_returns_empty(client):
    # Unauthenticated — 403
    resp = await client.get("/api/v1/notifications")
    assert resp.status_code == 403


async def test_notifications_user_without_org_returns_empty(admin_client):
    """SUPER_ADMIN has no org — should return empty list gracefully."""
    resp = await admin_client.get("/api/v1/notifications")
    # Super admin has no org → returns empty without error
    assert resp.status_code == 200
    assert isinstance(resp.json()["notifications"], list)


# ── Limit parameter ───────────────────────────────────────────────────────────

async def test_notifications_limit_passed_through(wazuh_org_client):
    mock_fn = AsyncMock(return_value={"hits": [], "total": 0})
    with patch("app.routers.notifications.search_alerts", new=mock_fn):
        await wazuh_org_client.get("/api/v1/notifications?limit=5")
    assert mock_fn.called
    args, kwargs = mock_fn.call_args
    assert kwargs.get("size") == 5


async def test_notifications_level_min_is_10(wazuh_org_client):
    """Notifications must only include high/critical alerts (level ≥ 10)."""
    mock_fn = AsyncMock(return_value={"hits": [], "total": 0})
    with patch("app.routers.notifications.search_alerts", new=mock_fn):
        await wazuh_org_client.get("/api/v1/notifications")
    assert mock_fn.called
    args, kwargs = mock_fn.call_args
    assert kwargs.get("level_min") == 10


# ── Severity mapping ──────────────────────────────────────────────────────────

async def test_notifications_severity_medium_level_7():
    from app.routers.notifications import _level_to_severity
    assert _level_to_severity(7) == "medium"
    assert _level_to_severity(9) == "medium"


async def test_notifications_severity_boundaries():
    from app.routers.notifications import _level_to_severity
    assert _level_to_severity(10) == "high"
    assert _level_to_severity(11) == "high"
    assert _level_to_severity(12) == "critical"
    assert _level_to_severity(15) == "critical"
    assert _level_to_severity(3) == "low"
    assert _level_to_severity(0) == "low"


# ── _time_ago unit tests ──────────────────────────────────────────────────────

async def test_time_ago_seconds():
    from app.routers.notifications import _time_ago
    ts = _iso(0)   # just now
    result = _time_ago(ts)
    assert "s ago" in result or "just now" in result


async def test_time_ago_minutes():
    from app.routers.notifications import _time_ago
    ts = _iso(5)
    result = _time_ago(ts)
    assert "m ago" in result


async def test_time_ago_hours():
    from app.routers.notifications import _time_ago
    ts = _iso(90)
    result = _time_ago(ts)
    assert "h ago" in result


async def test_time_ago_invalid_string():
    from app.routers.notifications import _time_ago
    result = _time_ago("not-a-timestamp")
    assert result == "just now"
