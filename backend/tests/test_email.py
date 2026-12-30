"""Integration tests for the email router.

SMTP sending is always mocked — no live mail server required.
Mailpit proxy calls are mocked via httpx.
"""
import pytest
from unittest.mock import AsyncMock, patch, MagicMock


# ── /email/status ─────────────────────────────────────────────────────────────

async def test_email_status_mailpit_mode(admin_client):
    resp = await admin_client.get("/api/v1/email/status")
    assert resp.status_code == 200
    body = resp.json()
    assert body["mode"] == "mailpit"
    assert body["configured"] is True           # mailpit always counts as configured
    assert "relay_presets" in body
    assert isinstance(body["relay_presets"], dict)
    # All four providers must be present
    for key in ("resend", "brevo", "gmail", "mailgun"):
        assert key in body["relay_presets"]


async def test_email_status_requires_auth(client):
    resp = await client.get("/api/v1/email/status")
    assert resp.status_code == 403


async def test_email_status_relay_preset_fields(admin_client):
    resp = await admin_client.get("/api/v1/email/status")
    preset = resp.json()["relay_presets"]["resend"]
    assert preset["host"] == "smtp.resend.com"
    assert preset["port"] == 465
    assert "password_hint" in preset
    assert "free_tier" in preset


# ── /email/test ───────────────────────────────────────────────────────────────

async def test_email_test_send_success(admin_client):
    with patch("app.routers.email.send_email", new=AsyncMock()) as mock_send:
        resp = await admin_client.post(
            "/api/v1/email/test", json={"to": "test@example.com"}
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["sent"] is True
    assert body["to"] == "test@example.com"
    assert "mode" in body
    # Verify send_email was called with the right recipient
    mock_send.assert_awaited_once()
    args = mock_send.call_args
    assert args[0][0] == "test@example.com"


async def test_email_test_smtp_error_returns_500(admin_client):
    with patch("app.routers.email.send_email", new=AsyncMock(side_effect=Exception("SMTP connection refused"))):
        resp = await admin_client.post(
            "/api/v1/email/test", json={"to": "test@example.com"}
        )
    assert resp.status_code == 500
    assert "SMTP connection refused" in resp.json()["detail"]


async def test_email_test_missing_to_field(admin_client):
    resp = await admin_client.post("/api/v1/email/test", json={})
    assert resp.status_code == 422


async def test_email_test_requires_org_admin(client):
    resp = await client.post("/api/v1/email/test", json={"to": "test@example.com"})
    assert resp.status_code == 403


# ── /email/inbox (Mailpit proxy) ──────────────────────────────────────────────

MAILPIT_MESSAGES = {
    "messages": [
        {
            "ID": "abc123",
            "Subject": "Test Email",
            "From": {"Address": "support@cyguru.io", "Name": "Cyguru"},
            "To": [{"Address": "user@example.com", "Name": "User"}],
            "Created": "2026-01-01T12:00:00Z",
            "Read": False,
            "Size": 1024,
        }
    ],
    "total": 1,
    "unread": 1,
    "count": 1,
    "messages_count": 1,
}


def _mock_mailpit_client(response_data: dict, status_code: int = 200):
    mock_resp = MagicMock()
    mock_resp.status_code = status_code
    mock_resp.json.return_value = response_data
    mock_resp.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.get = AsyncMock(return_value=mock_resp)
    mock_client.delete = AsyncMock(return_value=mock_resp)
    return mock_client


async def test_email_inbox_mailpit_mode_returns_messages(admin_client):
    with patch("app.routers.email.httpx.AsyncClient", return_value=_mock_mailpit_client(MAILPIT_MESSAGES)):
        resp = await admin_client.get("/api/v1/email/inbox")
    assert resp.status_code == 200
    body = resp.json()
    assert body["mode"] == "mailpit"
    assert body["total"] == 1
    assert len(body["messages"]) == 1
    assert body["messages"][0]["ID"] == "abc123"


async def test_email_inbox_relay_mode_returns_empty(admin_client):
    with patch("app.routers.email.settings") as mock_settings:
        mock_settings.smtp_host = "smtp.resend.com"
        resp = await admin_client.get("/api/v1/email/inbox")
    assert resp.status_code == 200
    body = resp.json()
    assert body["mode"] == "relay"
    assert body["messages"] == []
    assert "note" in body


async def test_email_inbox_mailpit_down_returns_error(admin_client):
    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.get = AsyncMock(side_effect=Exception("Connection refused"))

    with patch("app.routers.email.httpx.AsyncClient", return_value=mock_client):
        resp = await admin_client.get("/api/v1/email/inbox")
    assert resp.status_code == 200          # graceful degradation
    body = resp.json()
    assert "error" in body
    assert body["messages"] == []


async def test_email_inbox_requires_auth(client):
    resp = await client.get("/api/v1/email/inbox")
    assert resp.status_code == 403


# ── /email/inbox/{id} ─────────────────────────────────────────────────────────

MAILPIT_MESSAGE_DETAIL = {
    "ID": "abc123",
    "Subject": "Test Email",
    "HTML": "<p>Hello world</p>",
    "Text": "Hello world",
}


async def test_email_get_message_success(admin_client):
    mock_client = _mock_mailpit_client(MAILPIT_MESSAGE_DETAIL)
    with patch("app.routers.email.httpx.AsyncClient", return_value=mock_client):
        resp = await admin_client.get("/api/v1/email/inbox/abc123")
    assert resp.status_code == 200
    body = resp.json()
    assert body["ID"] == "abc123"
    assert body["Subject"] == "Test Email"


async def test_email_get_message_relay_mode_returns_400(admin_client):
    with patch("app.routers.email.settings") as mock_settings:
        mock_settings.smtp_host = "smtp.resend.com"  # non-mailpit → 400
        resp = await admin_client.get("/api/v1/email/inbox/abc123")
    assert resp.status_code == 400


# ── DELETE /email/inbox/{id} ──────────────────────────────────────────────────

async def test_email_delete_message_success(admin_client):
    mock_resp = MagicMock()
    mock_resp.raise_for_status = MagicMock()
    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.delete = AsyncMock(return_value=mock_resp)

    with patch("app.routers.email.httpx.AsyncClient", return_value=mock_client):
        resp = await admin_client.delete("/api/v1/email/inbox/abc123")
    assert resp.status_code == 200
    assert resp.json()["deleted"] is True


async def test_email_delete_relay_mode_returns_400(admin_client):
    with patch("app.routers.email.settings") as mock_settings:
        mock_settings.smtp_host = "smtp.resend.com"
        resp = await admin_client.delete("/api/v1/email/inbox/abc123")
    assert resp.status_code == 400


async def test_email_delete_requires_org_admin(client):
    resp = await client.delete("/api/v1/email/inbox/abc123")
    assert resp.status_code == 403
