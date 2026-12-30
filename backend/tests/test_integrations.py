"""Integration tests for the integrations router.

SMTP sending is always mocked — no live relay required.
All DB operations run against the testcontainers Postgres instance.
"""
import pytest
from unittest.mock import AsyncMock, patch


# ── GET /integrations ─────────────────────────────────────────────────────────

async def test_integrations_list_shape(org_client):
    resp = await org_client.get("/api/v1/integrations")
    assert resp.status_code == 200
    body = resp.json()
    assert "smtp" in body
    assert "other" in body
    assert isinstance(body["smtp"], list)
    assert isinstance(body["other"], list)


async def test_integrations_list_has_all_smtp_providers(org_client):
    resp = await org_client.get("/api/v1/integrations")
    types = {p["type"] for p in resp.json()["smtp"]}
    assert types == {"smtp_resend", "smtp_brevo", "smtp_gmail", "smtp_mailgun"}


async def test_integrations_list_smtp_provider_fields(org_client):
    resp = await org_client.get("/api/v1/integrations")
    provider = next(p for p in resp.json()["smtp"] if p["type"] == "smtp_resend")
    assert provider["display_name"] == "Resend"
    assert "description" in provider
    assert "free_tier" in provider
    assert "docs_url" in provider
    assert "connected" in provider
    assert provider["connected"] is False      # nothing saved yet


async def test_integrations_list_other_providers(org_client):
    resp = await org_client.get("/api/v1/integrations")
    other_types = {p["type"] for p in resp.json()["other"]}
    assert "slack" in other_types
    assert "pagerduty" in other_types
    assert "jira" in other_types


async def test_integrations_list_requires_auth(client):
    resp = await client.get("/api/v1/integrations")
    assert resp.status_code == 403


# ── PUT /integrations/{type} ──────────────────────────────────────────────────

async def test_save_resend_integration(org_client):
    resp = await org_client.put(
        "/api/v1/integrations/smtp_resend",
        json={"username": "resend", "password": "re_test_key", "sender": "alerts@example.com"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["saved"] is True
    assert body["type"] == "smtp_resend"
    assert body["display_name"] == "Resend"


async def test_save_brevo_integration(org_client):
    resp = await org_client.put(
        "/api/v1/integrations/smtp_brevo",
        json={"username": "user@brevo.com", "password": "xsmtpsib-key", "sender": "noreply@example.com"},
    )
    assert resp.status_code == 200
    assert resp.json()["saved"] is True


async def test_save_gmail_integration(org_client):
    resp = await org_client.put(
        "/api/v1/integrations/smtp_gmail",
        json={"username": "user@gmail.com", "password": "abcd efgh ijkl mnop", "sender": "user@gmail.com"},
    )
    assert resp.status_code == 200
    assert resp.json()["saved"] is True


async def test_save_mailgun_integration(org_client):
    resp = await org_client.put(
        "/api/v1/integrations/smtp_mailgun",
        json={"username": "postmaster@mg.example.com", "password": "mailgun-pass", "sender": "alerts@example.com"},
    )
    assert resp.status_code == 200
    assert resp.json()["saved"] is True


async def test_save_unknown_integration_type(org_client):
    resp = await org_client.put(
        "/api/v1/integrations/smtp_unknown",
        json={"username": "u", "password": "p", "sender": "s@example.com"},
    )
    assert resp.status_code == 400


async def test_save_integration_requires_org_admin(client):
    resp = await client.put(
        "/api/v1/integrations/smtp_resend",
        json={"username": "resend", "password": "key", "sender": "a@b.com"},
    )
    assert resp.status_code == 403


async def test_save_integration_missing_password(org_client):
    resp = await org_client.put(
        "/api/v1/integrations/smtp_resend",
        json={"username": "resend", "sender": "a@b.com"},
    )
    assert resp.status_code == 422


# ── Saved state reflected in GET /integrations ───────────────────────────────

async def test_saved_integration_shows_connected(org_client):
    # Save Resend
    await org_client.put(
        "/api/v1/integrations/smtp_resend",
        json={"username": "resend", "password": "re_key", "sender": "a@b.com"},
    )
    resp = await org_client.get("/api/v1/integrations")
    provider = next(p for p in resp.json()["smtp"] if p["type"] == "smtp_resend")
    assert provider["connected"] is True


async def test_saved_config_password_masked(org_client):
    await org_client.put(
        "/api/v1/integrations/smtp_resend",
        json={"username": "resend", "password": "re_supersecret", "sender": "a@b.com"},
    )
    resp = await org_client.get("/api/v1/integrations")
    provider = next(p for p in resp.json()["smtp"] if p["type"] == "smtp_resend")
    assert "saved_config" in provider
    # Password must be masked — not exposed in plain text
    assert provider["saved_config"]["password"] == "••••••••"
    assert provider["saved_config"]["password"] != "re_supersecret"


async def test_saved_config_sender_returned(org_client):
    await org_client.put(
        "/api/v1/integrations/smtp_resend",
        json={"username": "resend", "password": "re_key", "sender": "myalerts@example.com"},
    )
    resp = await org_client.get("/api/v1/integrations")
    provider = next(p for p in resp.json()["smtp"] if p["type"] == "smtp_resend")
    assert provider["saved_config"]["sender"] == "myalerts@example.com"


async def test_save_integration_idempotent(org_client):
    """Saving the same provider twice must succeed (upsert)."""
    payload = {"username": "resend", "password": "re_v1", "sender": "a@b.com"}
    r1 = await org_client.put("/api/v1/integrations/smtp_resend", json=payload)
    assert r1.status_code == 200

    payload2 = {"username": "resend", "password": "re_v2", "sender": "b@c.com"}
    r2 = await org_client.put("/api/v1/integrations/smtp_resend", json=payload2)
    assert r2.status_code == 200


# ── POST /integrations/{type}/test ───────────────────────────────────────────

async def test_test_integration_success(org_client):
    # First save
    await org_client.put(
        "/api/v1/integrations/smtp_resend",
        json={"username": "resend", "password": "re_key", "sender": "a@b.com"},
    )
    with patch("app.routers.integrations.send_email", new=AsyncMock()):
        resp = await org_client.post(
            "/api/v1/integrations/smtp_resend/test",
            json={"to": "test@example.com"},
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["success"] is True
    assert body["to"] == "test@example.com"
    assert body["provider"] == "Resend"


async def test_test_integration_calls_send_email_with_correct_host(org_client):
    await org_client.put(
        "/api/v1/integrations/smtp_brevo",
        json={"username": "u@b.com", "password": "brevo-key", "sender": "alerts@b.com"},
    )
    captured = []

    async def capture_send(to, subject, html, smtp_config=None):
        captured.append(smtp_config)

    with patch("app.routers.integrations.send_email", new=capture_send):
        resp = await org_client.post(
            "/api/v1/integrations/smtp_brevo/test",
            json={"to": "recv@example.com"},
        )
    assert resp.status_code == 200
    assert len(captured) == 1
    cfg = captured[0]
    assert cfg.host == "smtp-relay.brevo.com"
    assert cfg.port == 587
    assert cfg.username == "u@b.com"


async def test_test_integration_unsaved_returns_404(org_client):
    # Delete first to ensure it's not saved
    await org_client.delete("/api/v1/integrations/smtp_mailgun")

    resp = await org_client.post(
        "/api/v1/integrations/smtp_mailgun/test",
        json={"to": "test@example.com"},
    )
    assert resp.status_code == 404


async def test_test_integration_smtp_failure_returns_500(org_client):
    await org_client.put(
        "/api/v1/integrations/smtp_resend",
        json={"username": "resend", "password": "bad_key", "sender": "a@b.com"},
    )
    with patch("app.routers.integrations.send_email",
               new=AsyncMock(side_effect=Exception("Authentication failed"))):
        resp = await org_client.post(
            "/api/v1/integrations/smtp_resend/test",
            json={"to": "test@example.com"},
        )
    assert resp.status_code == 500
    assert "Authentication failed" in resp.json()["detail"]


async def test_test_integration_records_failed_status(org_client):
    await org_client.put(
        "/api/v1/integrations/smtp_resend",
        json={"username": "resend", "password": "bad_key", "sender": "a@b.com"},
    )
    with patch("app.routers.integrations.send_email",
               new=AsyncMock(side_effect=Exception("SMTP error"))):
        await org_client.post(
            "/api/v1/integrations/smtp_resend/test",
            json={"to": "test@example.com"},
        )

    # GET should now show test_status=failed
    resp = await org_client.get("/api/v1/integrations")
    provider = next(p for p in resp.json()["smtp"] if p["type"] == "smtp_resend")
    assert provider["test_status"] == "failed"
    assert provider["test_error"] is not None


async def test_test_integration_records_ok_status(org_client):
    await org_client.put(
        "/api/v1/integrations/smtp_resend",
        json={"username": "resend", "password": "re_good_key", "sender": "a@b.com"},
    )
    with patch("app.routers.integrations.send_email", new=AsyncMock()):
        await org_client.post(
            "/api/v1/integrations/smtp_resend/test",
            json={"to": "test@example.com"},
        )

    resp = await org_client.get("/api/v1/integrations")
    provider = next(p for p in resp.json()["smtp"] if p["type"] == "smtp_resend")
    assert provider["test_status"] == "ok"
    assert provider["last_tested_at"] is not None


async def test_test_integration_missing_to_field(org_client):
    await org_client.put(
        "/api/v1/integrations/smtp_resend",
        json={"username": "resend", "password": "re_key", "sender": "a@b.com"},
    )
    resp = await org_client.post("/api/v1/integrations/smtp_resend/test", json={})
    assert resp.status_code == 422


async def test_test_integration_requires_org_admin(client):
    resp = await client.post(
        "/api/v1/integrations/smtp_resend/test",
        json={"to": "test@example.com"},
    )
    assert resp.status_code == 403


# ── DELETE /integrations/{type} ───────────────────────────────────────────────

async def test_delete_integration(org_client):
    await org_client.put(
        "/api/v1/integrations/smtp_gmail",
        json={"username": "u@gmail.com", "password": "app-pass", "sender": "u@gmail.com"},
    )
    resp = await org_client.delete("/api/v1/integrations/smtp_gmail")
    assert resp.status_code == 200
    assert resp.json()["deleted"] is True


async def test_delete_integration_no_longer_in_list(org_client):
    await org_client.put(
        "/api/v1/integrations/smtp_gmail",
        json={"username": "u@gmail.com", "password": "app-pass", "sender": "u@gmail.com"},
    )
    await org_client.delete("/api/v1/integrations/smtp_gmail")

    resp = await org_client.get("/api/v1/integrations")
    provider = next(p for p in resp.json()["smtp"] if p["type"] == "smtp_gmail")
    assert provider["connected"] is False


async def test_delete_integration_not_found(org_client):
    # Ensure it's not saved
    await org_client.delete("/api/v1/integrations/smtp_mailgun")
    # Second delete → 404
    resp = await org_client.delete("/api/v1/integrations/smtp_mailgun")
    assert resp.status_code == 404


async def test_delete_integration_requires_org_admin(client):
    resp = await client.delete("/api/v1/integrations/smtp_resend")
    assert resp.status_code == 403


# ── GET /integrations/active-smtp ────────────────────────────────────────────

async def test_active_smtp_no_config_returns_not_configured(org_client):
    # Clear all smtp integrations first
    for t in ("smtp_resend", "smtp_brevo", "smtp_gmail", "smtp_mailgun"):
        await org_client.delete(f"/api/v1/integrations/{t}")

    resp = await org_client.get("/api/v1/integrations/active-smtp")
    assert resp.status_code == 200
    assert resp.json()["configured"] is False


async def test_active_smtp_prefers_ok_tested(org_client):
    # Save two, only one tested successfully
    await org_client.put(
        "/api/v1/integrations/smtp_brevo",
        json={"username": "u@brevo.com", "password": "k", "sender": "a@b.com"},
    )
    with patch("app.routers.integrations.send_email", new=AsyncMock()):
        await org_client.post(
            "/api/v1/integrations/smtp_brevo/test",
            json={"to": "t@example.com"},
        )

    resp = await org_client.get("/api/v1/integrations/active-smtp")
    body = resp.json()
    assert body["configured"] is True
    assert body["test_status"] == "ok"
    assert body["provider"] == "Brevo"


async def test_active_smtp_requires_auth(client):
    resp = await client.get("/api/v1/integrations/active-smtp")
    assert resp.status_code == 403


# ── Encryption round-trip ─────────────────────────────────────────────────────

async def test_integration_config_encrypted_in_db(org_client):
    """Password must not be stored in plaintext in the DB."""
    from sqlalchemy.ext.asyncio import AsyncSession
    from app.database import engine
    from app.models.db_models import IntegrationConfig
    from app.services.wazuh_service import decrypt
    from sqlalchemy import select
    import json

    secret = "re_super_secret_api_key_12345"
    await org_client.put(
        "/api/v1/integrations/smtp_resend",
        json={"username": "resend", "password": secret, "sender": "a@b.com"},
    )

    async with AsyncSession(engine) as db:
        result = await db.execute(select(IntegrationConfig).where(IntegrationConfig.type == "smtp_resend"))
        record = result.scalars().first()

    assert record is not None
    # Raw column must NOT contain the plaintext password
    assert secret not in record.config_encrypted
    # Decrypted value must match
    decrypted = json.loads(decrypt(record.config_encrypted))
    assert decrypted["password"] == secret
