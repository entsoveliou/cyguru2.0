"""Integration tests for the scheduler service."""
import pytest

INTERNAL_KEY = "test-internal-api-key"


# ── Health ───────────────────────────────────────────────────────────────────

async def test_health_endpoint(client):
    resp = await client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["scheduler_running"] is True
    assert isinstance(body["jobs"], int)
    assert body["jobs"] > 0


# ── All expected jobs are registered ─────────────────────────────────────────

async def test_all_jobs_registered(client):
    resp = await client.get("/health")
    assert resp.json()["jobs"] == 6  # alert_bot, delete_non_matched, expired_blacklists, disconnected_never, incident_sync, automated_backup


# ── Admin UI ─────────────────────────────────────────────────────────────────

async def test_admin_ui_requires_key(client):
    resp = await client.get("/admin")
    assert resp.status_code == 403


async def test_admin_ui_accessible_with_key(client):
    resp = await client.get("/admin", headers={"X-Internal-Key": INTERNAL_KEY})
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    # Check the page contains job names
    html = resp.text
    assert "Alert Bot" in html
    assert "Delete Non-Matched Agents" in html
    assert "Check Expired Blacklists" in html


# ── Job functions don't crash with empty DB ───────────────────────────────────

async def test_check_expired_blacklists_empty_db():
    """Job should run without error when there's nothing to clean up."""
    from app.jobs.organization import check_expired_blacklists
    # Should not raise
    await check_expired_blacklists()


async def test_delete_non_matched_agents_empty_db():
    """Job should run without error when there are no managers or agents."""
    from app.jobs.agents import delete_non_matched_agents
    await delete_non_matched_agents()


async def test_check_disconnected_never_empty_db():
    """Job should run without error when there are no never-connected agents."""
    from app.jobs.agents import check_disconnected_never
    await check_disconnected_never()


async def test_alert_bot_empty_db():
    """Alert bot should run without error when no managers are configured."""
    from app.jobs.alert_bot import run_alert_bot
    await run_alert_bot()


# ── APScheduler configuration ─────────────────────────────────────────────────

def test_scheduler_job_intervals():
    """Verify job intervals match the configured environment variables."""
    from app.settings import settings
    from app.scheduler import scheduler

    jobs = {j.id: j for j in scheduler.get_jobs()}

    assert "alert_bot" in jobs
    assert "delete_non_matched_agents" in jobs
    assert "check_expired_blacklists" in jobs
    assert "check_disconnected_never" in jobs

    # Trigger string uses HH:MM:SS format, e.g. 60s → "0:01:00"
    from datetime import timedelta
    alert_bot_trigger = jobs["alert_bot"].trigger
    expected = str(timedelta(seconds=settings.alert_bot_interval_seconds))
    assert expected in str(alert_bot_trigger)
