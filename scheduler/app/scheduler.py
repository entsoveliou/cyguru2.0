from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger
from apscheduler.triggers.cron import CronTrigger
from app.settings import settings
from app.jobs.alert_bot import run_alert_bot
from app.jobs.agents import delete_non_matched_agents, check_disconnected_never
from app.jobs.organization import check_expired_blacklists
from app.jobs.backup import run_backup
from app.jobs.incident_sync import sync_incidents
import logging

logger = logging.getLogger(__name__)

scheduler = AsyncIOScheduler(timezone="UTC")


def setup_scheduler():
    scheduler.add_job(
        run_alert_bot,
        trigger=IntervalTrigger(seconds=settings.alert_bot_interval_seconds),
        id="alert_bot",
        name="Alert Bot",
        replace_existing=True,
        max_instances=1,
    )
    scheduler.add_job(
        delete_non_matched_agents,
        trigger=IntervalTrigger(seconds=settings.delete_non_matched_agents_interval_seconds),
        id="delete_non_matched_agents",
        name="Delete Non-Matched Agents",
        replace_existing=True,
        max_instances=1,
    )
    scheduler.add_job(
        check_expired_blacklists,
        trigger=IntervalTrigger(seconds=settings.check_expired_blacklists_interval_seconds),
        id="check_expired_blacklists",
        name="Check Expired Blacklists",
        replace_existing=True,
        max_instances=1,
    )
    scheduler.add_job(
        check_disconnected_never,
        trigger=IntervalTrigger(seconds=settings.check_disconnected_never_interval_seconds),
        id="check_disconnected_never",
        name="Check Never-Connected Agents",
        replace_existing=True,
        max_instances=1,
    )
    scheduler.add_job(
        sync_incidents,
        trigger=IntervalTrigger(seconds=settings.incident_sync_interval_seconds),
        id="incident_sync",
        name="Incident Sync",
        replace_existing=True,
        max_instances=1,    # LLM can run long — never overlap
    )
    # Automated daily backup at 02:00 UTC (enable with BACKUP_ENABLED=true)
    scheduler.add_job(
        run_backup,
        trigger=CronTrigger(hour=2, minute=0, timezone="UTC"),
        id="automated_backup",
        name="Automated Database Backup",
        replace_existing=True,
        max_instances=1,
    )
    logger.info("Scheduler jobs registered")
