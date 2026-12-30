import json
import logging
from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from apscheduler.triggers.interval import IntervalTrigger
from app.scheduler import scheduler
from app.settings import settings

router = APIRouter()
logger = logging.getLogger(__name__)

# Redis key prefix for persistent interval overrides
_REDIS_PREFIX = "scheduler:job:interval:"


def _require_key(x_internal_key: str = ""):
    if x_internal_key != settings.internal_api_key:
        raise HTTPException(status_code=403, detail="Forbidden")


def _job_interval(job) -> int | None:
    """Extract interval in seconds from an APScheduler job trigger."""
    trigger = job.trigger
    if isinstance(trigger, IntervalTrigger):
        try:
            return int(trigger.interval.total_seconds())
        except Exception:
            pass
    return None


# ── JSON API ─────────────────────────────────────────────────────────────────

@router.get("/api/jobs")
async def api_list_jobs(x_internal_key: str = Header(default="")):
    _require_key(x_internal_key)
    jobs = []
    for job in scheduler.get_jobs():
        jobs.append({
            "id": job.id,
            "name": job.name,
            "interval_seconds": _job_interval(job),
            "next_run": job.next_run_time.isoformat() if job.next_run_time else None,
            "status": "active" if job.next_run_time else "paused",
        })
    return {"jobs": jobs, "scheduler_running": scheduler.running}


@router.patch("/api/jobs/{job_id}")
async def api_update_job(
    job_id: str,
    request: Request,
    x_internal_key: str = Header(default=""),
):
    _require_key(x_internal_key)
    body = await request.json()
    interval_seconds = body.get("interval_seconds")

    if not isinstance(interval_seconds, int) or interval_seconds < 10:
        raise HTTPException(400, "interval_seconds must be an integer >= 10")

    try:
        scheduler.reschedule_job(
            job_id,
            trigger=IntervalTrigger(seconds=interval_seconds),
        )
    except Exception as exc:
        raise HTTPException(404, f"Job '{job_id}' not found: {exc}")

    # Persist to Redis so the override survives scheduler restarts
    try:
        import redis.asyncio as aioredis
        r = aioredis.from_url(settings.redis_url, decode_responses=True)
        await r.set(f"{_REDIS_PREFIX}{job_id}", str(interval_seconds))
        await r.aclose()
    except Exception as exc:
        logger.warning("Could not persist interval override to Redis: %s", exc)

    logger.info("Job %s rescheduled to every %ds", job_id, interval_seconds)
    return {"ok": True, "job_id": job_id, "interval_seconds": interval_seconds}


# ── Startup helper: restore interval overrides from Redis ─────────────────────

async def restore_overrides_from_redis():
    """Called on scheduler startup to re-apply any saved interval overrides."""
    try:
        import redis.asyncio as aioredis
        r = aioredis.from_url(settings.redis_url, decode_responses=True)
        keys = await r.keys(f"{_REDIS_PREFIX}*")
        for key in keys:
            job_id = key[len(_REDIS_PREFIX):]
            value = await r.get(key)
            if value:
                try:
                    secs = int(value)
                    scheduler.reschedule_job(job_id, trigger=IntervalTrigger(seconds=secs))
                    logger.info("Restored interval override for job %s: %ds", job_id, secs)
                except Exception as exc:
                    logger.warning("Could not restore override for %s: %s", job_id, exc)
        await r.aclose()
    except Exception as exc:
        logger.warning("Could not restore interval overrides from Redis: %s", exc)


# ── HTML admin UI ─────────────────────────────────────────────────────────────

_STYLE = """
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Inter', system-ui, sans-serif; background: #070D1B; color: #f1f5f9; min-height: 100vh; }
  .header { background: #0D1527; border-bottom: 1px solid #1E3A5F; padding: 20px 32px; display: flex; align-items: center; gap: 12px; }
  .header h1 { font-size: 20px; color: #fff; }
  .badge { background: #2563EB; color: #fff; font-size: 11px; padding: 2px 8px; border-radius: 4px; }
  .container { padding: 32px; max-width: 960px; margin: 0 auto; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 16px; margin-top: 24px; }
  .card { background: #0D1527; border: 1px solid #1E3A5F; border-radius: 10px; padding: 20px; }
  .card-title { font-size: 12px; color: #64748b; margin-bottom: 6px; }
  .card-name { font-size: 15px; font-weight: 600; color: #f1f5f9; margin-bottom: 10px; }
  .meta { font-size: 12px; color: #64748b; line-height: 1.8; }
  .dot { display: inline-block; width: 7px; height: 7px; border-radius: 50%; margin-right: 6px; }
  .dot-green { background: #10B981; }
  .dot-gray { background: #64748B; }
  .status { display: flex; align-items: center; font-size: 13px; font-weight: 500; margin-bottom: 10px; }
  .section-title { font-size: 12px; color: #64748b; text-transform: uppercase; letter-spacing: 0.08em; }
</style>
"""


@router.get("/admin", response_class=HTMLResponse, include_in_schema=False)
async def admin_ui(x_internal_key: str = Header(default="")):
    if x_internal_key != settings.internal_api_key:
        raise HTTPException(status_code=403, detail="Forbidden")

    jobs = scheduler.get_jobs()
    cards = ""
    for job in jobs:
        next_run = job.next_run_time.strftime("%Y-%m-%d %H:%M:%S UTC") if job.next_run_time else "—"
        is_running = job.next_run_time is not None
        dot_class = "dot-green" if is_running else "dot-gray"
        status_text = "Active" if is_running else "Paused"
        interval = _job_interval(job)
        interval_str = f"{interval}s" if interval else "—"

        cards += f"""
        <div class="card">
          <div class="card-title">{job.id}</div>
          <div class="card-name">{job.name}</div>
          <div class="status"><span class="dot {dot_class}"></span>{status_text}</div>
          <div class="meta">
            Interval: {interval_str}<br>
            Next run: {next_run}
          </div>
        </div>"""

    total = len(jobs)
    running = sum(1 for j in jobs if j.next_run_time)

    return HTMLResponse(f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Cyguru Scheduler</title>{_STYLE}</head>
<body>
  <div class="header"><h1>Cyguru Scheduler</h1><span class="badge">Admin</span></div>
  <div class="container">
    <div style="display:flex;gap:24px;margin-bottom:8px;margin-top:8px;">
      <div><div class="section-title">Total Jobs</div><div style="font-size:28px;font-weight:700;color:#2563EB;margin-top:4px;">{total}</div></div>
      <div><div class="section-title">Active</div><div style="font-size:28px;font-weight:700;color:#10B981;margin-top:4px;">{running}</div></div>
    </div>
    <div class="grid">{cards}</div>
  </div>
</body></html>""")
