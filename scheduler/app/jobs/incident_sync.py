"""
Incident sync job — calls the backend internal endpoint to process new alerts
into incidents. APScheduler's max_instances=1 guarantees only one run at a time,
so LLM analysis from a previous batch can finish before the next starts.

Dedup is handled by the UNIQUE alert_id constraint in the incidents table —
it is safe to call this endpoint repeatedly without producing duplicates.
"""
import logging
import httpx
from app.settings import settings

logger = logging.getLogger(__name__)


async def sync_incidents() -> None:
    logger.info("incident_sync: starting")
    try:
        async with httpx.AsyncClient(timeout=600.0) as client:
            r = await client.post(
                f"{settings.backend_url}/api/v1/internal/incidents/sync",
                headers={"X-Internal-Key": settings.internal_api_key},
            )
            r.raise_for_status()
            result = r.json()
            logger.info(
                "incident_sync: done — created=%s fp=%s skipped=%s errors=%s managers=%s",
                result.get("created"), result.get("false_positives"),
                result.get("skipped"), result.get("errors"),
                result.get("managers_synced"),
            )
    except httpx.TimeoutException:
        logger.warning("incident_sync: timed out (LLM analysis likely still running)")
    except Exception as exc:
        logger.error("incident_sync: failed — %s", exc)
