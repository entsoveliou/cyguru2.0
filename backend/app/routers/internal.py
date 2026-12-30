"""
Internal endpoints — authenticated by X-Internal-Key header only (no user JWT).
Called by the scheduler and other Cyguru services, never by the browser.
"""
import logging
from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.db_models import Organization, WazuhManager
from app.services.incident_service import sync_incidents_for_manager
from app.settings import settings

router = APIRouter()
logger = logging.getLogger(__name__)


def _require_internal(x_internal_key: str = Header(default="")):
    if x_internal_key != settings.internal_api_key:
        raise HTTPException(status_code=403, detail="Forbidden")


@router.post("/incidents/sync")
async def internal_sync_incidents(
    _: None = Depends(_require_internal),
    db: AsyncSession = Depends(get_db),
):
    """
    Sync incidents for every configured Wazuh manager.
    Dedup is handled by the UNIQUE alert_id constraint — safe to call repeatedly.
    Uses lookback_hours=0.5 (30 min) to keep each run small while still
    catching any alerts that arrived during the previous run's LLM analysis.
    """
    result = await db.execute(select(WazuhManager))
    managers = result.scalars().all()

    totals: dict = {"created": 0, "false_positives": 0, "skipped": 0, "errors": 0}

    for manager in managers:
        # Resolve organization_id for this manager
        org_result = await db.execute(
            select(Organization).where(Organization.wazuh_manager_id == manager.id)
        )
        org = org_result.scalar_one_or_none()
        org_id = org.id if org else None

        try:
            r = await sync_incidents_for_manager(
                manager, db,
                lookback_hours=0.5,       # 30-min window; dedup handles overlaps
                organization_id=org_id,
            )
            for k in totals:
                totals[k] += r.get(k, 0)
        except Exception as exc:
            logger.error("internal sync failed for manager %s: %s", manager.id, exc)
            totals["errors"] += 1

    return {**totals, "managers_synced": len(managers)}
