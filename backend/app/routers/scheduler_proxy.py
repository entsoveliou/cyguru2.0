"""
Proxy router — forwards scheduler job management requests to the scheduler service.
Authenticated by user JWT (analyst or above).
"""
import logging
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
import httpx

from app.middleware.auth import require_analyst
from app.settings import settings

router = APIRouter()
logger = logging.getLogger(__name__)

_SCHEDULER_URL = settings.scheduler_service_url


class IntervalUpdate(BaseModel):
    interval_seconds: int


async def _scheduler_get(path: str):
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(
                f"{_SCHEDULER_URL}{path}",
                headers={"X-Internal-Key": settings.internal_api_key},
            )
            r.raise_for_status()
            return r.json()
    except httpx.HTTPStatusError as e:
        raise HTTPException(status_code=e.response.status_code, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"Scheduler unavailable: {e}")


async def _scheduler_patch(path: str, body: dict):
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.patch(
                f"{_SCHEDULER_URL}{path}",
                json=body,
                headers={"X-Internal-Key": settings.internal_api_key},
            )
            r.raise_for_status()
            return r.json()
    except httpx.HTTPStatusError as e:
        raise HTTPException(status_code=e.response.status_code, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"Scheduler unavailable: {e}")


@router.get("/jobs")
async def list_jobs(_=Depends(require_analyst)):
    return await _scheduler_get("/api/jobs")


@router.patch("/jobs/{job_id}")
async def update_job(job_id: str, body: IntervalUpdate, _=Depends(require_analyst)):
    if body.interval_seconds < 10:
        raise HTTPException(400, "interval_seconds must be at least 10")
    return await _scheduler_patch(f"/api/jobs/{job_id}", {"interval_seconds": body.interval_seconds})
