from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, delete
from uuid import UUID
from datetime import datetime

from app.database import get_db
from app.middleware.auth import get_current_user, require_analyst, require_org_admin
from app.models.db_models import User, AlertBlacklist, AlertAnalysis
from app.schemas.alert import BlacklistCreate, BlacklistResponse, AlertAnalysisResponse
from app.services.analysis_service import get_analysis

router = APIRouter()


@router.get("/blacklist", response_model=list[BlacklistResponse])
async def get_blacklist(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if not current_user.organization_id:
        return []
    result = await db.execute(
        select(AlertBlacklist).where(AlertBlacklist.organization_id == current_user.organization_id)
    )
    return result.scalars().all()


@router.post("/blacklist", response_model=BlacklistResponse)
async def add_to_blacklist(
    body: BlacklistCreate,
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    if not current_user.organization_id:
        raise HTTPException(status_code=400, detail="User has no organization")

    result = await db.execute(
        select(AlertBlacklist).where(
            AlertBlacklist.organization_id == current_user.organization_id,
            AlertBlacklist.rule_id == body.rule_id,
        )
    )
    if result.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Rule already blacklisted")

    entry = AlertBlacklist(
        organization_id=current_user.organization_id,
        rule_id=body.rule_id,
        reason=body.reason,
        blacklisted_by_id=current_user.id,
        expires_at=body.expires_at,
    )
    db.add(entry)
    await db.commit()
    await db.refresh(entry)
    return entry


@router.delete("/blacklist/{rule_id}", status_code=204)
async def remove_from_blacklist(
    rule_id: str,
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    if not current_user.organization_id:
        raise HTTPException(status_code=400, detail="User has no organization")
    await db.execute(
        delete(AlertBlacklist).where(
            AlertBlacklist.organization_id == current_user.organization_id,
            AlertBlacklist.rule_id == rule_id,
        )
    )
    await db.commit()


@router.get("/analysis/{rule_id}", response_model=AlertAnalysisResponse | None)
async def get_alert_analysis(
    rule_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await get_analysis(rule_id, db)
