import json
from datetime import datetime
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.middleware.auth import get_current_user, require_analyst
from app.models.db_models import Incident, Organization, User, WazuhManager
from app.services.incident_service import VALID_STATUSES, sync_incidents_for_manager

router = APIRouter()


# ── helpers ──────────────────────────────────────────────────────────────────

async def _get_manager(user: User, db: AsyncSession) -> WazuhManager:
    if user.role == "SUPER_ADMIN":
        result = await db.execute(select(WazuhManager).limit(1))
        manager = result.scalar_one_or_none()
        if not manager:
            raise HTTPException(status_code=400, detail="No Wazuh manager configured")
        return manager
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User has no organization")
    result = await db.execute(select(Organization).where(Organization.id == user.organization_id))
    org = result.scalar_one_or_none()
    if not org or not org.wazuh_manager_id:
        raise HTTPException(status_code=400, detail="Organization has no Wazuh manager")
    result = await db.execute(select(WazuhManager).where(WazuhManager.id == org.wazuh_manager_id))
    manager = result.scalar_one_or_none()
    if not manager:
        raise HTTPException(status_code=404, detail="Wazuh manager not found")
    return manager


def _base_query(user: User):
    q = select(Incident)
    if user.role != "SUPER_ADMIN" and user.organization_id:
        q = q.where(Incident.organization_id == user.organization_id)
    return q


def _parse_json_field(value: str | None) -> list:
    if not value:
        return []
    try:
        result = json.loads(value)
        return result if isinstance(result, list) else []
    except Exception:
        return []


def _serialize(incident: Incident) -> dict:
    alert_data_parsed = None
    if incident.alert_data:
        try:
            alert_data_parsed = json.loads(incident.alert_data)
        except Exception:
            pass
    steps = []
    if incident.analysis_steps:
        try:
            steps = json.loads(incident.analysis_steps)
        except Exception:
            pass
    return {
        "id": str(incident.id),
        "organization_id": str(incident.organization_id) if incident.organization_id else None,
        "title": incident.title,
        "severity": incident.severity,
        "status": incident.status,
        "rule_id": incident.rule_id,
        "rule_description": incident.rule_description,
        "category": incident.category,
        "agent_id": incident.agent_id,
        "agent_name": incident.agent_name,
        "alert_id": incident.alert_id,
        "alert_timestamp": incident.alert_timestamp.isoformat() if incident.alert_timestamp else None,
        "alert_data": alert_data_parsed,
        "mitre_ids": incident.mitre_ids.split(",") if incident.mitre_ids else [],
        "analysis_steps": steps,
        "analysis_verdict": incident.analysis_verdict,
        "analysis_confidence": incident.analysis_confidence,
        "analysis_reasoning": incident.analysis_reasoning,
        "analysis_method": incident.analysis_method,
        "analysis_iterations": incident.analysis_iterations,
        # Structured L1 report
        "l1_threat_type":       getattr(incident, "l1_threat_type", None),
        "l1_kill_chain_phase":  getattr(incident, "l1_kill_chain_phase", None),
        "l1_affected_assets":   _parse_json_field(getattr(incident, "l1_affected_assets", None)),
        "l1_indicators":        _parse_json_field(getattr(incident, "l1_indicators", None)),
        "l1_immediate_actions": _parse_json_field(getattr(incident, "l1_immediate_actions", None)),
        "l1_escalate_to_l2":    getattr(incident, "l1_escalate_to_l2", False),
        "l1_summary":           getattr(incident, "l1_summary", None),
        "assigned_to": str(incident.assigned_to) if incident.assigned_to else None,
        "notes": incident.notes,
        "created_at": incident.created_at.isoformat(),
        "updated_at": incident.updated_at.isoformat(),
        "resolved_at": incident.resolved_at.isoformat() if incident.resolved_at else None,
    }


# ── schemas ───────────────────────────────────────────────────────────────────

class IncidentUpdate(BaseModel):
    status: Optional[str] = None
    notes: Optional[str] = None
    assigned_to: Optional[UUID] = None


# ── routes ────────────────────────────────────────────────────────────────────

@router.get("")
async def list_incidents(
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    rule_id: Optional[str] = Query(None),
    page: int = Query(0, ge=0),
    size: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    q = _base_query(current_user)
    if severity:
        q = q.where(Incident.severity == severity)
    if status:
        q = q.where(Incident.status == status)
    if rule_id:
        q = q.where(Incident.rule_id == rule_id)

    count_q = select(func.count()).select_from(q.subquery())
    total_result = await db.execute(count_q)
    total = total_result.scalar_one()

    q = q.order_by(Incident.created_at.desc()).offset(page * size).limit(size)
    result = await db.execute(q)
    items = result.scalars().all()

    async def _count_open(sev: str) -> int:
        r = await db.execute(
            select(func.count()).select_from(
                _base_query(current_user).where(
                    Incident.status == "open",
                    Incident.severity == sev,
                ).subquery()
            )
        )
        return r.scalar_one()

    open_critical = await _count_open("critical")
    open_high = await _count_open("high")
    open_medium = await _count_open("medium")

    return {
        "items": [_serialize(i) for i in items],
        "total": total,
        "page": page,
        "size": size,
        "open_counts": {
            "critical": open_critical,
            "high": open_high,
            "medium": open_medium,
        },
    }


@router.get("/{incident_id}")
async def get_incident(
    incident_id: UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    q = _base_query(current_user).where(Incident.id == incident_id)
    result = await db.execute(q)
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return _serialize(incident)


@router.patch("/{incident_id}")
async def update_incident(
    incident_id: UUID,
    body: IncidentUpdate,
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    q = _base_query(current_user).where(Incident.id == incident_id)
    result = await db.execute(q)
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    if body.status is not None:
        if body.status not in VALID_STATUSES:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid status. Must be one of: {', '.join(sorted(VALID_STATUSES))}",
            )
        incident.status = body.status
        if body.status == "resolved" and not incident.resolved_at:
            incident.resolved_at = datetime.utcnow()

    if body.notes is not None:
        incident.notes = body.notes

    if body.assigned_to is not None:
        incident.assigned_to = body.assigned_to

    incident.updated_at = datetime.utcnow()
    await db.commit()
    await db.refresh(incident)
    return _serialize(incident)


@router.post("/sync")
async def sync_incidents(
    lookback_hours: Optional[float] = Query(None, ge=0.1, le=8760, description="Hours to look back; omit for all time"),
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    manager = await _get_manager(current_user, db)
    result = await sync_incidents_for_manager(
        manager, db,
        lookback_hours=lookback_hours,
        organization_id=current_user.organization_id,
    )
    return result
