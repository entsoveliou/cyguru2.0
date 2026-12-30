from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.database import get_db
from app.middleware.auth import require_analyst
from app.models.db_models import User, AuditLog

router = APIRouter()


@router.get("")
async def list_audit_logs(
    page: int = Query(0, ge=0),
    size: int = Query(50, ge=1, le=200),
    action: str = Query(""),
    resource_type: str = Query(""),
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    q = select(AuditLog)
    if action:
        q = q.where(AuditLog.action.ilike(f"%{action}%"))
    if resource_type:
        q = q.where(AuditLog.resource_type == resource_type)
    q = q.order_by(AuditLog.created_at.desc()).offset(page * size).limit(size)

    total_q = select(func.count()).select_from(AuditLog)
    if action:
        total_q = total_q.where(AuditLog.action.ilike(f"%{action}%"))
    if resource_type:
        total_q = total_q.where(AuditLog.resource_type == resource_type)

    result = await db.execute(q)
    total_r = await db.execute(total_q)
    logs = result.scalars().all()
    total = total_r.scalar() or 0

    return {
        "logs": [
            {
                "id": str(log.id),
                "actor_email": log.actor_email,
                "actor_role": log.actor_role,
                "action": log.action,
                "resource_type": log.resource_type,
                "resource_id": log.resource_id,
                "detail": log.detail,
                "created_at": log.created_at.isoformat() + "Z",
            }
            for log in logs
        ],
        "total": total,
    }
