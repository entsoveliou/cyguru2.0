from sqlalchemy.ext.asyncio import AsyncSession
from app.models.db_models import AuditLog, User


async def write_audit(
    db: AsyncSession,
    actor: User | None,
    action: str,
    resource_type: str | None = None,
    resource_id: str | None = None,
    detail: str | None = None,
) -> None:
    """Append an audit log entry. Does NOT commit — caller must commit."""
    db.add(AuditLog(
        actor_id=actor.id if actor else None,
        actor_email=actor.email if actor else "system",
        actor_role=actor.role if actor else "system",
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id else None,
        detail=detail,
    ))
