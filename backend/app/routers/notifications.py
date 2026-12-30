from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from datetime import datetime, timezone

from app.database import get_db
from app.middleware.auth import require_analyst
from app.models.db_models import User, Organization, WazuhManager
from app.services.opensearch_service import search_alerts

router = APIRouter()


def _level_to_severity(level: int) -> str:
    if level >= 12: return "critical"
    if level >= 10: return "high"
    if level >= 7:  return "medium"
    return "low"


def _time_ago(ts: str) -> str:
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        diff = int((datetime.now(timezone.utc) - dt).total_seconds())
        if diff < 60:    return f"{diff}s ago"
        if diff < 3600:  return f"{diff // 60}m ago"
        if diff < 86400: return f"{diff // 3600}h ago"
        return f"{diff // 86400}d ago"
    except Exception:
        return "just now"


@router.get("")
async def get_notifications(
    limit: int = 20,
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    if not current_user.organization_id:
        return {"notifications": [], "total": 0}

    result = await db.execute(
        select(Organization).where(Organization.id == current_user.organization_id)
    )
    org = result.scalar_one_or_none()
    if not org or not org.wazuh_manager_id:
        return {"notifications": [], "total": 0}

    result = await db.execute(
        select(WazuhManager).where(WazuhManager.id == org.wazuh_manager_id)
    )
    manager = result.scalar_one_or_none()
    if not manager:
        return {"notifications": [], "total": 0}

    data = await search_alerts(manager, page=0, size=limit, level_min=10)

    notifs = []
    for hit in data.get("hits", []):
        rule = hit.get("rule", {})
        agent = hit.get("agent", {})
        level = rule.get("level", 0)
        desc = rule.get("description", "Security alert")
        agent_name = agent.get("name", "")
        text = desc + (f" — {agent_name}" if agent_name else "")
        ts = hit.get("@timestamp", "")
        notifs.append({
            "id": hit.get("_id", ""),
            "text": text,
            "time": _time_ago(ts),
            "timestamp": ts,
            "severity": _level_to_severity(level),
            "rule_id": rule.get("id", ""),
            "agent": agent_name,
        })

    return {"notifications": notifs, "total": data.get("total", 0)}
