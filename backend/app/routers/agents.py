from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from uuid import UUID

from app.database import get_db
from app.middleware.auth import get_current_user, require_analyst, require_org_admin
from app.models.db_models import User, Organization, OrganizationAgent, WazuhManager
from app.schemas.agent import AgentResponse, AgentTypeUpdate
from app.services.wazuh_service import get_wazuh_agents, decrypt

router = APIRouter()


@router.get("/", response_model=list[AgentResponse])
async def list_agents(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    query = select(OrganizationAgent)
    if current_user.role != "SUPER_ADMIN":
        query = query.where(OrganizationAgent.organization_id == current_user.organization_id)
    result = await db.execute(query)
    return result.scalars().all()


@router.get("/sync")
async def sync_agents_from_wazuh(
    current_user: User = Depends(require_org_admin),
    db: AsyncSession = Depends(get_db),
):
    if not current_user.organization_id:
        raise HTTPException(status_code=400, detail="User has no organization")

    result = await db.execute(
        select(Organization).where(Organization.id == current_user.organization_id)
    )
    org = result.scalar_one_or_none()
    if not org or not org.wazuh_manager_id:
        raise HTTPException(status_code=400, detail="Organization has no Wazuh manager configured")

    result = await db.execute(
        select(WazuhManager).where(WazuhManager.id == org.wazuh_manager_id)
    )
    manager = result.scalar_one_or_none()
    if not manager:
        raise HTTPException(status_code=404, detail="Wazuh manager not found")

    wazuh_agents = await get_wazuh_agents(manager, db, group=org.slug)
    synced = 0
    for wa in wazuh_agents:
        result = await db.execute(
            select(OrganizationAgent).where(
                OrganizationAgent.organization_id == org.id,
                OrganizationAgent.wazuh_agent_id == wa["id"],
            )
        )
        agent = result.scalar_one_or_none()
        if not agent:
            agent = OrganizationAgent(
                organization_id=org.id,
                wazuh_agent_id=wa["id"],
                agent_name=wa.get("name", ""),
            )
            db.add(agent)

        agent.status = wa.get("status")
        agent.ip_address = wa.get("ip")
        os_info = wa.get("os", {})
        agent.os_platform = os_info.get("platform")
        agent.os_version = os_info.get("version")
        synced += 1

    await db.commit()
    return {"synced": synced}


@router.patch("/{agent_id}/type", response_model=AgentResponse)
async def update_agent_type(
    agent_id: UUID,
    body: AgentTypeUpdate,
    current_user: User = Depends(require_org_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(OrganizationAgent).where(OrganizationAgent.id == agent_id))
    agent = result.scalar_one_or_none()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    if current_user.role != "SUPER_ADMIN" and agent.organization_id != current_user.organization_id:
        raise HTTPException(status_code=403, detail="Forbidden")
    agent.agent_type = body.agent_type
    await db.commit()
    await db.refresh(agent)
    return agent


@router.delete("/{agent_id}", status_code=204)
async def delete_agent(
    agent_id: UUID,
    current_user: User = Depends(require_org_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(OrganizationAgent).where(OrganizationAgent.id == agent_id))
    agent = result.scalar_one_or_none()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    if current_user.role != "SUPER_ADMIN" and agent.organization_id != current_user.organization_id:
        raise HTTPException(status_code=403, detail="Forbidden")
    await db.delete(agent)
    await db.commit()
