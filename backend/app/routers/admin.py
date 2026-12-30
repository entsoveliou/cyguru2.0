from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from uuid import UUID
from typing import Optional

from app.database import get_db
from app.middleware.auth import require_super_admin, require_analyst
from app.models.db_models import User, Organization, WazuhManager, OrganizationAgent
from app.schemas.organization import (
    OrganizationCreate, OrganizationResponse,
    UserCreate, UserResponse,
    WazuhManagerCreate, WazuhManagerResponse,
)
from app.services.auth_service import hash_password
from app.services.wazuh_service import encrypt
from app.services.audit_service import write_audit

router = APIRouter()


# ── Organizations ────────────────────────────────────────────────────────────

@router.get("/organizations", response_model=list[OrganizationResponse])
async def list_organizations(
    current_user=Depends(require_super_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Organization))
    return result.scalars().all()


@router.post("/organizations", response_model=OrganizationResponse, status_code=201)
async def create_organization(
    body: OrganizationCreate,
    current_user=Depends(require_super_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Organization).where(Organization.slug == body.slug))
    if result.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Slug already taken")

    org = Organization(name=body.name, slug=body.slug, wazuh_manager_id=body.wazuh_manager_id)
    db.add(org)
    await write_audit(db, current_user, "org.create", "organization", org.id)
    await db.commit()
    await db.refresh(org)
    return org


@router.patch("/organizations/{org_id}", response_model=OrganizationResponse)
async def update_organization(
    org_id: UUID,
    body: dict,
    current_user=Depends(require_super_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Organization).where(Organization.id == org_id))
    org = result.scalar_one_or_none()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    for field in ("name", "is_active", "wazuh_manager_id"):
        if field in body:
            setattr(org, field, body[field])
    await write_audit(db, current_user, "org.update", "organization", str(org_id))
    await db.commit()
    await db.refresh(org)
    return org


# ── Users ────────────────────────────────────────────────────────────────────

@router.get("/users", response_model=list[UserResponse])
async def list_all_users(
    current_user=Depends(require_super_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(User))
    return result.scalars().all()


@router.post("/users", response_model=UserResponse, status_code=201)
async def create_user(
    body: UserCreate,
    current_user=Depends(require_super_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(User).where(User.email == body.email))
    if result.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Email already registered")

    user = User(
        email=body.email,
        hashed_password=hash_password(body.password),
        full_name=body.full_name,
        role=body.role,
        organization_id=body.organization_id,
    )
    db.add(user)
    await write_audit(db, current_user, "user.create", "user", user.id)
    await db.commit()
    await db.refresh(user)
    return user


class UserPatch(BaseModel):
    is_active: Optional[bool] = None
    full_name: Optional[str] = None
    role: Optional[str] = None


@router.patch("/users/{user_id}", response_model=UserResponse)
async def patch_user(
    user_id: UUID,
    body: UserPatch,
    current_user=Depends(require_super_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if body.is_active is not None:
        user.is_active = body.is_active
    if body.full_name is not None:
        user.full_name = body.full_name.strip()
    if body.role is not None:
        user.role = body.role
    await write_audit(db, current_user, "user.update", "user", user_id)
    await db.commit()
    await db.refresh(user)
    return user


@router.delete("/users/{user_id}", status_code=204)
async def delete_user_admin(
    user_id: UUID,
    current_user=Depends(require_super_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    await write_audit(db, current_user, "user.delete", "user", user_id)
    await db.delete(user)
    await db.commit()


# ── Wazuh Managers ───────────────────────────────────────────────────────────

@router.get("/wazuh-managers", response_model=list[WazuhManagerResponse])
async def list_wazuh_managers(
    current_user=Depends(require_super_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(WazuhManager))
    return result.scalars().all()


@router.post("/wazuh-managers", response_model=WazuhManagerResponse, status_code=201)
async def create_wazuh_manager(
    body: WazuhManagerCreate,
    current_user=Depends(require_super_admin),
    db: AsyncSession = Depends(get_db),
):
    manager = WazuhManager(
        name=body.name,
        internal_ip=body.internal_ip,
        external_ip=body.external_ip,
        opensearch_ip=body.opensearch_ip,
        api_port=body.api_port,
        opensearch_port=body.opensearch_port,
        api_username=body.api_username,
        api_password_encrypted=encrypt(body.api_password),
        opensearch_username=body.opensearch_username,
        opensearch_password_encrypted=encrypt(body.opensearch_password),
    )
    db.add(manager)
    await write_audit(db, current_user, "wazuh_manager.create", "wazuh_manager", manager.id)
    await db.commit()
    await db.refresh(manager)
    return manager


@router.patch("/wazuh-managers/{manager_id}", response_model=WazuhManagerResponse)
async def update_wazuh_manager(
    manager_id: UUID,
    body: dict,
    current_user=Depends(require_super_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(WazuhManager).where(WazuhManager.id == manager_id))
    manager = result.scalar_one_or_none()
    if not manager:
        raise HTTPException(status_code=404, detail="Manager not found")

    allowed = ("name", "internal_ip", "external_ip", "opensearch_ip", "api_port", "opensearch_port",
               "api_username", "opensearch_username")
    for field in allowed:
        if field in body and body[field] is not None:
            setattr(manager, field, body[field])

    if "api_password" in body and body["api_password"]:
        manager.api_password_encrypted = encrypt(body["api_password"])
    if "opensearch_password" in body and body["opensearch_password"]:
        manager.opensearch_password_encrypted = encrypt(body["opensearch_password"])

    await write_audit(db, current_user, "wazuh_manager.update", "wazuh_manager", str(manager_id))
    await db.commit()
    await db.refresh(manager)
    return manager


@router.delete("/wazuh-managers/{manager_id}", status_code=204)
async def delete_wazuh_manager(
    manager_id: UUID,
    current_user=Depends(require_super_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(WazuhManager).where(WazuhManager.id == manager_id))
    manager = result.scalar_one_or_none()
    if not manager:
        raise HTTPException(status_code=404, detail="Manager not found")
    await write_audit(db, current_user, "wazuh_manager.delete", "wazuh_manager", str(manager_id))
    await db.delete(manager)
    await db.commit()


# ── Stats ────────────────────────────────────────────────────────────────────

@router.get("/stats")
async def platform_stats(
    current_user=Depends(require_super_admin),
    db: AsyncSession = Depends(get_db),
):
    org_count = await db.execute(select(func.count()).select_from(Organization))
    user_count = await db.execute(select(func.count()).select_from(User))
    agent_count = await db.execute(select(func.count()).select_from(OrganizationAgent))
    return {
        "organizations": org_count.scalar(),
        "users": user_count.scalar(),
        "agents": agent_count.scalar(),
    }


@router.get("/org-stats")
async def org_stats(
    current_user=Depends(require_super_admin),
    db: AsyncSession = Depends(get_db),
):
    """Same as /stats but alias for consistency."""
    return await platform_stats(current_user=current_user, db=db)


@router.get("/role-stats")
async def role_stats(
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(User.role, func.count(User.id)).group_by(User.role)
    )
    return [{"role": row[0], "count": row[1]} for row in result.all()]
