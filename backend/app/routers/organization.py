from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from uuid import UUID

from app.database import get_db
from app.middleware.auth import get_current_user, require_org_admin
from app.models.db_models import User, Organization, UserRole
from app.schemas.organization import (
    OrganizationResponse, OrganizationUpdate,
    UserCreate, UserUpdate, UserResponse,
)
from app.services.auth_service import hash_password
from app.services.email_service import send_welcome_email, get_smtp_for_org
from app.services.audit_service import write_audit

router = APIRouter()


@router.get("/me", response_model=OrganizationResponse)
async def get_my_organization(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if not current_user.organization_id:
        raise HTTPException(status_code=404, detail="No organization assigned")
    result = await db.execute(select(Organization).where(Organization.id == current_user.organization_id))
    org = result.scalar_one_or_none()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    return org


@router.patch("/me", response_model=OrganizationResponse)
async def update_my_organization(
    body: OrganizationUpdate,
    current_user: User = Depends(require_org_admin),
    db: AsyncSession = Depends(get_db),
):
    if not current_user.organization_id:
        raise HTTPException(status_code=404, detail="No organization assigned")
    result = await db.execute(select(Organization).where(Organization.id == current_user.organization_id))
    org = result.scalar_one_or_none()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    if body.name is not None:
        org.name = body.name
    await write_audit(db, current_user, "org.update", "organization", str(org.id))
    await db.commit()
    await db.refresh(org)
    return org


@router.get("/users", response_model=list[UserResponse])
async def list_org_users(
    current_user: User = Depends(require_org_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(User).where(User.organization_id == current_user.organization_id)
    )
    return result.scalars().all()


@router.post("/users", response_model=UserResponse, status_code=201)
async def create_org_user(
    body: UserCreate,
    current_user: User = Depends(require_org_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(User).where(User.email == body.email))
    if result.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Email already registered")

    if body.role == UserRole.SUPER_ADMIN:
        raise HTTPException(status_code=403, detail="Cannot create SUPER_ADMIN via org endpoint")

    user = User(
        email=body.email,
        hashed_password=hash_password(body.password),
        full_name=body.full_name,
        role=body.role,
        organization_id=current_user.organization_id,
    )
    db.add(user)
    await write_audit(db, current_user, "user.create", "user", user.id)
    await db.commit()
    await db.refresh(user)

    try:
        smtp_cfg = await get_smtp_for_org(current_user.organization_id, db)
        await send_welcome_email(user.email, user.full_name, smtp_cfg)
    except Exception:
        pass

    return user


@router.patch("/users/{user_id}", response_model=UserResponse)
async def update_org_user(
    user_id: UUID,
    body: UserUpdate,
    current_user: User = Depends(require_org_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user or user.organization_id != current_user.organization_id:
        raise HTTPException(status_code=404, detail="User not found")

    if body.full_name is not None:
        user.full_name = body.full_name
    if body.role is not None:
        if body.role == UserRole.SUPER_ADMIN:
            raise HTTPException(status_code=403, detail="Cannot assign SUPER_ADMIN role")
        user.role = body.role
    if body.is_active is not None:
        user.is_active = body.is_active

    await write_audit(db, current_user, "user.update", "user", str(user_id))
    await db.commit()
    await db.refresh(user)
    return user


@router.delete("/users/{user_id}", status_code=204)
async def delete_org_user(
    user_id: UUID,
    current_user: User = Depends(require_org_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user or user.organization_id != current_user.organization_id:
        raise HTTPException(status_code=404, detail="User not found")
    if user.id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot delete your own account")
    await write_audit(db, current_user, "user.delete", "user", str(user_id))
    await db.delete(user)
    await db.commit()
