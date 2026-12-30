import hashlib
import secrets
from datetime import datetime, timedelta
from uuid import uuid4

import bcrypt
import pyotp
from jose import jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sqlalchemy.exc import IntegrityError

from app.database import AsyncSessionLocal
from app.models.db_models import User, UserRole, RefreshToken, Organization
from app.settings import settings


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_access_token(user: User) -> str:
    expire = datetime.utcnow() + timedelta(minutes=settings.access_token_expire_minutes)
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "role": user.role,
        "org": str(user.organization_id) if user.organization_id else None,
        "exp": expire,
        "iat": datetime.utcnow(),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


async def create_refresh_token(user: User, db: AsyncSession) -> str:
    raw_token = secrets.token_urlsafe(64)
    token_hash = hash_token(raw_token)
    expires = datetime.utcnow() + timedelta(days=settings.refresh_token_expire_days)

    refresh = RefreshToken(
        user_id=user.id,
        token_hash=token_hash,
        expires_at=expires,
    )
    db.add(refresh)
    await db.commit()
    return raw_token


async def rotate_refresh_token(raw_token: str, db: AsyncSession) -> tuple[User, str] | None:
    token_hash = hash_token(raw_token)
    result = await db.execute(
        select(RefreshToken).where(
            RefreshToken.token_hash == token_hash,
            RefreshToken.is_revoked == False,
            RefreshToken.expires_at > datetime.utcnow(),
        )
    )
    stored = result.scalar_one_or_none()
    if not stored:
        return None

    stored.is_revoked = True
    await db.flush()

    result = await db.execute(select(User).where(User.id == stored.user_id))
    user = result.scalar_one_or_none()
    if not user or not user.is_active:
        await db.rollback()
        return None

    new_raw = await create_refresh_token(user, db)
    return user, new_raw


def generate_mfa_secret() -> str:
    return pyotp.random_base32()


def get_mfa_qr_uri(email: str, secret: str) -> str:
    return pyotp.totp.TOTP(secret).provisioning_uri(name=email, issuer_name="Cyguru")


def verify_mfa_code(secret: str, code: str) -> bool:
    totp = pyotp.TOTP(secret)
    return totp.verify(code)


async def create_super_admin_if_not_exists() -> None:
    async with AsyncSessionLocal() as db:
        # Ensure a default organization exists (handle concurrent workers gracefully)
        org_result = await db.execute(select(Organization).where(Organization.slug == "default"))
        org = org_result.scalar_one_or_none()
        if not org:
            try:
                org = Organization(name="Default Organization", slug="default")
                db.add(org)
                await db.flush()
            except IntegrityError:
                await db.rollback()
                org_result = await db.execute(select(Organization).where(Organization.slug == "default"))
                org = org_result.scalar_one()

        # Create super admin if not present, or assign org if missing
        result = await db.execute(select(User).where(User.role == UserRole.SUPER_ADMIN))
        admin = result.scalar_one_or_none()
        if not admin:
            admin = User(
                email=settings.super_admin_email,
                hashed_password=hash_password(settings.super_admin_password),
                full_name=settings.super_admin_full_name,
                role=UserRole.SUPER_ADMIN,
                is_active=True,
                organization_id=org.id,
            )
            db.add(admin)
        elif not admin.organization_id:
            admin.organization_id = org.id

        await db.commit()
