import httpx
from datetime import datetime, timedelta
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from cryptography.fernet import Fernet
from app.models.db_models import WazuhManager, WazuhAuthToken
from app.settings import settings
import logging

logger = logging.getLogger(__name__)

# Fernet key is derived from the JWT secret — same .env, no extra config
import base64, hashlib
_fernet_key = base64.urlsafe_b64encode(hashlib.sha256(settings.jwt_secret_key.encode()).digest())
_fernet = Fernet(_fernet_key)


def encrypt(value: str) -> str:
    return _fernet.encrypt(value.encode()).decode()


def decrypt(value: str) -> str:
    return _fernet.decrypt(value.encode()).decode()


async def get_wazuh_token(manager: WazuhManager, db: AsyncSession) -> str:
    result = await db.execute(
        select(WazuhAuthToken).where(
            WazuhAuthToken.manager_id == manager.id,
            WazuhAuthToken.expires_at > datetime.utcnow(),
        ).order_by(WazuhAuthToken.created_at.desc())
    )
    existing = result.scalar_one_or_none()
    if existing:
        return existing.token

    return await _refresh_wazuh_token(manager, db)


async def _refresh_wazuh_token(manager: WazuhManager, db: AsyncSession) -> str:
    api_password = decrypt(manager.api_password_encrypted)
    base_url = f"https://{manager.internal_ip}:{manager.api_port}"

    async with httpx.AsyncClient(verify=False, timeout=10.0) as client:
        response = await client.get(
            f"{base_url}/security/user/authenticate",
            auth=(manager.api_username, api_password),
        )
        response.raise_for_status()
        token = response.json()["data"]["token"]

    new_token = WazuhAuthToken(
        manager_id=manager.id,
        token=token,
        expires_at=datetime.utcnow() + timedelta(seconds=900),
    )
    db.add(new_token)
    await db.commit()
    return token


async def get_wazuh_agents(manager: WazuhManager, db: AsyncSession, group: str | None = None) -> list[dict]:
    token = await get_wazuh_token(manager, db)
    base_url = f"https://{manager.internal_ip}:{manager.api_port}"
    params = {"limit": 500}
    if group:
        params["group"] = group

    async with httpx.AsyncClient(verify=False, timeout=15.0) as client:
        response = await client.get(
            f"{base_url}/agents",
            headers={"Authorization": f"Bearer {token}"},
            params=params,
        )
        response.raise_for_status()
        return response.json()["data"]["affected_items"]


async def create_wazuh_group(manager: WazuhManager, group_name: str, db: AsyncSession) -> None:
    token = await get_wazuh_token(manager, db)
    base_url = f"https://{manager.internal_ip}:{manager.api_port}"

    async with httpx.AsyncClient(verify=False, timeout=10.0) as client:
        response = await client.post(
            f"{base_url}/groups",
            headers={"Authorization": f"Bearer {token}"},
            json={"group_id": group_name},
        )
        response.raise_for_status()
