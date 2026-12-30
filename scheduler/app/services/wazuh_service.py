import base64, hashlib
import httpx
from datetime import datetime, timedelta
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession
from cryptography.fernet import Fernet
from app.settings import settings

_fernet_key = base64.urlsafe_b64encode(hashlib.sha256(settings.jwt_secret_key.encode()).digest())
_fernet = Fernet(_fernet_key)


def decrypt(value: str) -> str:
    return _fernet.decrypt(value.encode()).decode()


async def get_all_managers(db: AsyncSession) -> list:
    result = await db.execute(text("SELECT * FROM wazuh_managers"))
    rows = result.mappings().fetchall()
    return [dict(r) for r in rows]


async def get_wazuh_agents(manager: dict, db: AsyncSession) -> list[dict]:
    token = await _get_token(manager, db)
    base_url = f"https://{manager['internal_ip']}:{manager['api_port']}"

    async with httpx.AsyncClient(verify=False, timeout=15.0) as client:
        response = await client.get(
            f"{base_url}/agents",
            headers={"Authorization": f"Bearer {token}"},
            params={"limit": 500},
        )
        response.raise_for_status()
        return response.json()["data"]["affected_items"]


async def _get_token(manager: dict, db: AsyncSession) -> str:
    result = await db.execute(
        text("""
            SELECT token FROM wazuh_auth_tokens
            WHERE manager_id = :mid AND expires_at > NOW()
            ORDER BY created_at DESC LIMIT 1
        """),
        {"mid": str(manager["id"])},
    )
    row = result.fetchone()
    if row:
        return row[0]

    api_password = decrypt(manager["api_password_encrypted"])
    base_url = f"https://{manager['internal_ip']}:{manager['api_port']}"

    async with httpx.AsyncClient(verify=False, timeout=10.0) as client:
        response = await client.get(
            f"{base_url}/security/user/authenticate",
            auth=(manager["api_username"], api_password),
        )
        response.raise_for_status()
        token = response.json()["data"]["token"]

    expires = datetime.utcnow() + timedelta(seconds=900)
    await db.execute(
        text("""
            INSERT INTO wazuh_auth_tokens (id, manager_id, token, expires_at, created_at)
            VALUES (gen_random_uuid(), :mid, :token, :exp, NOW())
        """),
        {"mid": str(manager["id"]), "token": token, "exp": expires},
    )
    await db.commit()
    return token
