"""
Backend integration test configuration.

Uses testcontainers to spin up real Postgres + Redis containers.
Environment variables are set before the app module is imported so that
pydantic-settings picks them up correctly.
"""
import os
import asyncio
import pytest
import pytest_asyncio
from testcontainers.postgres import PostgresContainer
from testcontainers.redis import RedisContainer

# ── Start containers synchronously via pytest_configure hook ─────────────────
# This runs before any test module imports, ensuring settings reads the right URLs.

_postgres = PostgresContainer("postgres:16-alpine")
_redis = RedisContainer("redis:7-alpine")


def pytest_configure(config):
    _postgres.start()
    _redis.start()

    import re
    raw_url = _postgres.get_connection_url()
    # testcontainers ≥4.x may return postgresql+psycopg2:// — normalise to asyncpg
    pg_url = re.sub(r"^postgresql(\+\w+)?://", "postgresql+asyncpg://", raw_url)

    os.environ.update(
        {
            "DATABASE_URL": pg_url,
            # Share the same test Postgres for the knowledge DB — tables are distinct,
            # separation only matters in production (where it points to cyguru_knowledge).
            "KNOWLEDGE_DATABASE_URL": pg_url,
            "REDIS_URL": f"redis://{_redis.get_container_host_ip()}:{_redis.get_exposed_port(6379)}/0",
            "JWT_SECRET_KEY": "test_jwt_secret_key_exactly_32ch",
            "INTERNAL_API_KEY": "test-internal-api-key",
            "SUPER_ADMIN_EMAIL": "admin@cyguru.dev",
            "SUPER_ADMIN_PASSWORD": "TestAdmin123!",
            "SUPER_ADMIN_FULL_NAME": "Test Admin",
            "ANALYSIS_MODE": "EXCEL_ONLY",
            "SMTP_HOST": "mailpit",
            "SMTP_PORT": "1025",
            "CORS_ORIGINS": "http://localhost:3000",
            "REDIS_PASSWORD": "",
            "CACHING_SERVICE_URL": "http://localhost:8002",
            "SCHEDULER_SERVICE_URL": "http://localhost:8001",
            "WAZUH_API_PASSWORD": "test",
            "WAZUH_OPENSEARCH_PASSWORD": "test",
        }
    )


def pytest_unconfigure(config):
    _postgres.stop()
    _redis.stop()


# ── App fixtures ─────────────────────────────────────────────────────────────

@pytest_asyncio.fixture(scope="session")
async def setup_db():
    """Create all tables once for the test session (org DB + knowledge DB)."""
    from app.database import engine, Base
    import app.models.db_models  # noqa: F401 — registers all ORM models with Base
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    await engine.dispose()

    # Knowledge DB uses the same Postgres in tests (KNOWLEDGE_DATABASE_URL == DATABASE_URL)
    try:
        from app.knowledge_database import knowledge_engine, KnowledgeBase
        import app.models.knowledge_models  # noqa: F401
        async with knowledge_engine.begin() as conn:
            await conn.run_sync(KnowledgeBase.metadata.drop_all)
            await conn.run_sync(KnowledgeBase.metadata.create_all)
        await knowledge_engine.dispose()
    except Exception:
        pass  # knowledge DB optional for tests that don't use it


@pytest_asyncio.fixture(scope="session")
async def client(setup_db):
    """Unauthenticated test client. Also seeds the super admin."""
    from httpx import AsyncClient, ASGITransport
    from app.main import app
    from app.services.auth_service import create_super_admin_if_not_exists

    await create_super_admin_if_not_exists()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac


@pytest_asyncio.fixture(scope="session")
async def admin_token(client):
    """Access token for the super admin account."""
    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@cyguru.dev", "password": "TestAdmin123!"},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


@pytest_asyncio.fixture(scope="session")
async def admin_client(admin_token):
    """Authenticated test client with super-admin JWT."""
    from httpx import AsyncClient, ASGITransport
    from app.main import app

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
        headers={"Authorization": f"Bearer {admin_token}"},
    ) as ac:
        yield ac


@pytest_asyncio.fixture(scope="session")
async def test_org(admin_client):
    """Create a test organization once per session."""
    resp = await admin_client.post(
        "/api/v1/admin/organizations",
        json={"name": "Test Corp", "slug": "test-corp"},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


@pytest_asyncio.fixture(scope="session")
async def test_user(admin_client, test_org):
    """Create an ORG_ADMIN user in the test organization."""
    resp = await admin_client.post(
        "/api/v1/admin/users",
        json={
            "email": "orgadmin@test.com",
            "password": "OrgAdmin123!",
            "full_name": "Org Admin",
            "role": "ORG_ADMIN",
            "organization_id": test_org["id"],
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


@pytest_asyncio.fixture(scope="session")
async def org_admin_token(client, test_user):
    """Access token for the ORG_ADMIN test user."""
    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "orgadmin@test.com", "password": "OrgAdmin123!"},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


@pytest_asyncio.fixture(scope="session")
async def org_client(org_admin_token):
    """Authenticated test client for org admin user."""
    from httpx import AsyncClient, ASGITransport
    from app.main import app

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
        headers={"Authorization": f"Bearer {org_admin_token}"},
    ) as ac:
        yield ac


# ── Wazuh fixtures ────────────────────────────────────────────────────────────

@pytest_asyncio.fixture(scope="session")
async def wazuh_manager(admin_client):
    """Create a Wazuh manager for endpoint tests."""
    resp = await admin_client.post(
        "/api/v1/admin/wazuh-managers",
        json={
            "name": "Integration Test Manager",
            "internal_ip": "10.99.0.1",
            "opensearch_ip": "10.99.0.2",
            "api_username": "wazuh-wui",
            "api_password": "TestPass123!",
            "opensearch_username": "admin",
            "opensearch_password": "TestPass123!",
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


@pytest_asyncio.fixture(scope="session")
async def wazuh_org(admin_client, wazuh_manager):
    """A dedicated org with a Wazuh manager assigned, plus an analyst user."""
    org_resp = await admin_client.post(
        "/api/v1/admin/organizations",
        json={"name": "Wazuh Test Corp", "slug": "wazuh-test-corp", "wazuh_manager_id": wazuh_manager["id"]},
    )
    assert org_resp.status_code == 201, org_resp.text
    org = org_resp.json()

    user_resp = await admin_client.post(
        "/api/v1/admin/users",
        json={
            "email": "wazuhanalyst@test.com",
            "password": "Analyst123!",
            "full_name": "Wazuh Analyst",
            "role": "ORG_ADMIN",
            "organization_id": org["id"],
        },
    )
    assert user_resp.status_code == 201, user_resp.text
    return {"org": org, "user": user_resp.json()}


@pytest_asyncio.fixture(scope="session")
async def wazuh_org_client(client, wazuh_org):
    """Authenticated client for the org that has a Wazuh manager assigned."""
    from httpx import AsyncClient, ASGITransport
    from app.main import app

    login = await client.post(
        "/api/v1/auth/login",
        json={"email": "wazuhanalyst@test.com", "password": "Analyst123!"},
    )
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
        headers={"Authorization": f"Bearer {token}"},
    ) as ac:
        yield ac
