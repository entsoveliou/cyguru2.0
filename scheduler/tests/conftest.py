import os
import pytest
import pytest_asyncio
from testcontainers.postgres import PostgresContainer
from testcontainers.redis import RedisContainer

_postgres = PostgresContainer("postgres:16-alpine")
_redis = RedisContainer("redis:7-alpine")


def pytest_configure(config):
    _postgres.start()
    _redis.start()

    import re
    raw_url = _postgres.get_connection_url()
    pg_url = re.sub(r"^postgresql(\+\w+)?://", "postgresql+asyncpg://", raw_url)
    os.environ.update(
        {
            "DATABASE_URL": pg_url,
            "REDIS_URL": f"redis://{_redis.get_container_host_ip()}:{_redis.get_exposed_port(6379)}/0",
            "JWT_SECRET_KEY": "test_jwt_secret_key_exactly_32ch",
            "INTERNAL_API_KEY": "test-internal-api-key",
            "ANALYSIS_MODE": "EXCEL_ONLY",
            "SMTP_HOST": "localhost",
            "SMTP_PORT": "1025",
            "ALERT_BOT_INTERVAL_SECONDS": "60",
            "DELETE_NON_MATCHED_AGENTS_INTERVAL_SECONDS": "30",
            "CHECK_EXPIRED_BLACKLISTS_INTERVAL_SECONDS": "400",
            "CHECK_DISCONNECTED_NEVER_INTERVAL_SECONDS": "86400",
            "REFRESH_WAZUH_CERTS_INTERVAL_SECONDS": "120",
        }
    )


def pytest_unconfigure(config):
    _postgres.stop()
    _redis.stop()


@pytest_asyncio.fixture(scope="session")
async def client():
    from httpx import AsyncClient, ASGITransport
    from app.main import app
    from app.scheduler import scheduler, setup_scheduler

    # ASGITransport does not trigger ASGI lifespan — start scheduler manually
    setup_scheduler()
    scheduler.start()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac

    scheduler.shutdown(wait=False)
