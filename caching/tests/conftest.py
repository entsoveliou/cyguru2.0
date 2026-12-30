import os
import pytest
import pytest_asyncio
from testcontainers.redis import RedisContainer

_redis = RedisContainer("redis:7-alpine")


def pytest_configure(config):
    _redis.start()
    os.environ.update(
        {
            "REDIS_URL": f"redis://{_redis.get_container_host_ip()}:{_redis.get_exposed_port(6379)}/0",
            "JWT_SECRET_KEY": "test_jwt_secret_key_exactly_32ch",
            "INTERNAL_API_KEY": "test-internal-api-key",
            "CACHE_TTL_SECONDS": "5",
        }
    )


def pytest_unconfigure(config):
    _redis.stop()


@pytest_asyncio.fixture(scope="session")
async def client():
    from httpx import AsyncClient, ASGITransport
    from app.main import app

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac


@pytest_asyncio.fixture(autouse=True)
async def flush_redis():
    """Clear Redis before each test for isolation."""
    from app.redis_client import redis
    await redis.flushall()
    yield
    await redis.flushall()
