import redis.asyncio as aioredis
import json
from app.settings import settings

_pool = aioredis.ConnectionPool.from_url(settings.redis_url, decode_responses=True)
redis = aioredis.Redis(connection_pool=_pool)


async def get_cached(key: str) -> dict | None:
    raw = await redis.get(key)
    if raw:
        return json.loads(raw)
    return None


async def set_cached(key: str, data: dict, ttl: int | None = None) -> None:
    ttl = ttl or settings.cache_ttl_seconds
    await redis.setex(key, ttl, json.dumps(data))


async def invalidate(key: str) -> None:
    await redis.delete(key)
