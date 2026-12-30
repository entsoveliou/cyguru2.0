import json
import redis.asyncio as aioredis
from app.settings import settings

_redis: aioredis.Redis | None = None


async def get_redis() -> aioredis.Redis:
    global _redis
    if _redis is None:
        _redis = aioredis.from_url(settings.redis_url, decode_responses=True)
    return _redis


async def cache_get(key: str) -> dict | None:
    r = await get_redis()
    val = await r.get(key)
    return json.loads(val) if val else None


async def cache_set(key: str, data: dict, ttl: int = 3600) -> None:
    r = await get_redis()
    await r.set(key, json.dumps(data), ex=ttl)


async def cache_ttl(key: str) -> int:
    r = await get_redis()
    return await r.ttl(key)
