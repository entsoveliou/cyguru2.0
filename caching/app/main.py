from fastapi import FastAPI
from app.routers.security_events import router as security_router

app = FastAPI(
    title="Cyguru Caching Service",
    version="2.0.0",
    description="Redis-backed OpenSearch query cache",
)

app.include_router(security_router, prefix="/api/cache", tags=["Cache"])


@app.get("/health")
async def health():
    from app.redis_client import redis
    try:
        await redis.ping()
        return {"status": "ok", "redis": "connected"}
    except Exception:
        return {"status": "degraded", "redis": "disconnected"}
