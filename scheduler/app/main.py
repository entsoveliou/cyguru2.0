from contextlib import asynccontextmanager
from fastapi import FastAPI
from app.scheduler import scheduler, setup_scheduler
from app.admin.ui import router as admin_router, restore_overrides_from_redis


@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_scheduler()
    scheduler.start()
    await restore_overrides_from_redis()
    yield
    scheduler.shutdown(wait=False)


app = FastAPI(
    title="Cyguru Scheduler",
    version="2.0.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
)

app.include_router(admin_router)


@app.get("/health")
async def health():
    jobs = scheduler.get_jobs()
    return {
        "status": "ok",
        "scheduler_running": scheduler.running,
        "jobs": len(jobs),
    }
