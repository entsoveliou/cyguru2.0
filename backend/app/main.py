from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from sqlalchemy import text
from app.database import engine, Base, AsyncSessionLocal
from app.knowledge_database import knowledge_engine, KnowledgeBase, KnowledgeSessionLocal
from app.settings import settings
from app.services.auth_service import create_super_admin_if_not_exists
from app.services.seed_triage_config import seed as seed_triage, seed_playbooks
from app.services.seed_vuln_definitions import seed_vuln_definitions
from app.services.seed_sca_definitions import seed_sca_definitions
from app.services.seed_investigation_templates import seed_investigation_templates
from app.routers import auth, agents, alerts, organization, admin, wazuh, chat, email, notifications, redis_ui, integrations, audit, incidents
from app.routers import internal as internal_router
from app.routers import scheduler_proxy


async def _init_db(eng, base, lock_id: int) -> None:
    """Create all tables for the given engine under a transaction-level advisory lock."""
    async with eng.begin() as conn:
        # pg_advisory_xact_lock is released automatically when the transaction ends
        await conn.execute(text(f"SELECT pg_advisory_xact_lock({lock_id})"))
        try:
            await conn.run_sync(base.metadata.create_all)
        except Exception as exc:
            if "already exists" not in str(exc) and "UniqueViolation" not in str(exc):
                raise


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialise both databases (advisory locks prevent worker races)
    await _init_db(engine, Base, 123456789)
    await _init_db(knowledge_engine, KnowledgeBase, 123456790)

    # Add L1 report columns to incidents if they don't exist yet (idempotent migration)
    _l1_columns = [
        ("l1_threat_type",       "VARCHAR(100)"),
        ("l1_kill_chain_phase",  "VARCHAR(100)"),
        ("l1_affected_assets",   "TEXT"),
        ("l1_indicators",        "TEXT"),
        ("l1_immediate_actions", "TEXT"),
        ("l1_escalate_to_l2",    "BOOLEAN DEFAULT FALSE"),
        ("l1_summary",           "TEXT"),
    ]
    async with engine.begin() as conn:
        for col_name, col_type in _l1_columns:
            try:
                await conn.execute(
                    text(f"ALTER TABLE incidents ADD COLUMN IF NOT EXISTS {col_name} {col_type}")
                )
            except Exception:
                pass  # column already exists or table doesn't exist yet — both fine

    await create_super_admin_if_not_exists()

    # Seed Cyguru proprietary knowledge into the knowledge DB
    async with KnowledgeSessionLocal() as db:
        await seed_triage(db)
        await seed_playbooks(db)
        await seed_vuln_definitions(db)
        await seed_sca_definitions(db)
        await seed_investigation_templates(db)

    yield
    await engine.dispose()
    await knowledge_engine.dispose()


app = FastAPI(
    title="Cyguru API",
    version="2.0.0",
    description="Cyguru Security Platform — Backend API",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router,         prefix="/api/v1/auth",         tags=["Auth"])
app.include_router(organization.router, prefix="/api/v1/organization",  tags=["Organization"])
app.include_router(agents.router,       prefix="/api/v1/agents",        tags=["Agents"])
app.include_router(alerts.router,       prefix="/api/v1/alerts",        tags=["Alerts"])
app.include_router(wazuh.router,        prefix="/api/v1/wazuh",         tags=["Wazuh"])
app.include_router(admin.router,        prefix="/api/v1/admin",         tags=["Admin"])
app.include_router(chat.router,         prefix="/api/v1/chat",          tags=["Chat"])
app.include_router(email.router,         prefix="/api/v1/email",         tags=["Email"])
app.include_router(notifications.router,  prefix="/api/v1/notifications",  tags=["Notifications"])
app.include_router(redis_ui.router,       prefix="/api/v1/redis",          tags=["Redis"])
app.include_router(integrations.router,   prefix="/api/v1/integrations",   tags=["Integrations"])
app.include_router(audit.router,              prefix="/api/v1/admin/audit-logs",  tags=["Audit"])
app.include_router(incidents.router,          prefix="/api/v1/incidents",          tags=["Incidents"])
app.include_router(internal_router.router,    prefix="/api/v1/internal",           tags=["Internal"], include_in_schema=False)
app.include_router(scheduler_proxy.router,    prefix="/api/v1/scheduler",          tags=["Scheduler"])


@app.get("/health")
@app.get("/api/health")
async def health():
    return {"status": "ok", "version": "2.0.0"}
