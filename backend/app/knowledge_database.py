"""
Separate SQLAlchemy engine for the Cyguru Knowledge DB (cyguru_knowledge).

This database holds Cyguru's proprietary data — triage rules, playbooks,
escalation notes — and is intentionally isolated from the per-organisation DB.

Future migration path:
  Replace KnowledgeSessionLocal usage in triage_service.py with an authenticated
  HTTP call to api.cyguru.io once the cloud knowledge API is available.
"""
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase

from app.settings import settings

knowledge_engine = create_async_engine(
    settings.knowledge_database_url,
    echo=False,
    pool_pre_ping=True,
    pool_size=5,
    max_overflow=10,
)

KnowledgeSessionLocal = async_sessionmaker(
    knowledge_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
    autocommit=False,
)


class KnowledgeBase(DeclarativeBase):
    pass


async def get_knowledge_db() -> AsyncSession:
    async with KnowledgeSessionLocal() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()
