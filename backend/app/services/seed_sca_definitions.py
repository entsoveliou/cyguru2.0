"""
Seed the SCACheckDefinition table from sca_seed.json.

The JSON is generated from all 62 Wazuh SCA YAML policy files using parse_sca.py.
It covers 1681 unique check titles across all supported operating systems
(Windows 10/11/Server, Ubuntu, Debian, RHEL, CentOS, Rocky, Alma, Amazon Linux,
macOS, Oracle Linux, SLES, Solaris, plus middleware: MySQL, PostgreSQL, MongoDB,
Apache, Nginx, IIS, SQL Server).

Matching strategy: title_keywords is set to the exact check title from Wazuh's
YAML files. Since Wazuh returns the identical title string in its SCA API, this
achieves an exact case-insensitive match.

Re-seeding: if DB count < len(seed data), old data is wiped and re-seeded.
A PostgreSQL advisory lock prevents both Uvicorn workers from seeding concurrently.
"""
import json
import os
import logging

from sqlalchemy import delete, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import func, select

from app.models.knowledge_models import SCACheckDefinition

logger = logging.getLogger(__name__)

_SEED_FILE = os.path.join(os.path.dirname(__file__), "sca_seed.json")


def _load_checks() -> list[dict]:
    try:
        with open(_SEED_FILE, encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:
        logger.error("Failed to load sca_seed.json: %s", exc)
        return []


CHECKS: list[dict] = _load_checks()

# Arbitrary stable advisory lock ID for SCA seeding (must not clash with other locks)
_ADVISORY_LOCK_ID = 0xCAFE5CA1


async def seed_sca_definitions(db: AsyncSession) -> None:
    if not CHECKS:
        logger.warning("SCA seed data is empty — skipping")
        return

    # Fast-path: check without acquiring lock
    count = (await db.execute(select(func.count()).select_from(SCACheckDefinition))).scalar() or 0
    if count >= len(CHECKS):
        return

    # Acquire per-transaction advisory lock — only one worker proceeds
    await db.execute(text(f"SELECT pg_advisory_xact_lock({_ADVISORY_LOCK_ID})"))

    # Re-check inside the lock (second worker will see count already populated)
    count = (await db.execute(select(func.count()).select_from(SCACheckDefinition))).scalar() or 0
    if count >= len(CHECKS):
        return

    print(f"[seed_sca] Seeding {len(CHECKS)} SCA definitions (had {count})...")

    # Wipe any stale/partial data
    if count > 0:
        await db.execute(delete(SCACheckDefinition))
        await db.commit()

    # Insert in batches of 250 using on_conflict_do_nothing for safety
    BATCH = 250
    for i in range(0, len(CHECKS), BATCH):
        stmt = pg_insert(SCACheckDefinition).values(CHECKS[i : i + BATCH])
        stmt = stmt.on_conflict_do_nothing(index_elements=["title_keywords"])
        await db.execute(stmt)
    await db.commit()

    final = (await db.execute(select(func.count()).select_from(SCACheckDefinition))).scalar() or 0
    print(f"[seed_sca] Done — {final} SCA definitions in DB")
