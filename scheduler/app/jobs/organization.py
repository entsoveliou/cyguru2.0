import logging
from datetime import datetime
from sqlalchemy import text
from app.database import AsyncSessionLocal

logger = logging.getLogger(__name__)


async def check_expired_blacklists():
    """
    Remove alert blacklist entries past their expiry date.
    """
    logger.info("check_expired_blacklists: starting")
    async with AsyncSessionLocal() as db:
        try:
            result = await db.execute(
                text("""
                    DELETE FROM alert_blacklists
                    WHERE expires_at IS NOT NULL AND expires_at < NOW()
                    RETURNING id
                """)
            )
            removed = len(result.fetchall())
            await db.commit()
            if removed:
                logger.info(f"check_expired_blacklists: removed {removed} expired entries")
        except Exception as e:
            logger.error(f"check_expired_blacklists: {e}")
    logger.info("check_expired_blacklists: done")
