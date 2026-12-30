import logging
from sqlalchemy import text
from app.database import AsyncSessionLocal
from app.services.wazuh_service import get_all_managers, get_wazuh_agents

logger = logging.getLogger(__name__)


async def delete_non_matched_agents():
    """
    Remove agents in DB that no longer exist in Wazuh for the same org.
    """
    logger.info("delete_non_matched_agents: starting")
    async with AsyncSessionLocal() as db:
        try:
            managers = await get_all_managers(db)
            for manager in managers:
                try:
                    wazuh_ids = {a["id"] for a in await get_wazuh_agents(manager, db)}
                    result = await db.execute(
                        text("""
                            SELECT organization_agents.id, organization_agents.wazuh_agent_id FROM organization_agents
                            JOIN organizations ON organization_agents.organization_id = organizations.id
                            WHERE organizations.wazuh_manager_id = :mid
                        """),
                        {"mid": str(manager["id"])},
                    )
                    rows = result.fetchall()
                    removed = 0
                    for row_id, wazuh_id in rows:
                        if wazuh_id not in wazuh_ids:
                            await db.execute(
                                text("DELETE FROM organization_agents WHERE id = :id"),
                                {"id": str(row_id)},
                            )
                            removed += 1
                    await db.commit()
                    if removed:
                        logger.info(f"delete_non_matched_agents: removed {removed} orphaned agents for manager {manager['internal_ip']}")
                except Exception as e:
                    logger.error(f"delete_non_matched_agents: error for manager {manager['internal_ip']}: {e}")
        except Exception as e:
            logger.error(f"delete_non_matched_agents: unhandled error: {e}")
    logger.info("delete_non_matched_agents: done")


async def check_disconnected_never():
    """
    Email org admins about agents that have never connected.
    """
    logger.info("check_disconnected_never: starting")
    async with AsyncSessionLocal() as db:
        try:
            result = await db.execute(
                text("""
                    SELECT a.agent_name, u.email, u.full_name
                    FROM organization_agents a
                    JOIN organizations o ON a.organization_id = o.id
                    JOIN users u ON u.organization_id = o.id
                    WHERE a.last_seen IS NULL AND u.role = 'ORG_ADMIN'
                """)
            )
            rows = result.fetchall()
            if rows:
                from app.services.email_service import send_email
                grouped: dict[str, list[str]] = {}
                for agent_name, email, full_name in rows:
                    if email not in grouped:
                        grouped[email] = []
                    grouped[email].append(agent_name)

                for email, agents in grouped.items():
                    agent_list = "".join(f"<li>{a}</li>" for a in agents)
                    html = f"<p>The following agents have never connected to Wazuh:</p><ul>{agent_list}</ul>"
                    await send_email(email, "Cyguru — Agents Never Connected", html)
        except Exception as e:
            logger.error(f"check_disconnected_never: {e}")
    logger.info("check_disconnected_never: done")
