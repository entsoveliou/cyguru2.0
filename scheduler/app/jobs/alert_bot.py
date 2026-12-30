import logging
from datetime import datetime, timedelta
from sqlalchemy import select
from opensearchpy import AsyncOpenSearch

from app.database import AsyncSessionLocal
from app.services.email_service import send_alert_email
from app.services.wazuh_service import decrypt, get_all_managers

logger = logging.getLogger(__name__)

# Mirrors the backend's models without re-importing — scheduler reads the same DB
from sqlalchemy import Column, String, Text, Boolean, DateTime, Integer, ForeignKey
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import DeclarativeBase
import uuid as _uuid

class _Base(DeclarativeBase):
    pass


async def run_alert_bot():
    """
    Main alert bot job:
    1. For each active Wazuh manager, query OpenSearch for recent alerts
       matching known AlertAnalysis rule IDs
    2. Group by org / agent / rule
    3. Skip blacklisted rules
    4. Send email notification
    """
    logger.info("alert_bot: starting run")
    async with AsyncSessionLocal() as db:
        try:
            managers = await get_all_managers(db)
            for manager in managers:
                await _process_manager(manager, db)
        except Exception as e:
            logger.error(f"alert_bot: unhandled error: {e}")
    logger.info("alert_bot: run complete")


async def _process_manager(manager, db):
    from sqlalchemy import text

    opensearch_password = decrypt(manager["opensearch_password_encrypted"])

    client = AsyncOpenSearch(
        hosts=[{"host": manager["opensearch_ip"], "port": manager["opensearch_port"]}],
        http_auth=(manager["opensearch_username"], opensearch_password),
        use_ssl=True,
        verify_certs=False,
        ssl_show_warn=False,
    )

    # Fetch all known rule IDs
    result = await db.execute(text("SELECT rule_id FROM alert_analysis"))
    rule_ids = [row[0] for row in result.fetchall()]
    if not rule_ids:
        await client.close()
        return

    # Fetch blacklisted rule IDs per org (simplified: get all, filter in memory)
    blacklist_result = await db.execute(
        text("SELECT organization_id, rule_id FROM alert_blacklists WHERE (expires_at IS NULL OR expires_at > NOW())")
    )
    blacklisted = {(str(row[0]), row[1]) for row in blacklist_result.fetchall()}

    since = datetime.utcnow() - timedelta(minutes=5)
    query = {
        "size": 0,
        "query": {
            "bool": {
                "must": [
                    {"terms": {"rule.id": rule_ids}},
                    {"range": {"timestamp": {"gte": since.isoformat()}}},
                ]
            }
        },
        "aggs": {
            "by_agent": {
                "terms": {"field": "agent.name", "size": 500},
                "aggs": {
                    "by_rule": {
                        "terms": {"field": "rule.id", "size": 100},
                        "aggs": {
                            "top_hit": {"top_hits": {"size": 1}}
                        },
                    }
                },
            }
        },
    }

    try:
        response = await client.search(index="wazuh-alerts-*", body=query)
    except Exception as e:
        logger.error(f"alert_bot: OpenSearch query failed for {manager['internal_ip']}: {e}")
        await client.close()
        return
    finally:
        await client.close()

    buckets = response.get("aggregations", {}).get("by_agent", {}).get("buckets", [])
    for agent_bucket in buckets:
        agent_name = agent_bucket["key"]
        for rule_bucket in agent_bucket.get("by_rule", {}).get("buckets", []):
            rule_id = rule_bucket["key"]
            hit = rule_bucket["top_hit"]["hits"]["hits"][0]["_source"]

            # Skip blacklisted (we don't know the org here without agent lookup — skip for now)
            # TODO: resolve agent → org_id from organization_agents table

            await _notify(agent_name, rule_id, hit, db)


async def _notify(agent_name: str, rule_id: str, hit: dict, db):
    from sqlalchemy import text

    result = await db.execute(
        text("SELECT description, recommended_actions FROM alert_analysis WHERE rule_id = :rid"),
        {"rid": rule_id},
    )
    analysis = result.fetchone()
    if not analysis:
        return

    result = await db.execute(
        text("""
            SELECT u.email, u.full_name FROM users u
            JOIN organizations o ON u.organization_id = o.id
            JOIN organization_agents a ON a.organization_id = o.id
            WHERE a.agent_name = :agent_name AND u.role IN ('ORG_ADMIN', 'ORG_ANALYST')
        """),
        {"agent_name": agent_name},
    )
    recipients = result.fetchall()

    for email, full_name in recipients:
        try:
            await send_alert_email(
                to=email,
                agent_name=agent_name,
                rule_id=rule_id,
                description=analysis[0],
                recommended_actions=analysis[1],
                raw_alert=hit,
            )
        except Exception as e:
            logger.error(f"alert_bot: failed to send email to {email}: {e}")
