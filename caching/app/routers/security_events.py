from fastapi import APIRouter, Header, HTTPException, Query
from app.redis_client import get_cached, set_cached
from app.settings import settings
from opensearchpy import AsyncOpenSearch
import base64, hashlib
from cryptography.fernet import Fernet

router = APIRouter()

_fernet_key = base64.urlsafe_b64encode(hashlib.sha256(settings.jwt_secret_key.encode()).digest())
_fernet = Fernet(_fernet_key)


def _decrypt(value: str) -> str:
    return _fernet.decrypt(value.encode()).decode()


def _require_key(x_internal_key: str = Header(default="")):
    if x_internal_key != settings.internal_api_key:
        raise HTTPException(status_code=403, detail="Forbidden")


@router.get("/security-events")
async def get_security_events(
    opensearch_ip: str = Query(...),
    opensearch_port: int = Query(9200),
    opensearch_username: str = Query(...),
    opensearch_password_encrypted: str = Query(...),
    org_id: str = Query(...),
    hours: int = Query(24),
    x_internal_key: str = Header(default=""),
):
    _require_key(x_internal_key)
    cache_key = f"security_events:{org_id}:{hours}h"
    cached = await get_cached(cache_key)
    if cached:
        return {**cached, "cached": True}

    password = _decrypt(opensearch_password_encrypted)
    client = AsyncOpenSearch(
        hosts=[{"host": opensearch_ip, "port": opensearch_port}],
        http_auth=(opensearch_username, password),
        use_ssl=True,
        verify_certs=False,
        ssl_show_warn=False,
    )

    try:
        query = {
            "size": 0,
            "query": {"range": {"timestamp": {"gte": f"now-{hours}h"}}},
            "aggs": {
                "by_severity": {"terms": {"field": "rule.level"}},
                "by_hour": {
                    "date_histogram": {"field": "timestamp", "calendar_interval": "1h"},
                    "aggs": {"by_level": {"terms": {"field": "rule.level"}}},
                },
                "top_rules": {"terms": {"field": "rule.id", "size": 10}},
                "top_agents": {"terms": {"field": "agent.name", "size": 10}},
            },
        }
        response = await client.search(index="wazuh-alerts-*", body=query)
        result = {
            "aggregations": response.get("aggregations", {}),
            "total": response["hits"]["total"]["value"],
        }
        await set_cached(cache_key, result)
        return {**result, "cached": False}
    finally:
        await client.close()


@router.get("/mitre-attack")
async def get_mitre_attack(
    opensearch_ip: str = Query(...),
    opensearch_port: int = Query(9200),
    opensearch_username: str = Query(...),
    opensearch_password_encrypted: str = Query(...),
    org_id: str = Query(...),
    days: int = Query(30),
    x_internal_key: str = Header(default=""),
):
    _require_key(x_internal_key)
    cache_key = f"mitre_attack:{org_id}:{days}d"
    cached = await get_cached(cache_key)
    if cached:
        return {**cached, "cached": True}

    password = _decrypt(opensearch_password_encrypted)
    client = AsyncOpenSearch(
        hosts=[{"host": opensearch_ip, "port": opensearch_port}],
        http_auth=(opensearch_username, password),
        use_ssl=True,
        verify_certs=False,
        ssl_show_warn=False,
    )

    try:
        query = {
            "size": 0,
            "query": {
                "bool": {
                    "must": [
                        {"range": {"timestamp": {"gte": f"now-{days}d"}}},
                        {"exists": {"field": "rule.mitre.id"}},
                    ]
                }
            },
            "aggs": {
                "by_technique": {
                    "terms": {"field": "rule.mitre.id", "size": 200},
                    "aggs": {
                        "by_tactic": {"terms": {"field": "rule.mitre.tactic", "size": 20}}
                    },
                }
            },
        }
        response = await client.search(index="wazuh-alerts-*", body=query)
        result = {"aggregations": response.get("aggregations", {})}
        await set_cached(cache_key, result, ttl=600)
        return {**result, "cached": False}
    finally:
        await client.close()


@router.get("/compliance")
async def get_compliance(
    opensearch_ip: str = Query(...),
    opensearch_port: int = Query(9200),
    opensearch_username: str = Query(...),
    opensearch_password_encrypted: str = Query(...),
    org_id: str = Query(...),
    x_internal_key: str = Header(default=""),
):
    _require_key(x_internal_key)
    cache_key = f"compliance:{org_id}"
    cached = await get_cached(cache_key)
    if cached:
        return {**cached, "cached": True}

    password = _decrypt(opensearch_password_encrypted)
    client = AsyncOpenSearch(
        hosts=[{"host": opensearch_ip, "port": opensearch_port}],
        http_auth=(opensearch_username, password),
        use_ssl=True,
        verify_certs=False,
        ssl_show_warn=False,
    )

    try:
        query = {
            "size": 0,
            "aggs": {
                "pci_dss": {"terms": {"field": "rule.pci_dss", "size": 50}},
                "hipaa": {"terms": {"field": "rule.hipaa", "size": 50}},
                "nist": {"terms": {"field": "rule.nist_800_53", "size": 50}},
                "gdpr": {"terms": {"field": "rule.gdpr", "size": 50}},
            },
        }
        response = await client.search(index="wazuh-alerts-*", body=query)
        result = {"aggregations": response.get("aggregations", {})}
        await set_cached(cache_key, result, ttl=600)
        return {**result, "cached": False}
    finally:
        await client.close()
