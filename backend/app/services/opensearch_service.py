import httpx
import logging
from uuid import UUID

from app.models.db_models import WazuhManager
from app.services.wazuh_service import decrypt

logger = logging.getLogger(__name__)

TIME_RANGE_MAP = {
    "1h": "now-1h",
    "6h": "now-6h",
    "24h": "now-24h",
    "7d": "now-7d",
    "30d": "now-30d",
}


def _range_to_gte(time_range: str) -> str | None:
    if time_range in TIME_RANGE_MAP:
        return TIME_RANGE_MAP[time_range]
    if time_range and time_range[-1] in ('h', 'd', 'm', 'w'):
        try:
            int(time_range[:-1])
            return f"now-{time_range}"
        except ValueError:
            pass
    return None


def _get_histogram_interval(time_range: str) -> str:
    hours = 24
    if time_range.endswith('h'):
        try: hours = int(time_range[:-1])
        except ValueError: pass
    elif time_range.endswith('d'):
        try: hours = int(time_range[:-1]) * 24
        except ValueError: pass
    elif time_range == '7d': hours = 168
    elif time_range == '30d': hours = 720
    if hours <= 2: return "5m"
    if hours <= 12: return "30m"
    if hours <= 48: return "1h"
    if hours <= 168: return "6h"
    if hours <= 720: return "12h"
    return "1d"


def _auth(manager: WazuhManager) -> tuple[str, tuple[str, str]]:
    password = decrypt(manager.opensearch_password_encrypted)
    base_url = f"https://{manager.opensearch_ip}:{manager.opensearch_port}"
    return base_url, (manager.opensearch_username, password)


async def search_alerts(
    manager: WazuhManager,
    page: int = 0,
    size: int = 50,
    level_min: int = 0,
    agent_id: str | None = None,
    search: str | None = None,
    rule_groups: list[str] | None = None,
    time_range: str | None = None,
    mitre_tactic: str | None = None,
) -> dict:
    base_url, auth = _auth(manager)

    must: list[dict] = []
    if level_min > 0:
        must.append({"range": {"rule.level": {"gte": level_min}}})
    if agent_id:
        must.append({"term": {"agent.id": agent_id}})
    if search:
        must.append({"multi_match": {
            "query": search,
            "fields": ["rule.description", "agent.name", "full_log"],
        }})
    if rule_groups:
        must.append({"bool": {
            "should": [{"term": {"rule.groups": g}} for g in rule_groups],
            "minimum_should_match": 1,
        }})
    if time_range and time_range in TIME_RANGE_MAP:
        must.append({"range": {"@timestamp": {"gte": TIME_RANGE_MAP[time_range]}}})
    if mitre_tactic:
        must.append({"term": {"rule.mitre.tactic": mitre_tactic}})

    body: dict = {
        "query": {"bool": {"must": must}} if must else {"match_all": {}},
        "sort": [{"@timestamp": {"order": "desc"}}],
        "from": page * size,
        "size": size,
    }

    try:
        async with httpx.AsyncClient(verify=False, timeout=15.0) as client:
            r = await client.post(
                f"{base_url}/wazuh-alerts-4.x-*/_search",
                json=body,
                auth=auth,
            )
            if r.status_code == 404:
                return {"hits": [], "total": 0}
            r.raise_for_status()
            data = r.json()
            raw = data["hits"]["hits"]
            total = data["hits"]["total"]
            if isinstance(total, dict):
                total = total.get("value", 0)
            return {
                "hits": [{"_id": h["_id"], **h["_source"]} for h in raw],
                "total": total,
            }
    except Exception as exc:
        logger.warning("OpenSearch alerts query failed: %s", exc)
        return {"hits": [], "total": 0}


async def get_alerts_stats(manager: WazuhManager, time_range: str = "1h") -> dict:
    base_url, auth = _auth(manager)

    must: list[dict] = []
    gte = _range_to_gte(time_range)
    if gte:
        must.append({"range": {"@timestamp": {"gte": gte}}})

    body: dict = {
        "size": 0,
        "aggs": {
            "by_level": {"terms": {"field": "rule.level", "size": 20}},
            "top_rules": {
                "terms": {"field": "rule.id", "size": 10},
                "aggs": {"desc": {"terms": {"field": "rule.description", "size": 1}}},
            },
            "top_agents": {"terms": {"field": "agent.name", "size": 10}},
            "by_day": {
                "date_histogram": {
                    "field": "@timestamp",
                    "calendar_interval": "day",
                    "min_doc_count": 0,
                    "extended_bounds": {"min": "now-7d/d", "max": "now/d"},
                }
            },
        },
    }
    interval = _get_histogram_interval(time_range)
    body["aggs"]["by_hour"] = {
        "date_histogram": {
            "field": "@timestamp",
            "fixed_interval": interval,
            "min_doc_count": 0,
        }
    }
    if gte:
        body["aggs"]["by_hour"]["date_histogram"]["extended_bounds"] = {
            "min": gte, "max": "now"
        }
    body["aggs"]["top_rule_groups"] = {
        "terms": {"field": "rule.groups", "size": 10}
    }
    if must:
        body["query"] = {"bool": {"must": must}}

    empty = {"by_level": [], "top_rules": [], "top_agents": [], "by_day": [], "by_hour": [], "top_rule_groups": [], "total": 0}
    try:
        async with httpx.AsyncClient(verify=False, timeout=15.0) as client:
            r = await client.post(
                f"{base_url}/wazuh-alerts-4.x-*/_search",
                json=body,
                auth=auth,
            )
            if r.status_code == 404:
                return empty
            r.raise_for_status()
            data = r.json()
            aggs = data.get("aggregations", data.get("aggs", {}))
            total = data["hits"]["total"]
            if isinstance(total, dict):
                total = total.get("value", 0)

            by_level = [
                {"level": b["key"], "count": b["doc_count"]}
                for b in aggs.get("by_level", {}).get("buckets", [])
            ]
            top_rules = [
                {
                    "rule_id": b["key"],
                    "count": b["doc_count"],
                    "description": (
                        b["desc"]["buckets"][0]["key"]
                        if b.get("desc", {}).get("buckets")
                        else str(b["key"])
                    ),
                }
                for b in aggs.get("top_rules", {}).get("buckets", [])
            ]
            top_agents = [
                {"name": b["key"], "count": b["doc_count"]}
                for b in aggs.get("top_agents", {}).get("buckets", [])
            ]
            by_day = [
                {"date": b["key_as_string"][:10], "count": b["doc_count"]}
                for b in aggs.get("by_day", {}).get("buckets", [])
            ]

            by_hour = [
                {"time": b["key_as_string"], "count": b["doc_count"]}
                for b in aggs.get("by_hour", {}).get("buckets", [])
            ]
            top_rule_groups = [
                {"group": b["key"], "count": b["doc_count"]}
                for b in aggs.get("top_rule_groups", {}).get("buckets", [])
            ]
            return {
                "by_level": by_level,
                "top_rules": top_rules,
                "top_agents": top_agents,
                "by_day": by_day,
                "by_hour": by_hour,
                "top_rule_groups": top_rule_groups,
                "total": total,
            }
    except Exception as exc:
        logger.warning("OpenSearch stats query failed: %s", exc)
        return empty


async def get_mitre_stats(manager: WazuhManager) -> dict:
    base_url, auth = _auth(manager)

    body = {
        "size": 0,
        "query": {"bool": {"must": [{"exists": {"field": "rule.mitre.tactic"}}]}},
        "aggs": {
            "tactics": {
                "terms": {"field": "rule.mitre.tactic", "size": 20},
                "aggs": {
                    "techniques": {"terms": {"field": "rule.mitre.id", "size": 30}},
                    "technique_names": {"terms": {"field": "rule.mitre.technique", "size": 30}},
                    "severity": {"terms": {"field": "rule.level", "size": 15}},
                },
            },
            "total_with_mitre": {"value_count": {"field": "rule.mitre.tactic"}},
        },
    }

    empty: dict = {"total": 0, "tactics": []}
    try:
        async with httpx.AsyncClient(verify=False, timeout=20.0) as client:
            r = await client.post(
                f"{base_url}/wazuh-alerts-4.x-*/_search",
                json=body,
                auth=auth,
            )
            if r.status_code == 404:
                return empty
            r.raise_for_status()
            data = r.json()
            aggs = data.get("aggregations", data.get("aggs", {}))

            total_agg = aggs.get("total_with_mitre", {})
            total = total_agg.get("value", 0)

            tactics_out = []
            for tb in aggs.get("tactics", {}).get("buckets", []):
                # Build technique id→name map from technique_names agg
                name_map: dict[str, str] = {}
                for nb in tb.get("technique_names", {}).get("buckets", []):
                    # technique_names agg keys are technique names (e.g. "Valid Accounts")
                    pass  # We'll use id as key below

                # Build technique list merging id + name buckets
                tech_ids = {
                    b["key"]: b["doc_count"]
                    for b in tb.get("techniques", {}).get("buckets", [])
                }
                tech_names = {
                    b["key"]: b["doc_count"]
                    for b in tb.get("technique_names", {}).get("buckets", [])
                }

                techniques = []
                for tid, count in tech_ids.items():
                    # Try to find a matching name from technique_names by doc_count alignment
                    techniques.append({"id": tid, "name": tid, "count": count})

                # max_level from severity agg
                sev_buckets = tb.get("severity", {}).get("buckets", [])
                max_level = max((b["key"] for b in sev_buckets), default=0)

                tactics_out.append({
                    "name": tb["key"],
                    "count": tb["doc_count"],
                    "techniques": sorted(techniques, key=lambda t: -t["count"]),
                    "max_level": max_level,
                })

            return {"total": total, "tactics": tactics_out}
    except Exception as exc:
        logger.warning("OpenSearch MITRE stats query failed: %s", exc)
        return empty


async def search_vulnerabilities(
    manager: WazuhManager,
    page: int = 0,
    size: int = 50,
    severity: str | None = None,
    agent_id: str | None = None,
) -> dict:
    base_url, auth = _auth(manager)

    must: list[dict] = []
    if severity:
        must.append({"term": {"vulnerability.severity": severity}})
    if agent_id:
        must.append({"term": {"agent.id": agent_id}})

    # Severity priority order: Critical > High > Medium > Low
    _sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

    body = {
        "query": {"bool": {"must": must}} if must else {"match_all": {}},
        "sort": [
            {"vulnerability.detected_at": {"order": "desc", "missing": "_last"}},
        ],
        "from": page * size,
        "size": size,
    }

    try:
        async with httpx.AsyncClient(verify=False, timeout=15.0) as client:
            r = await client.post(
                f"{base_url}/wazuh-states-vulnerabilities-*/_search",
                json=body,
                auth=auth,
            )
            if r.status_code == 404:
                return {"hits": [], "total": 0}
            r.raise_for_status()
            data = r.json()
            raw = data["hits"]["hits"]
            total = data["hits"]["total"]
            if isinstance(total, dict):
                total = total.get("value", 0)

            hits = []
            for h in raw:
                src = h["_source"]
                # Wazuh 4.9 ECS format: package is top-level, score under vulnerability.score
                vuln = src.get("vulnerability", {})
                pkg = src.get("package", vuln.get("package", {}))
                score_obj = vuln.get("score", {})
                hits.append({
                    "_id": h["_id"],
                    "agent": src.get("agent", {}),
                    "host": src.get("host", {}),
                    "vulnerability": {
                        "id": vuln.get("id", ""),
                        "severity": vuln.get("severity", "Unknown"),
                        "description": vuln.get("description", ""),
                        "published_at": vuln.get("published_at", ""),
                        "detected_at": vuln.get("detected_at", ""),
                        "reference": vuln.get("reference", ""),
                        "enumeration": vuln.get("enumeration", "CVE"),
                        "score": {
                            "base": score_obj.get("base"),
                            "version": score_obj.get("version", ""),
                        },
                        "package": {
                            "name": pkg.get("name", ""),
                            "version": pkg.get("version", ""),
                            "architecture": pkg.get("architecture", ""),
                        },
                    },
                })

            # Sort by severity priority client-side since text sort is unreliable
            hits.sort(key=lambda x: _sev_order.get(x["vulnerability"]["severity"], 9))

            return {"hits": hits, "total": total}
    except Exception as exc:
        logger.warning("OpenSearch vulns query failed: %s", exc)
        return {"hits": [], "total": 0}


async def get_vuln_agents_summary(manager: WazuhManager) -> list[dict]:
    """
    Returns per-agent vulnerability counts broken down by severity.
    Uses OpenSearch aggregation on the wazuh-states-vulnerabilities index.
    """
    base_url, auth = _auth(manager)
    body = {
        "size": 0,
        "aggs": {
            "agents": {
                "terms": {"field": "agent.id", "size": 200},
                "aggs": {
                    "agent_name": {"terms": {"field": "agent.name", "size": 1}},
                    "by_severity": {"terms": {"field": "vulnerability.severity", "size": 10}},
                },
            }
        },
    }
    try:
        async with httpx.AsyncClient(verify=False, timeout=15.0) as client:
            r = await client.post(
                f"{base_url}/wazuh-states-vulnerabilities-*/_search",
                json=body,
                auth=auth,
            )
            if r.status_code == 404:
                return []
            r.raise_for_status()
            data = r.json()
            agents_out = []
            for bucket in data.get("aggregations", {}).get("agents", {}).get("buckets", []):
                agent_id = bucket["key"]
                name_buckets = bucket.get("agent_name", {}).get("buckets", [])
                agent_name = name_buckets[0]["key"] if name_buckets else agent_id
                counts: dict[str, int] = {}
                for sev_bucket in bucket.get("by_severity", {}).get("buckets", []):
                    counts[sev_bucket["key"]] = sev_bucket["doc_count"]
                agents_out.append({
                    "agent_id": agent_id,
                    "agent_name": agent_name,
                    "critical": counts.get("Critical", 0),
                    "high": counts.get("High", 0),
                    "medium": counts.get("Medium", 0),
                    "low": counts.get("Low", 0),
                    "total": bucket["doc_count"],
                })
            agents_out.sort(key=lambda x: -(x["critical"] * 1000 + x["high"] * 100 + x["medium"]))
            return agents_out
    except Exception as exc:
        logger.warning("OpenSearch vuln agents summary failed: %s", exc)
        return []


async def get_threat_intel(manager: WazuhManager, time_range: str = "24h") -> dict:
    """Derive threat intelligence from alert data: top IPs, MITRE techniques, top agents."""
    base_url, auth = _auth(manager)

    must: list[dict] = []
    gte_val = _range_to_gte(time_range)
    if gte_val:
        must.append({"range": {"@timestamp": {"gte": gte_val}}})

    body = {
        "query": {"bool": {"must": must}} if must else {"match_all": {}},
        "size": 0,
        "aggs": {
            "top_src_ips": {
                "terms": {"field": "data.srcip", "size": 10, "missing": "__none__"}
            },
            "top_mitre": {
                "terms": {"field": "rule.mitre.id", "size": 10}
            },
            "top_agents": {
                "terms": {"field": "agent.name", "size": 10}
            },
            "by_level": {
                "range": {
                    "field": "rule.level",
                    "ranges": [
                        {"key": "low",      "from": 1,  "to": 7},
                        {"key": "medium",   "from": 7,  "to": 10},
                        {"key": "high",     "from": 10, "to": 13},
                        {"key": "critical", "from": 13},
                    ]
                }
            },
        },
    }
    interval = _get_histogram_interval(time_range)
    body["aggs"]["timeline"] = {
        "date_histogram": {
            "field": "@timestamp",
            "fixed_interval": interval,
            "min_doc_count": 0,
        },
        "aggs": {
            "by_level": {
                "range": {
                    "field": "rule.level",
                    "ranges": [
                        {"key": "low",      "from": 1,  "to": 7},
                        {"key": "medium",   "from": 7,  "to": 10},
                        {"key": "high",     "from": 10, "to": 13},
                        {"key": "critical", "from": 13},
                    ]
                }
            }
        }
    }
    if gte_val:
        body["aggs"]["timeline"]["date_histogram"]["extended_bounds"] = {
            "min": gte_val, "max": "now"
        }

    empty: dict = {
        "top_src_ips": [],
        "top_mitre_ids": [],
        "top_targeted_agents": [],
        "severity_breakdown": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "timeline": [],
        "time_range": time_range,
    }

    try:
        async with httpx.AsyncClient(verify=False, timeout=20.0) as client:
            r = await client.post(
                f"{base_url}/wazuh-alerts-4.x-*/_search",
                json=body,
                auth=auth,
            )
            if r.status_code == 404:
                return empty
            r.raise_for_status()
            aggs = r.json().get("aggregations", {})
    except Exception as exc:
        logger.warning("OpenSearch threat intel query failed: %s", exc)
        return empty

    def _buckets(key: str) -> list[dict]:
        return [
            {"value": b["key"], "count": b["doc_count"]}
            for b in aggs.get(key, {}).get("buckets", [])
            if b.get("key") != "__none__" and b.get("doc_count", 0) > 0
        ]

    level_counts = {b["key"]: b["doc_count"] for b in aggs.get("by_level", {}).get("buckets", [])}

    timeline = []
    for b in aggs.get("timeline", {}).get("buckets", []):
        sev = {s["key"]: s["doc_count"] for s in b.get("by_level", {}).get("buckets", [])}
        timeline.append({
            "time": b["key_as_string"],
            "critical": sev.get("critical", 0),
            "high": sev.get("high", 0),
            "medium": sev.get("medium", 0),
            "low": sev.get("low", 0),
            "total": b["doc_count"],
        })

    return {
        "top_src_ips": _buckets("top_src_ips"),
        "top_mitre_ids": _buckets("top_mitre"),
        "top_targeted_agents": _buckets("top_agents"),
        "severity_breakdown": {
            "critical": level_counts.get("critical", 0),
            "high":     level_counts.get("high", 0),
            "medium":   level_counts.get("medium", 0),
            "low":      level_counts.get("low", 0),
        },
        "timeline": timeline,
        "time_range": time_range,
    }


async def get_alert_by_id(manager: WazuhManager, alert_id: str) -> dict | None:
    """Fetch a single alert document from OpenSearch by its _id."""
    base_url, auth = _auth(manager)
    body = {"query": {"ids": {"values": [alert_id]}}, "size": 1}
    try:
        async with httpx.AsyncClient(verify=False, timeout=10.0) as client:
            r = await client.post(
                f"{base_url}/wazuh-alerts-4.x-*/_search",
                json=body,
                auth=auth,
            )
            r.raise_for_status()
            hits = r.json().get("hits", {}).get("hits", [])
            if not hits:
                return None
            h = hits[0]
            return {"_id": h["_id"], "_index": h.get("_index", ""), **h["_source"]}
    except Exception as exc:
        logger.warning("get_alert_by_id failed: %s", exc)
        return None
