from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import Any
from uuid import UUID
import asyncio
import json
from datetime import datetime

from app.database import get_db
from app.knowledge_database import get_knowledge_db
from app.middleware.auth import get_current_user, require_analyst
from app.models.db_models import User, Organization, WazuhManager
from app.models.knowledge_models import VulnerabilityDefinition, SCACheckDefinition
from app.services.wazuh_service import get_wazuh_token, decrypt
from app.services.opensearch_service import search_alerts, get_alerts_stats, search_vulnerabilities, get_threat_intel, get_vuln_agents_summary, get_alert_by_id
import httpx

router = APIRouter()


async def _get_org_manager(user: User, db: AsyncSession) -> tuple[Organization, WazuhManager]:
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User has no organization")
    result = await db.execute(select(Organization).where(Organization.id == user.organization_id))
    org = result.scalar_one_or_none()
    if not org or not org.wazuh_manager_id:
        raise HTTPException(status_code=400, detail="Organization has no Wazuh manager")
    result = await db.execute(select(WazuhManager).where(WazuhManager.id == org.wazuh_manager_id))
    manager = result.scalar_one_or_none()
    if not manager:
        raise HTTPException(status_code=404, detail="Wazuh manager not found")
    return org, manager


async def _resolve_manager(
    user: User,
    db: AsyncSession,
    manager_id: UUID | None = None,
) -> WazuhManager:
    if user.role == "SUPER_ADMIN":
        q = select(WazuhManager)
        if manager_id:
            q = q.where(WazuhManager.id == manager_id)
        result = await db.execute(q.limit(1))
        manager = result.scalar_one_or_none()
        if not manager:
            raise HTTPException(status_code=400, detail="No Wazuh manager configured")
        return manager
    _, manager = await _get_org_manager(user, db)
    return manager


# ── Manager status ───────────────────────────────────────────────────────────

@router.get("/status")
async def wazuh_manager_status(
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    _, manager = await _get_org_manager(current_user, db)
    token = await get_wazuh_token(manager, db)
    base_url = f"https://{manager.internal_ip}:{manager.api_port}"

    async with httpx.AsyncClient(verify=False, timeout=10.0) as client:
        response = await client.get(
            f"{base_url}/manager/status",
            headers={"Authorization": f"Bearer {token}"},
        )
        response.raise_for_status()
        return response.json()


@router.get("/groups")
async def list_wazuh_groups(
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    org, manager = await _get_org_manager(current_user, db)
    token = await get_wazuh_token(manager, db)
    base_url = f"https://{manager.internal_ip}:{manager.api_port}"

    async with httpx.AsyncClient(verify=False, timeout=10.0) as client:
        response = await client.get(
            f"{base_url}/groups",
            headers={"Authorization": f"Bearer {token}"},
        )
        response.raise_for_status()
        return response.json()


# ── OpenSearch: Alerts ───────────────────────────────────────────────────────

@router.get("/alerts")
async def list_alerts(
    page: int = Query(0, ge=0),
    size: int = Query(50, ge=1, le=200),
    level_min: int = Query(0, ge=0, le=15),
    agent_id: str | None = Query(None),
    search: str | None = Query(None),
    rule_groups: list[str] = Query(default=[]),
    manager_id: UUID | None = Query(None),
    time_range: str | None = Query(None),
    mitre_tactic: str | None = Query(None),
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    manager = await _resolve_manager(current_user, db, manager_id)
    return await search_alerts(
        manager,
        page=page,
        size=size,
        level_min=level_min,
        agent_id=agent_id,
        search=search,
        rule_groups=rule_groups if rule_groups else None,
        time_range=time_range,
        mitre_tactic=mitre_tactic,
    )


@router.get("/alerts/stats")
async def alerts_stats(
    manager_id: UUID | None = Query(None),
    time_range: str = Query("24h"),
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    manager = await _resolve_manager(current_user, db, manager_id)
    return await get_alerts_stats(manager, time_range=time_range)


@router.get("/alerts/{alert_id}")
async def get_alert(
    alert_id: str,
    manager_id: UUID | None = Query(None),
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    manager = await _resolve_manager(current_user, db, manager_id)
    doc = await get_alert_by_id(manager, alert_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Alert not found")
    return doc


# ── MITRE ATT&CK Encyclopedia (from Wazuh Manager API) ───────────────────────

@router.get("/mitre")
async def mitre_encyclopedia(
    force_refresh: bool = Query(False),
    manager_id: UUID | None = Query(None),
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    from app.services.redis_service import cache_get, cache_set, cache_ttl

    manager = await _resolve_manager(current_user, db, manager_id)
    cache_key = f"mitre_enc:{manager.id}"

    if not force_refresh:
        cached = await cache_get(cache_key)
        if cached:
            ttl = await cache_ttl(cache_key)
            cached["from_cache"] = True
            cached["ttl_seconds"] = ttl
            return cached

    token = await get_wazuh_token(manager, db)
    base = f"https://{manager.internal_ip}:{manager.api_port}"
    headers = {"Authorization": f"Bearer {token}"}

    async def fetch(path: str) -> list:
        try:
            async with httpx.AsyncClient(verify=False, timeout=30.0) as client:
                r = await client.get(f"{base}{path}", headers=headers)
                r.raise_for_status()
                return r.json().get("data", {}).get("affected_items", [])
        except Exception:
            return []

    tactics, techniques, groups, software, mitigations = await asyncio.gather(
        fetch("/mitre/tactics"),
        fetch("/mitre/techniques?limit=500"),
        fetch("/mitre/groups?limit=500"),
        fetch("/mitre/software?limit=500"),
        fetch("/mitre/mitigations?limit=500"),
    )

    # Build tactic STIX-UUID → short_name lookup
    tactic_id_to_slug: dict[str, str] = {
        t["id"]: t.get("short_name", t.get("name", "").lower().replace(" ", "-"))
        for t in tactics
        if "id" in t
    }

    # Normalize each technique:
    #  - replace STIX UUID tactics with short_name slugs
    #  - replace STIX UUID id with the ATT&CK external ID (T####) from references
    def normalize_technique(tech: dict) -> dict:
        tech = dict(tech)  # shallow copy — do not mutate the original (may be a shared mock/cache ref)
        # Remap tactics list from STIX UUIDs → slugs
        raw_tactics = tech.get("tactics") or []
        tech["tactics"] = [
            tactic_id_to_slug[tid] for tid in raw_tactics if tid in tactic_id_to_slug
        ]
        # Extract T#### from references
        for ref in tech.get("references") or []:
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id", "").startswith("T"):
                tech["external_id"] = ref["external_id"]
                tech["url"] = ref.get("url", "")
                break
        return tech

    techniques = [normalize_technique(t) for t in techniques]

    data = {
        "tactics": tactics,
        "techniques": techniques,
        "groups": groups,
        "software": software,
        "mitigations": mitigations,
        "from_cache": False,
        "cached_at": datetime.utcnow().isoformat() + "Z",
        "ttl_seconds": 3600,
    }
    await cache_set(cache_key, data, ttl=3600)
    return data


# ── OpenSearch: Vulnerabilities ───────────────────────────────────────────────

@router.get("/vulnerabilities")
async def list_vulnerabilities(
    page: int = Query(0, ge=0),
    size: int = Query(50, ge=1, le=200),
    severity: str | None = Query(None),
    agent_id: str | None = Query(None),
    manager_id: UUID | None = Query(None),
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    manager = await _resolve_manager(current_user, db, manager_id)
    return await search_vulnerabilities(
        manager,
        page=page,
        size=size,
        severity=severity,
        agent_id=agent_id,
    )


# ── Summary (for overview page) ───────────────────────────────────────────────

@router.get("/summary")
async def wazuh_summary(
    manager_id: UUID | None = Query(None),
    time_range: str = Query("24h"),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    try:
        manager = await _resolve_manager(current_user, db, manager_id)
    except HTTPException:
        return {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "connected": False}

    stats = await get_alerts_stats(manager, time_range=time_range)

    level_map: dict[int, int] = {b["level"]: b["count"] for b in stats["by_level"]}

    critical = sum(v for k, v in level_map.items() if k >= 13)
    high = sum(v for k, v in level_map.items() if 10 <= k <= 12)
    medium = sum(v for k, v in level_map.items() if 7 <= k <= 9)
    low = sum(v for k, v in level_map.items() if k <= 6)

    return {
        "total": stats["total"],
        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low,
        "connected": True,
    }


# ── Agent enrollment info ────────────────────────────────────────────────────

@router.get("/agent-info")
async def agent_info(
    manager_id: UUID | None = Query(None),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    try:
        manager = await _resolve_manager(current_user, db, manager_id)
    except HTTPException:
        return {"configured": False}

    enrollment_ip = manager.external_ip or manager.internal_ip
    return {
        "configured": True,
        "manager_name": manager.name,
        "enrollment_ip": enrollment_ip,
        "internal_ip": manager.internal_ip,
        "enrollment_port": 1515,
        "events_port": 1514,
        "api_port": manager.api_port,
        "wazuh_version": "4.9.0",
    }


# ── Live Agents (from Wazuh Manager API) ─────────────────────────────────────

@router.get("/agents/live")
async def list_live_agents(
    status: str | None = Query(None),
    search: str | None = Query(None),
    group: str | None = Query(None),
    limit: int = Query(500, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    manager_id: UUID | None = Query(None),
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    manager = await _resolve_manager(current_user, db, manager_id)
    token = await get_wazuh_token(manager, db)
    base = f"https://{manager.internal_ip}:{manager.api_port}"

    params: dict = {"limit": limit, "offset": offset}
    if status:
        params["status"] = status
    if search:
        params["search"] = search
    if group:
        params["groups_list"] = group

    try:
        async with httpx.AsyncClient(verify=False, timeout=20.0) as client:
            r = await client.get(
                f"{base}/agents",
                headers={"Authorization": f"Bearer {token}"},
                params=params,
            )
            r.raise_for_status()
            data = r.json().get("data", {})
            return {
                "agents": data.get("affected_items", []),
                "total": data.get("total_affected_items", 0),
            }
    except Exception as exc:
        return {"agents": [], "total": 0, "error": str(exc)}


# ── Rules Catalog (from Wazuh Manager API) ────────────────────────────────────

@router.get("/rules/groups")
async def list_rule_groups(
    manager_id: UUID | None = Query(None),
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    from app.services.redis_service import cache_get, cache_set
    manager = await _resolve_manager(current_user, db, manager_id)
    cache_key = f"rule_groups:{manager.id}"
    cached = await cache_get(cache_key)
    if cached:
        return cached

    token = await get_wazuh_token(manager, db)
    base = f"https://{manager.internal_ip}:{manager.api_port}"
    try:
        async with httpx.AsyncClient(verify=False, timeout=20.0) as client:
            r = await client.get(
                f"{base}/rules/groups",
                headers={"Authorization": f"Bearer {token}"},
                params={"limit": 500},
            )
            r.raise_for_status()
            groups = r.json().get("data", {}).get("affected_items", [])
            result = {"groups": groups}
            await cache_set(cache_key, result, ttl=3600)
            return result
    except Exception as exc:
        return {"groups": [], "error": str(exc)}


@router.get("/rules")
async def list_rules(
    limit: int = Query(500, ge=1, le=2000),
    offset: int = Query(0, ge=0),
    search: str | None = Query(None),
    level: int | None = Query(None),
    group: str | None = Query(None),
    filename: str | None = Query(None),
    status: str | None = Query(None),
    manager_id: UUID | None = Query(None),
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    manager = await _resolve_manager(current_user, db, manager_id)
    token = await get_wazuh_token(manager, db)
    base = f"https://{manager.internal_ip}:{manager.api_port}"

    params: dict = {"limit": limit, "offset": offset}
    if search:
        params["search"] = search
    if level:
        params["level"] = level
    if group:
        params["group"] = group
    if filename:
        params["filename"] = filename
    if status:
        params["status"] = status

    try:
        async with httpx.AsyncClient(verify=False, timeout=30.0) as client:
            r = await client.get(
                f"{base}/rules",
                headers={"Authorization": f"Bearer {token}"},
                params=params,
            )
            r.raise_for_status()
            data = r.json().get("data", {})
            return {
                "rules": data.get("affected_items", []),
                "total": data.get("total_affected_items", 0),
            }
    except Exception as exc:
        return {"rules": [], "total": 0, "error": str(exc)}


# ── SCA (Security Configuration Assessment) ─────────────────────────────────

@router.get("/sca")
async def get_sca(
    agent_id: str = Query("000"),
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    manager = await _resolve_manager(current_user, db)
    token = await get_wazuh_token(manager, db)
    base = f"https://{manager.internal_ip}:{manager.api_port}"

    async with httpx.AsyncClient(verify=False, timeout=15) as client:
        r = await client.get(
            f"{base}/sca/{agent_id}",
            headers={"Authorization": f"Bearer {token}"},
            params={"limit": 10},
        )
        if r.status_code == 404:
            return {"policies": [], "agent_id": agent_id}
        r.raise_for_status()
        policies_raw = r.json().get("data", {}).get("affected_items", [])

    results = []
    async with httpx.AsyncClient(verify=False, timeout=15) as client:
        for pol in policies_raw[:5]:
            pol_id = pol.get("policy_id", "")
            failed = pol.get("fail", 0)
            results.append({
                "policy_id": pol_id,
                "name": pol.get("name", pol_id),
                "description": pol.get("description", ""),
                "pass": pol.get("pass", 0),
                "fail": failed,
                "invalid": pol.get("invalid", 0),
                "total_checks": pol.get("total_checks", 0),
                "score": pol.get("score", 0),
                "end_scan": pol.get("end_scan", ""),
                "agent_id": agent_id,
            })

    return {"policies": results, "agent_id": agent_id}


# ── Enriched Vulnerability Endpoints ─────────────────────────────────────────

@router.get("/vuln-agents")
async def vuln_agents_summary(
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    """Per-agent vulnerability counts from OpenSearch aggregation."""
    manager = await _resolve_manager(current_user, db)
    return await get_vuln_agents_summary(manager)


@router.get("/vuln-details")
async def vuln_details(
    agent_id: str = Query(...),
    severity: str | None = Query(None),  # comma-separated e.g. "Critical,High"
    page: int = Query(0, ge=0),
    size: int = Query(50, ge=1, le=200),
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
    kdb: AsyncSession = Depends(get_knowledge_db),
):
    """Detailed, enriched vulnerabilities for a specific agent."""
    manager = await _resolve_manager(current_user, db)

    # Fetch raw vulns — if severity filter given, make multiple calls
    sev_filter = None
    if severity:
        sevs = [s.strip() for s in severity.split(",") if s.strip()]
        if len(sevs) == 1:
            sev_filter = sevs[0]
        # multi-severity: fetch without filter and filter in Python
    raw = await search_vulnerabilities(manager, page=page, size=size, severity=sev_filter, agent_id=agent_id)

    # Filter multi-severity in Python
    if severity and "," in severity:
        allowed = {s.strip() for s in severity.split(",")}
        raw["hits"] = [h for h in raw["hits"] if h["vulnerability"]["severity"] in allowed]

    # Build lookup of curated CVE definitions
    cve_ids = [h["vulnerability"]["id"] for h in raw["hits"] if h["vulnerability"]["id"]]
    defn_map: dict[str, Any] = {}
    if cve_ids:
        result = await kdb.execute(
            select(VulnerabilityDefinition).where(VulnerabilityDefinition.cve_id.in_(cve_ids))
        )
        for defn in result.scalars().all():
            defn_map[defn.cve_id] = {
                "title": defn.title,
                "why_it_matters": defn.why_it_matters,
                "remediation": defn.remediation,
                "tags": defn.tags,
                "curated": True,
            }

    # Enrich hits
    for hit in raw["hits"]:
        cve = hit["vulnerability"]["id"]
        hit["enrichment"] = defn_map.get(cve, {"curated": False})

    return raw


@router.get("/sca-failed")
async def sca_failed_checks(
    agent_id: str = Query("000"),
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
    kdb: AsyncSession = Depends(get_knowledge_db),
):
    """All failed SCA checks for an agent, enriched with curated remediation guidance."""
    manager = await _resolve_manager(current_user, db)
    token = await get_wazuh_token(manager, db)
    base = f"https://{manager.internal_ip}:{manager.api_port}"

    # 1. Get all policies for the agent
    async with httpx.AsyncClient(verify=False, timeout=15) as client:
        r = await client.get(
            f"{base}/sca/{agent_id}",
            headers={"Authorization": f"Bearer {token}"},
            params={"limit": 20},
        )
        if r.status_code == 404:
            return {"checks": [], "agent_id": agent_id, "total": 0}
        r.raise_for_status()
        policies_raw = r.json().get("data", {}).get("affected_items", [])

    # 2. For each policy fetch failed checks
    all_checks: list[dict] = []
    async with httpx.AsyncClient(verify=False, timeout=20) as client:
        for pol in policies_raw[:10]:
            pol_id = pol.get("policy_id", "")
            pol_name = pol.get("name", pol_id)
            offset = 0
            while True:
                r = await client.get(
                    f"{base}/sca/{agent_id}/checks/{pol_id}",
                    headers={"Authorization": f"Bearer {token}"},
                    params={"result": "failed", "limit": 100, "offset": offset},
                )
                if r.status_code != 200:
                    break
                data = r.json().get("data", {})
                items = data.get("affected_items", [])
                total_policy = data.get("total_affected_items", 0)
                for chk in items:
                    all_checks.append({
                        "check_id": chk.get("id"),
                        "title": chk.get("title", ""),
                        "description": chk.get("description", ""),
                        "rationale": chk.get("rationale", ""),
                        "remediation": chk.get("remediation", ""),
                        "result": chk.get("result", "failed"),
                        "compliance": chk.get("compliance", {}),
                        "policy_id": pol_id,
                        "policy_name": pol_name,
                        "enrichment": None,
                    })
                offset += len(items)
                if offset >= total_policy or not items:
                    break

    # 3. Load SCA definitions — exact-title dict lookup (title_keywords == exact check title)
    defns_result = await kdb.execute(select(SCACheckDefinition))
    defns_by_title: dict[str, SCACheckDefinition] = {
        d.title_keywords.lower().rstrip("."): d for d in defns_result.scalars().all()
    }

    for chk in all_checks:
        title_lower = chk["title"].lower().rstrip(".")
        defn = defns_by_title.get(title_lower)
        if defn:
            chk["enrichment"] = {
                "display_title": defn.display_title,
                "category": defn.category,
                "severity": defn.severity,
                "why_it_matters": defn.why_it_matters,
                "remediation": defn.remediation,
                "compliance_frameworks": defn.compliance_frameworks,
                "curated": True,
            }

    # 4. Sort: enriched+critical first, then enriched+high, unenriched last
    _sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    def sort_key(c: dict) -> tuple:
        enr = c.get("enrichment") or {}
        has_enr = 0 if enr else 1
        sev = _sev_order.get(enr.get("severity", "low"), 3)
        return (has_enr, sev)

    all_checks.sort(key=sort_key)
    return {"checks": all_checks, "agent_id": agent_id, "total": len(all_checks)}


# ── Syscollector ─────────────────────────────────────────────────────────────

@router.get("/syscollector/{agent_id}/hardware")
async def get_hardware(
    agent_id: str,
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    manager = await _resolve_manager(current_user, db)
    token = await get_wazuh_token(manager, db)
    base = f"https://{manager.internal_ip}:{manager.api_port}"
    try:
        async with httpx.AsyncClient(verify=False, timeout=10) as client:
            r = await client.get(
                f"{base}/syscollector/{agent_id}/hardware",
                headers={"Authorization": f"Bearer {token}"},
            )
            r.raise_for_status()
            items = r.json().get("data", {}).get("affected_items", [])
            return items[0] if items else {}
    except Exception as exc:
        return {"error": str(exc)}


@router.get("/syscollector/{agent_id}/packages")
async def get_packages(
    agent_id: str,
    page: int = Query(0, ge=0),
    size: int = Query(50, ge=1, le=100),
    search: str = Query(""),
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    manager = await _resolve_manager(current_user, db)
    token = await get_wazuh_token(manager, db)
    base = f"https://{manager.internal_ip}:{manager.api_port}"
    params: dict = {"limit": size, "offset": page * size}
    if search:
        params["search"] = search
    try:
        async with httpx.AsyncClient(verify=False, timeout=15) as client:
            r = await client.get(
                f"{base}/syscollector/{agent_id}/packages",
                headers={"Authorization": f"Bearer {token}"},
                params=params,
            )
            r.raise_for_status()
            data = r.json().get("data", {})
            return {
                "packages": data.get("affected_items", []),
                "total": data.get("total_affected_items", 0),
            }
    except Exception as exc:
        return {"packages": [], "total": 0, "error": str(exc)}


@router.get("/syscollector/{agent_id}/ports")
async def get_ports(
    agent_id: str,
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    manager = await _resolve_manager(current_user, db)
    token = await get_wazuh_token(manager, db)
    base = f"https://{manager.internal_ip}:{manager.api_port}"
    try:
        async with httpx.AsyncClient(verify=False, timeout=10) as client:
            r = await client.get(
                f"{base}/syscollector/{agent_id}/ports",
                headers={"Authorization": f"Bearer {token}"},
                params={"limit": 100},
            )
            r.raise_for_status()
            data = r.json().get("data", {})
            return {
                "ports": data.get("affected_items", []),
                "total": data.get("total_affected_items", 0),
            }
    except Exception as exc:
        return {"ports": [], "total": 0, "error": str(exc)}


# ── Threat Intelligence ───────────────────────────────────────────────────────

@router.get("/threat-intel")
async def threat_intel(
    time_range: str = Query("24h"),
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    manager = await _resolve_manager(current_user, db)
    return await get_threat_intel(manager, time_range)


# ── WebSocket (placeholder) ──────────────────────────────────────────────────

@router.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket, db: AsyncSession = Depends(get_db)):
    await websocket.accept()
    try:
        while True:
            await asyncio.sleep(5)
            await websocket.send_text(json.dumps({"ping": True}))
    except WebSocketDisconnect:
        pass
