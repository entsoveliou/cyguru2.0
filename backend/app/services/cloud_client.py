"""
Async client for the Cyguru Cloud Knowledge API (https://cyguru-api.savvel.com).

All methods return None / {} on network errors, auth failures, or when the
cloud API key is not configured — the caller must fall back to the local DB.
"""
import logging
from typing import Optional

import httpx

from app.settings import settings

logger = logging.getLogger(__name__)

_TIMEOUT = httpx.Timeout(10.0, connect=5.0)


def _headers() -> Optional[dict]:
    """Return auth headers, or None when no API key is configured."""
    key = settings.cloud_api_key.strip()
    if not key:
        return None
    return {"Authorization": f"Bearer {key}"}


async def _post(path: str, payload: dict) -> Optional[dict]:
    headers = _headers()
    if headers is None:
        return None
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            r = await client.post(
                f"{settings.cloud_api_url.rstrip('/')}/v1{path}",
                json=payload,
                headers=headers,
            )
            if r.status_code == 200:
                return r.json()
            logger.debug("Cloud API POST %s → %s", path, r.status_code)
    except Exception as exc:
        logger.debug("Cloud API POST %s failed: %s", path, exc)
    return None


async def _get(path: str) -> Optional[dict]:
    headers = _headers()
    if headers is None:
        return None
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            r = await client.get(
                f"{settings.cloud_api_url.rstrip('/')}/v1{path}",
                headers=headers,
            )
            if r.status_code == 200:
                return r.json()
            logger.debug("Cloud API GET %s → %s", path, r.status_code)
    except Exception as exc:
        logger.debug("Cloud API GET %s failed: %s", path, exc)
    return None


# ── CVE ───────────────────────────────────────────────────────────────────────

async def get_cve(cve_id: str) -> Optional[dict]:
    return await _get(f"/cve/{cve_id}")


async def batch_cves(cve_ids: list[str]) -> dict[str, dict]:
    result = await _post("/cve/batch", {"cve_ids": cve_ids})
    return result or {}


# ── SCA ───────────────────────────────────────────────────────────────────────

async def get_sca_guidance(title: str) -> Optional[dict]:
    return await _get(f"/sca/check?title={httpx.URL(title)}")


async def batch_sca(titles: list[str]) -> dict[str, dict]:
    result = await _post("/sca/batch", {"titles": titles})
    return result or {}


# ── Playbooks ─────────────────────────────────────────────────────────────────

async def get_playbook(rule_id: str) -> Optional[dict]:
    return await _get(f"/playbook/{rule_id}")


async def batch_playbooks(rule_ids: list[str]) -> dict[str, dict]:
    result = await _post("/playbook/batch", {"rule_ids": rule_ids})
    return result or {}


# ── Triage configs ────────────────────────────────────────────────────────────

async def get_triage(rule_id: str) -> Optional[dict]:
    return await _get(f"/triage/{rule_id}")


async def batch_triage(rule_ids: list[str]) -> dict[str, dict]:
    result = await _post("/triage/batch", {"rule_ids": rule_ids})
    return result or {}


# ── Investigation templates ───────────────────────────────────────────────────

async def get_all_investigation_templates() -> dict[str, dict]:
    """Fetch all 20 investigation templates keyed by rule_group in one call."""
    result = await _get("/template/all")
    return result or {}


async def get_investigation_template(rule_group: str) -> Optional[dict]:
    return await _get(f"/template/{rule_group}")


async def batch_investigation_templates(rule_groups: list[str]) -> dict[str, dict]:
    result = await _post("/template/batch", {"rule_groups": rule_groups})
    return result or {}
