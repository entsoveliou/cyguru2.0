import httpx
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.db_models import AlertAnalysis
from app.settings import settings
import logging

logger = logging.getLogger(__name__)


async def get_analysis(rule_id: str, db: AsyncSession) -> dict | None:
    mode = settings.analysis_mode

    if mode in ("EXCEL_ONLY", "EXCEL_LLM_FALLBACK"):
        result = await db.execute(
            select(AlertAnalysis).where(AlertAnalysis.rule_id == rule_id)
        )
        row = result.scalar_one_or_none()
        if row:
            return {
                "rule_id": row.rule_id,
                "description": row.description,
                "recommended_actions": row.recommended_actions,
                "severity_label": row.severity_label,
                "source": "excel",
            }
        if mode == "EXCEL_ONLY":
            return None

    if mode in ("LLM_ONLY", "EXCEL_LLM_FALLBACK"):
        return await _ask_llm(rule_id)

    return None


async def _ask_llm(rule_id: str) -> dict | None:
    prompt = (
        f"You are a cybersecurity analyst. A Wazuh SIEM alert fired with rule ID {rule_id}. "
        f"Provide: 1) A plain-English description of what this alert means. "
        f"2) Recommended immediate actions for a SOC analyst. "
        f"Format your response as JSON with keys: description, recommended_actions, severity_label (low/medium/high/critical)."
    )
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(
                f"{settings.ollama_url}/api/generate",
                json={"model": settings.ollama_model, "prompt": prompt, "stream": False},
            )
            response.raise_for_status()
            raw = response.json().get("response", "")

        import json, re
        json_match = re.search(r"\{.*\}", raw, re.DOTALL)
        if json_match:
            data = json.loads(json_match.group())
            return {
                "rule_id": rule_id,
                "description": data.get("description", raw),
                "recommended_actions": data.get("recommended_actions"),
                "severity_label": data.get("severity_label"),
                "source": "llm",
            }
    except Exception as e:
        logger.warning(f"LLM analysis failed for rule {rule_id}: {e}")
    return None
