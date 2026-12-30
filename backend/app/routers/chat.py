from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from typing import AsyncIterator
import httpx
import json
import logging

from app.middleware.auth import get_current_user
from app.settings import settings

router = APIRouter()
logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are CyAI, an expert cybersecurity analyst assistant embedded in the Cyguru SOC platform.
You help SOC analysts:
- Understand and triage security alerts from Wazuh SIEM
- Investigate threats and indicators of compromise
- Interpret MITRE ATT&CK techniques and tactics
- Recommend remediation steps and best practices
- Explain Wazuh rule IDs, severity levels, and log formats
- Analyze suspicious patterns and attack chains

Be concise, technical, and actionable. Use Wazuh terminology naturally.
When referencing MITRE techniques use the format T#### (technique ID).
Format code blocks, commands, and rule IDs in backticks."""


class ChatMessage(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    messages: list[ChatMessage]


async def _stream_ollama(messages: list[ChatMessage]) -> AsyncIterator[str]:
    ollama_messages = [{"role": "system", "content": SYSTEM_PROMPT}]
    ollama_messages += [{"role": m.role, "content": m.content} for m in messages]

    body = {
        "model": settings.ollama_model,
        "messages": ollama_messages,
        "stream": True,
    }
    try:
        async with httpx.AsyncClient(timeout=60.0) as client:
            async with client.stream("POST", f"{settings.ollama_url}/api/chat", json=body) as resp:
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    if not line.strip():
                        continue
                    try:
                        chunk = json.loads(line)
                        text = chunk.get("message", {}).get("content", "")
                        if text:
                            yield f"data: {json.dumps({'content': text})}\n\n"
                        if chunk.get("done"):
                            break
                    except Exception:
                        continue
    except Exception as exc:
        logger.warning("Ollama stream failed: %s", exc)
        yield f"data: {json.dumps({'error': str(exc)})}\n\n"
    yield f"data: {json.dumps({'done': True})}\n\n"


async def _stream_anthropic(messages: list[ChatMessage]) -> AsyncIterator[str]:
    api_key = getattr(settings, "anthropic_api_key", "")
    if not api_key:
        yield f"data: {json.dumps({'error': 'ANTHROPIC_API_KEY not configured'})}\n\n"
        yield f"data: {json.dumps({'done': True})}\n\n"
        return

    anth_messages = [{"role": m.role, "content": m.content} for m in messages]
    body = {
        "model": "claude-sonnet-4-6",
        "max_tokens": 2048,
        "system": SYSTEM_PROMPT,
        "messages": anth_messages,
        "stream": True,
    }
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }
    try:
        async with httpx.AsyncClient(timeout=60.0) as client:
            async with client.stream("POST", "https://api.anthropic.com/v1/messages", headers=headers, json=body) as resp:
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    if not line.startswith("data: "):
                        continue
                    raw = line[6:].strip()
                    if raw == "[DONE]":
                        break
                    try:
                        event = json.loads(raw)
                        if event.get("type") == "content_block_delta":
                            text = event.get("delta", {}).get("text", "")
                            if text:
                                yield f"data: {json.dumps({'content': text})}\n\n"
                    except Exception:
                        continue
    except Exception as exc:
        logger.warning("Anthropic stream failed: %s", exc)
        yield f"data: {json.dumps({'error': str(exc)})}\n\n"
    yield f"data: {json.dumps({'done': True})}\n\n"


@router.post("/stream")
async def chat_stream(
    body: ChatRequest,
    current_user=Depends(get_current_user),
):
    api_key = getattr(settings, "anthropic_api_key", "")
    if api_key:
        gen = _stream_anthropic(body.messages)
    else:
        gen = _stream_ollama(body.messages)

    return StreamingResponse(
        gen,
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/status")
async def chat_status(current_user=Depends(get_current_user)):
    api_key = getattr(settings, "anthropic_api_key", "")
    if api_key:
        return {"provider": "anthropic", "model": "claude-sonnet-4-6", "ready": True}

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await client.get(f"{settings.ollama_url}/api/tags")
            models = [m["name"] for m in r.json().get("models", [])]
            has_model = any(settings.ollama_model in m for m in models)
            return {
                "provider": "ollama",
                "model": settings.ollama_model,
                "ready": has_model,
                "available_models": models,
            }
    except Exception:
        return {
            "provider": "ollama",
            "model": settings.ollama_model,
            "ready": False,
            "error": "Ollama not reachable",
        }
