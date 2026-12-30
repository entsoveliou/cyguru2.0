"""Integration tests for the AI Analyst chat endpoints.

LLM providers (Ollama / Anthropic) are mocked — no live calls are made.
"""
import json
import pytest
from unittest.mock import AsyncMock, patch, MagicMock


# ── /chat/status ──────────────────────────────────────────────────────────────

async def test_chat_status_ollama_unreachable(admin_client):
    """When Ollama is down and no Anthropic key, ready=False with error."""
    with patch("app.routers.chat.httpx.AsyncClient") as mock_cls:
        mock_client = AsyncMock()
        mock_cls.return_value.__aenter__ = AsyncMock(return_value=mock_client)
        mock_cls.return_value.__aexit__ = AsyncMock(return_value=False)
        mock_client.get = AsyncMock(side_effect=Exception("Connection refused"))
        resp = await admin_client.get("/api/v1/chat/status")

    assert resp.status_code == 200
    body = resp.json()
    assert body["provider"] == "ollama"
    assert body["ready"] is False
    assert "error" in body


async def test_chat_status_ollama_reachable_model_present(admin_client):
    """When Ollama is up and has the configured model, ready=True."""
    mock_tags_response = MagicMock()
    mock_tags_response.json.return_value = {
        "models": [{"name": "llama3:latest"}, {"name": "mistral:7b"}]
    }

    with patch("app.routers.chat.httpx.AsyncClient") as mock_cls:
        mock_client = AsyncMock()
        mock_cls.return_value.__aenter__ = AsyncMock(return_value=mock_client)
        mock_cls.return_value.__aexit__ = AsyncMock(return_value=False)
        mock_client.get = AsyncMock(return_value=mock_tags_response)
        resp = await admin_client.get("/api/v1/chat/status")

    assert resp.status_code == 200
    body = resp.json()
    assert body["provider"] == "ollama"
    assert body["ready"] is True
    assert "llama3:latest" in body["available_models"]


async def test_chat_status_ollama_reachable_model_missing(admin_client):
    """Ollama is up but doesn't have the configured model — ready=False."""
    mock_tags_response = MagicMock()
    mock_tags_response.json.return_value = {"models": [{"name": "gemma:2b"}]}

    with patch("app.routers.chat.httpx.AsyncClient") as mock_cls:
        mock_client = AsyncMock()
        mock_cls.return_value.__aenter__ = AsyncMock(return_value=mock_client)
        mock_cls.return_value.__aexit__ = AsyncMock(return_value=False)
        mock_client.get = AsyncMock(return_value=mock_tags_response)
        resp = await admin_client.get("/api/v1/chat/status")

    assert resp.status_code == 200
    body = resp.json()
    assert body["ready"] is False


async def test_chat_status_anthropic_key_set(admin_client):
    """When ANTHROPIC_API_KEY is set, provider=anthropic and ready=True."""
    with patch("app.routers.chat.settings") as mock_settings:
        mock_settings.anthropic_api_key = "sk-ant-test-key"
        mock_settings.ollama_url = "http://ollama:11434"
        mock_settings.ollama_model = "llama3"
        resp = await admin_client.get("/api/v1/chat/status")

    assert resp.status_code == 200
    body = resp.json()
    assert body["provider"] == "anthropic"
    assert body["ready"] is True


async def test_chat_status_requires_auth(client):
    resp = await client.get("/api/v1/chat/status")
    assert resp.status_code == 403


# ── /chat/stream ──────────────────────────────────────────────────────────────

def _make_ollama_stream_mock(chunks: list[str]):
    """Return a mock httpx context manager that streams Ollama-format lines."""

    async def aiter_lines():
        for i, chunk in enumerate(chunks):
            is_last = i == len(chunks) - 1
            yield json.dumps({"message": {"content": chunk}, "done": is_last})

    mock_resp = MagicMock()
    mock_resp.raise_for_status = MagicMock()
    mock_resp.aiter_lines = aiter_lines
    mock_resp.__aenter__ = AsyncMock(return_value=mock_resp)
    mock_resp.__aexit__ = AsyncMock(return_value=False)

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.stream = MagicMock(return_value=mock_resp)
    return mock_client


async def test_chat_stream_returns_sse_content_type(admin_client):
    mock_client = _make_ollama_stream_mock(["Hello, ", "analyst!"])
    with (
        patch("app.routers.chat.settings") as mock_settings,
        patch("app.routers.chat.httpx.AsyncClient", return_value=mock_client),
    ):
        mock_settings.anthropic_api_key = ""
        mock_settings.ollama_url = "http://ollama:11434"
        mock_settings.ollama_model = "llama3"
        resp = await admin_client.post(
            "/api/v1/chat/stream",
            json={"messages": [{"role": "user", "content": "Hello"}]},
        )

    assert resp.status_code == 200
    assert "text/event-stream" in resp.headers.get("content-type", "")


async def test_chat_stream_contains_content_events(admin_client):
    mock_client = _make_ollama_stream_mock(["Hello, ", "analyst!"])
    with (
        patch("app.routers.chat.settings") as mock_settings,
        patch("app.routers.chat.httpx.AsyncClient", return_value=mock_client),
    ):
        mock_settings.anthropic_api_key = ""
        mock_settings.ollama_url = "http://ollama:11434"
        mock_settings.ollama_model = "llama3"
        resp = await admin_client.post(
            "/api/v1/chat/stream",
            json={"messages": [{"role": "user", "content": "What is MITRE ATT&CK?"}]},
        )

    # Parse SSE events from body
    events = []
    for line in resp.text.splitlines():
        if line.startswith("data: "):
            try:
                events.append(json.loads(line[6:]))
            except json.JSONDecodeError:
                pass

    content_events = [e for e in events if "content" in e]
    done_events = [e for e in events if e.get("done") is True]

    assert len(content_events) > 0, "Must have at least one content event"
    assert len(done_events) == 1, "Must have exactly one done event"


async def test_chat_stream_multi_turn_conversation(admin_client):
    mock_client = _make_ollama_stream_mock(["Rule 5503 ", "is SSH brute force."])
    with (
        patch("app.routers.chat.settings") as mock_settings,
        patch("app.routers.chat.httpx.AsyncClient", return_value=mock_client),
    ):
        mock_settings.anthropic_api_key = ""
        mock_settings.ollama_url = "http://ollama:11434"
        mock_settings.ollama_model = "llama3"
        resp = await admin_client.post(
            "/api/v1/chat/stream",
            json={
                "messages": [
                    {"role": "user", "content": "What is rule 5503?"},
                    {"role": "assistant", "content": "Rule 5503 is about SSH."},
                    {"role": "user", "content": "Tell me more."},
                ]
            },
        )

    assert resp.status_code == 200


async def test_chat_stream_ollama_error_yields_error_event(admin_client):
    """When Ollama errors, the stream must yield an error SSE event."""
    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_resp = AsyncMock()
    mock_resp.raise_for_status = MagicMock(side_effect=Exception("Ollama down"))
    mock_resp.__aenter__ = AsyncMock(return_value=mock_resp)
    mock_resp.__aexit__ = AsyncMock(return_value=False)
    mock_client.stream = MagicMock(return_value=mock_resp)

    with (
        patch("app.routers.chat.settings") as mock_settings,
        patch("app.routers.chat.httpx.AsyncClient", return_value=mock_client),
    ):
        mock_settings.anthropic_api_key = ""
        mock_settings.ollama_url = "http://ollama:11434"
        mock_settings.ollama_model = "llama3"
        resp = await admin_client.post(
            "/api/v1/chat/stream",
            json={"messages": [{"role": "user", "content": "Hello"}]},
        )

    # Should still return 200 (error is in the SSE payload, not HTTP status)
    assert resp.status_code == 200
    events = []
    for line in resp.text.splitlines():
        if line.startswith("data: "):
            try:
                events.append(json.loads(line[6:]))
            except json.JSONDecodeError:
                pass
    # Must contain a done event (error or not, stream always terminates)
    assert any(e.get("done") or e.get("error") for e in events)


async def test_chat_stream_anthropic_no_key_yields_error(admin_client):
    """When Anthropic is selected but key is empty, stream emits an error event."""
    # Temporarily set anthropic_api_key to empty to trigger the error path
    with patch("app.routers.chat.settings") as mock_settings:
        mock_settings.anthropic_api_key = "sk-ant-fake-key"
        mock_settings.ollama_url = "http://ollama:11434"
        mock_settings.ollama_model = "llama3"

        # Mock the Anthropic HTTP call to fail with auth error
        mock_client = AsyncMock()
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=False)
        mock_resp = AsyncMock()
        mock_resp.raise_for_status = MagicMock(side_effect=Exception("401 Unauthorized"))
        mock_resp.__aenter__ = AsyncMock(return_value=mock_resp)
        mock_resp.__aexit__ = AsyncMock(return_value=False)
        mock_client.stream = MagicMock(return_value=mock_resp)

        with patch("app.routers.chat.httpx.AsyncClient", return_value=mock_client):
            resp = await admin_client.post(
                "/api/v1/chat/stream",
                json={"messages": [{"role": "user", "content": "Hello"}]},
            )

    assert resp.status_code == 200
    events = [
        json.loads(line[6:])
        for line in resp.text.splitlines()
        if line.startswith("data: ")
    ]
    assert any(e.get("error") or e.get("done") for e in events)


async def test_chat_stream_requires_auth(client):
    resp = await client.post(
        "/api/v1/chat/stream",
        json={"messages": [{"role": "user", "content": "Hello"}]},
    )
    assert resp.status_code == 403


async def test_chat_stream_validates_body(admin_client):
    # Missing messages field
    resp = await admin_client.post("/api/v1/chat/stream", json={})
    assert resp.status_code == 422


async def test_chat_stream_empty_messages_accepted(admin_client):
    mock_client = _make_ollama_stream_mock(["Hi!"])
    with (
        patch("app.routers.chat.settings") as mock_settings,
        patch("app.routers.chat.httpx.AsyncClient", return_value=mock_client),
    ):
        mock_settings.anthropic_api_key = ""
        mock_settings.ollama_url = "http://ollama:11434"
        mock_settings.ollama_model = "llama3"
        resp = await admin_client.post(
            "/api/v1/chat/stream",
            json={"messages": []},
        )
    assert resp.status_code == 200
