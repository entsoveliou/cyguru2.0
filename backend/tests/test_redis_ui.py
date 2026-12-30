"""Integration tests for the Redis UI router.

Uses the real testcontainers Redis instance — no mocking of Redis itself.
"""
import pytest
from app.services.redis_service import get_redis


# ── Helpers ───────────────────────────────────────────────────────────────────

async def _seed(key: str, value: str, ttl: int = 300):
    r = await get_redis()
    await r.set(key, value, ex=ttl)


async def _delete(*keys):
    r = await get_redis()
    if keys:
        await r.delete(*keys)


# ── /redis/info ───────────────────────────────────────────────────────────────

async def test_redis_info_shape(admin_client):
    resp = await admin_client.get("/api/v1/redis/info")
    assert resp.status_code == 200
    body = resp.json()
    assert "version" in body
    assert "total_keys" in body
    assert "connected_clients" in body
    assert "used_memory_human" in body
    assert "hit_rate" in body
    assert isinstance(body["hit_rate"], float)
    assert 0.0 <= body["hit_rate"] <= 100.0


async def test_redis_info_version_is_string(admin_client):
    resp = await admin_client.get("/api/v1/redis/info")
    version = resp.json()["version"]
    assert isinstance(version, str)
    # Redis version looks like "7.x.y"
    parts = version.split(".")
    assert len(parts) >= 2
    assert parts[0].isdigit()


async def test_redis_info_total_keys_non_negative(admin_client):
    resp = await admin_client.get("/api/v1/redis/info")
    assert resp.json()["total_keys"] >= 0


async def test_redis_info_requires_auth(client):
    resp = await client.get("/api/v1/redis/info")
    assert resp.status_code == 403


async def test_redis_info_role_is_master(admin_client):
    resp = await admin_client.get("/api/v1/redis/info")
    assert resp.json()["role"] == "master"


# ── /redis/keys ───────────────────────────────────────────────────────────────

async def test_redis_keys_returns_list(admin_client):
    resp = await admin_client.get("/api/v1/redis/keys")
    assert resp.status_code == 200
    body = resp.json()
    assert "keys" in body
    assert "total" in body
    assert isinstance(body["keys"], list)


async def test_redis_keys_string_key_visible(admin_client):
    key = "test:redis_ui:string_key"
    await _seed(key, '{"hello": "world"}')
    try:
        resp = await admin_client.get(f"/api/v1/redis/keys?pattern=test:redis_ui:*")
        assert resp.status_code == 200
        keys = {k["key"] for k in resp.json()["keys"]}
        assert key in keys
    finally:
        await _delete(key)


async def test_redis_keys_key_has_required_fields(admin_client):
    key = "test:redis_ui:fields"
    await _seed(key, "simple-value")
    try:
        resp = await admin_client.get("/api/v1/redis/keys?pattern=test:redis_ui:fields")
        body = resp.json()
        assert len(body["keys"]) >= 1
        entry = next(k for k in body["keys"] if k["key"] == key)
        assert "key" in entry
        assert "type" in entry
        assert "ttl" in entry
        assert "preview" in entry
    finally:
        await _delete(key)


async def test_redis_keys_string_type(admin_client):
    key = "test:redis_ui:type_string"
    await _seed(key, "value123")
    try:
        resp = await admin_client.get("/api/v1/redis/keys?pattern=test:redis_ui:type_string")
        entry = resp.json()["keys"][0]
        assert entry["type"] == "string"
    finally:
        await _delete(key)


async def test_redis_keys_ttl_positive(admin_client):
    key = "test:redis_ui:ttl_key"
    await _seed(key, "val", ttl=200)
    try:
        resp = await admin_client.get("/api/v1/redis/keys?pattern=test:redis_ui:ttl_key")
        entry = resp.json()["keys"][0]
        assert 100 <= entry["ttl"] <= 200
    finally:
        await _delete(key)


async def test_redis_keys_no_match_returns_empty(admin_client):
    resp = await admin_client.get("/api/v1/redis/keys?pattern=test:redis_ui:definitely_nonexistent_xyz_*")
    assert resp.status_code == 200
    assert resp.json()["keys"] == []
    assert resp.json()["total"] == 0


async def test_redis_keys_requires_auth(client):
    resp = await client.get("/api/v1/redis/keys")
    assert resp.status_code == 403


# ── /redis/keys/{key}/value ───────────────────────────────────────────────────

async def test_redis_key_value_string(admin_client):
    import json as _json
    key = "test:redis_ui:value_string"
    data = {"name": "Cyguru", "version": 2}
    await _seed(key, _json.dumps(data))
    try:
        resp = await admin_client.get(f"/api/v1/redis/keys/{key}/value")
        assert resp.status_code == 200
        body = resp.json()
        assert body["key"] == key
        assert body["type"] == "string"
        assert body["value"] == data
    finally:
        await _delete(key)


async def test_redis_key_value_not_found(admin_client):
    resp = await admin_client.get("/api/v1/redis/keys/test:redis_ui:nonexistent_xyz_key/value")
    assert resp.status_code == 404


async def test_redis_key_value_has_ttl(admin_client):
    key = "test:redis_ui:value_ttl"
    await _seed(key, "data", ttl=150)
    try:
        resp = await admin_client.get(f"/api/v1/redis/keys/{key}/value")
        body = resp.json()
        assert 100 <= body["ttl"] <= 150
    finally:
        await _delete(key)


async def test_redis_key_value_requires_auth(client):
    resp = await client.get("/api/v1/redis/keys/somekey/value")
    assert resp.status_code == 403


# ── DELETE /redis/keys/{key} ──────────────────────────────────────────────────

async def test_redis_delete_key(admin_client):
    key = "test:redis_ui:to_delete"
    await _seed(key, "delete-me")
    resp = await admin_client.delete(f"/api/v1/redis/keys/{key}")
    assert resp.status_code == 200
    body = resp.json()
    assert body["deleted"] is True
    assert body["key"] == key

    # Confirm gone
    r = await get_redis()
    assert await r.exists(key) == 0


async def test_redis_delete_nonexistent_key_returns_404(admin_client):
    resp = await admin_client.delete("/api/v1/redis/keys/test:redis_ui:no_such_key_xyz")
    assert resp.status_code == 404


async def test_redis_delete_requires_org_admin(client):
    resp = await client.delete("/api/v1/redis/keys/somekey")
    assert resp.status_code == 403


# ── POST /redis/flush ─────────────────────────────────────────────────────────

async def test_redis_flush_clears_db(admin_client):
    # Seed a few keys
    r = await get_redis()
    await r.set("test:flush:a", "1", ex=60)
    await r.set("test:flush:b", "2", ex=60)

    resp = await admin_client.post("/api/v1/redis/flush")
    assert resp.status_code == 200
    assert resp.json()["flushed"] is True

    # All keys gone
    assert await r.dbsize() == 0


async def test_redis_flush_requires_org_admin(client):
    resp = await client.post("/api/v1/redis/flush")
    assert resp.status_code == 403


# ── Hash / list / set types ───────────────────────────────────────────────────

async def test_redis_keys_hash_type(admin_client):
    r = await get_redis()
    key = "test:redis_ui:hash_key"
    await r.hset(key, mapping={"field1": "v1", "field2": "v2"})
    await r.expire(key, 300)
    try:
        resp = await admin_client.get("/api/v1/redis/keys?pattern=test:redis_ui:hash_key")
        entry = resp.json()["keys"][0]
        assert entry["type"] == "hash"
        assert "2" in entry["preview"]
    finally:
        await _delete(key)


async def test_redis_key_value_hash(admin_client):
    r = await get_redis()
    key = "test:redis_ui:hash_value"
    await r.hset(key, mapping={"x": "1", "y": "2"})
    await r.expire(key, 300)
    try:
        resp = await admin_client.get(f"/api/v1/redis/keys/{key}/value")
        body = resp.json()
        assert body["type"] == "hash"
        assert isinstance(body["value"], dict)
        assert body["value"]["x"] == "1"
    finally:
        await _delete(key)


async def test_redis_keys_list_type(admin_client):
    r = await get_redis()
    key = "test:redis_ui:list_key"
    await r.rpush(key, "a", "b", "c")
    await r.expire(key, 300)
    try:
        resp = await admin_client.get("/api/v1/redis/keys?pattern=test:redis_ui:list_key")
        entry = resp.json()["keys"][0]
        assert entry["type"] == "list"
        assert "3" in entry["preview"]
    finally:
        await _delete(key)
