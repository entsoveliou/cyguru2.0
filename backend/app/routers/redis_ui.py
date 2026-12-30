import json
from fastapi import APIRouter, Depends, HTTPException, Query

from app.middleware.auth import require_analyst, require_org_admin
from app.models.db_models import User
from app.services.redis_service import get_redis

router = APIRouter()


@router.get("/info")
async def redis_info(current_user: User = Depends(require_analyst)):
    r = await get_redis()
    info = await r.info()
    dbsize = await r.dbsize()
    hits = info.get("keyspace_hits", 0)
    misses = info.get("keyspace_misses", 0)
    total_ops = hits + misses
    hit_rate = round(hits / total_ops * 100, 1) if total_ops > 0 else 0.0
    return {
        "version": info.get("redis_version"),
        "uptime_seconds": info.get("uptime_in_seconds", 0),
        "connected_clients": info.get("connected_clients", 0),
        "used_memory_human": info.get("used_memory_human", "0B"),
        "used_memory_peak_human": info.get("used_memory_peak_human", "0B"),
        "keyspace_hits": hits,
        "keyspace_misses": misses,
        "hit_rate": hit_rate,
        "total_keys": dbsize,
        "maxmemory_human": info.get("maxmemory_human", "0B"),
        "role": info.get("role", "master"),
        "aof_enabled": info.get("aof_enabled", 0),
        "total_commands_processed": info.get("total_commands_processed", 0),
        "instantaneous_ops_per_sec": info.get("instantaneous_ops_per_sec", 0),
        "expired_keys": info.get("expired_keys", 0),
        "evicted_keys": info.get("evicted_keys", 0),
    }


@router.get("/keys")
async def redis_keys(
    pattern: str = Query("*"),
    current_user: User = Depends(require_analyst),
):
    r = await get_redis()
    keys = await r.keys(pattern)
    result = []
    for key in sorted(keys)[:300]:
        try:
            ktype = await r.type(key)
            ttl = await r.ttl(key)
            if ktype == "string":
                raw = await r.get(key)
                try:
                    parsed = json.loads(raw) if raw else None
                    preview = str(parsed)[:120] if parsed is not None else (str(raw)[:120] if raw else "")
                except Exception:
                    preview = str(raw)[:120] if raw else ""
            elif ktype == "hash":
                count = await r.hlen(key)
                preview = f"hash · {count} field{'s' if count != 1 else ''}"
            elif ktype == "list":
                count = await r.llen(key)
                preview = f"list · {count} item{'s' if count != 1 else ''}"
            elif ktype == "set":
                count = await r.scard(key)
                preview = f"set · {count} member{'s' if count != 1 else ''}"
            elif ktype == "zset":
                count = await r.zcard(key)
                preview = f"zset · {count} member{'s' if count != 1 else ''}"
            else:
                preview = ""
            result.append({"key": key, "type": ktype, "ttl": ttl, "preview": preview})
        except Exception:
            pass
    return {"keys": result, "total": len(keys)}


@router.get("/keys/{key:path}/value")
async def get_key_value(key: str, current_user: User = Depends(require_analyst)):
    r = await get_redis()
    ktype = await r.type(key)
    if ktype == "none":
        raise HTTPException(status_code=404, detail="Key not found")

    if ktype == "string":
        raw = await r.get(key)
        try:
            value = json.loads(raw) if raw else raw
        except Exception:
            value = raw
    elif ktype == "hash":
        value = await r.hgetall(key)
    elif ktype == "list":
        value = await r.lrange(key, 0, 99)
    elif ktype == "set":
        value = list(await r.smembers(key))
    elif ktype == "zset":
        value = await r.zrange(key, 0, 99, withscores=True)
        value = [{"member": m, "score": s} for m, s in value]
    else:
        value = None

    return {"key": key, "type": ktype, "value": value, "ttl": await r.ttl(key)}


@router.delete("/keys/{key:path}")
async def delete_key(key: str, current_user: User = Depends(require_org_admin)):
    r = await get_redis()
    deleted = await r.delete(key)
    if not deleted:
        raise HTTPException(status_code=404, detail="Key not found")
    return {"deleted": True, "key": key}


@router.post("/flush")
async def flush_db(current_user: User = Depends(require_org_admin)):
    r = await get_redis()
    await r.flushdb()
    return {"flushed": True}
