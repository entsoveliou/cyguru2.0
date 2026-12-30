#!/usr/bin/env python3
"""
Wazuh Alert Bridge
Tails /var/ossec/logs/alerts/alerts.json and forwards new events to OpenSearch.
Works around Filebeat 7.10.2 sending '_type' which OpenSearch 2.x rejects.
"""
import os, json, time, datetime, ssl, urllib.request, urllib.error, base64

OPENSEARCH_URL  = os.environ.get("OPENSEARCH_URL",      "https://wazuh-indexer:9200")
OS_USER         = os.environ.get("OPENSEARCH_USER",     "admin")
OS_PASS         = os.environ.get("OPENSEARCH_PASSWORD", "WazuhOs@2024!")
ALERTS_FILE     = "/var/ossec/logs/alerts/alerts.json"
STATE_FILE      = "/tmp/alert-bridge-offset"
BATCH_SIZE      = 200
POLL_INTERVAL   = 2  # seconds

_ctx = ssl.create_default_context()
_ctx.check_hostname = False
_ctx.verify_mode = ssl.CERT_NONE

_auth = base64.b64encode(f"{OS_USER}:{OS_PASS}".encode()).decode()


def index_name(ts: str) -> str:
    try:
        dt = datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return f"wazuh-alerts-4.x-{dt.strftime('%Y.%m.%d')}"
    except Exception:
        return f"wazuh-alerts-4.x-{datetime.datetime.utcnow().strftime('%Y.%m.%d')}"


def enrich(ev: dict) -> dict:
    """Add @timestamp from Wazuh timestamp field so OpenSearch time queries work."""
    ts = ev.get("timestamp", "")
    if ts and "@timestamp" not in ev:
        # Wazuh format: "2026-12-22T14:45:40.124+0000" → ISO 8601
        ev["@timestamp"] = ts.replace("+0000", "Z") if ts.endswith("+0000") else ts
    return ev


def bulk_post(events: list) -> None:
    lines = []
    for ev in events:
        idx = index_name(ev.get("timestamp", ""))
        lines.append(json.dumps({"index": {"_index": idx}}))
        lines.append(json.dumps(ev))
    body = ("\n".join(lines) + "\n").encode()
    req = urllib.request.Request(
        f"{OPENSEARCH_URL}/_bulk",
        data=body,
        headers={
            "Content-Type": "application/x-ndjson",
            "Authorization": f"Basic {_auth}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, context=_ctx, timeout=30) as resp:
            result = json.loads(resp.read())
            if result.get("errors"):
                errs = [
                    i["index"]["error"]["reason"]
                    for i in result.get("items", [])
                    if "error" in i.get("index", {})
                ]
                if errs:
                    print(f"[bridge] bulk partial errors: {errs[:3]}")
    except urllib.error.HTTPError as e:
        print(f"[bridge] bulk HTTP {e.code}: {e.read()[:300]}")


def load_offset() -> int:
    try:
        return int(open(STATE_FILE).read().strip())
    except Exception:
        return 0


def save_offset(n: int) -> None:
    with open(STATE_FILE, "w") as f:
        f.write(str(n))


def main():
    print("[bridge] Wazuh Alert Bridge started.")
    offset = load_offset()
    print(f"[bridge] Resuming from offset {offset}")

    while True:
        try:
            if not os.path.exists(ALERTS_FILE):
                time.sleep(5)
                continue

            size = os.path.getsize(ALERTS_FILE)
            if size < offset:
                print("[bridge] File rotated — resetting offset to 0")
                offset = 0
                save_offset(0)

            if size > offset:
                with open(ALERTS_FILE, "r", errors="replace") as fh:
                    fh.seek(offset)
                    events = []
                    for line in fh:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            events.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass
                    new_offset = fh.tell()

                if events:
                    events = [enrich(e) for e in events]
                    for i in range(0, len(events), BATCH_SIZE):
                        bulk_post(events[i:i + BATCH_SIZE])
                    print(f"[bridge] Forwarded {len(events)} alerts → OpenSearch (offset {offset}→{new_offset})")
                    offset = new_offset
                    save_offset(offset)

        except Exception as exc:
            print(f"[bridge] Error: {exc}")

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
