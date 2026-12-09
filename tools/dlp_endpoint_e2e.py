#!/usr/bin/env python3
"""End-to-end DLP endpoint vector proof.

Logs in as the panel admin, creates a short-lived endpoint ingest token, posts
one validated event for each endpoint egress vector, then verifies that every
vector is accepted, detected, and counted in /api/dlp/state.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

VECTORS = [
    ("removable", "E:", r"E:\poc\nasabah.csv", "endpoint-usb-write"),
    ("network", r"\\fileserver\share", r"\\fileserver\share\nasabah.csv", "endpoint-network-share"),
    ("cloud", r"C:\Users\poc\OneDrive", r"C:\Users\poc\OneDrive\nasabah.csv", "endpoint-cloud-sync"),
    ("print", "HP-LaserJet", "nasabah-rahasia.pdf", "endpoint-print"),
    ("clipboard", "clipboard", "clipboard", "endpoint-clipboard"),
    ("local", r"C:\Users\poc\watch", r"C:\Users\poc\watch\nasabah.csv", "endpoint-sensitive-path"),
]


def load_password(explicit: str | None) -> str:
    if explicit:
        return explicit
    if os.environ.get("GARUDA_ADMIN_PASSWORD"):
        return os.environ["GARUDA_ADMIN_PASSWORD"]
    env = Path(".env")
    if env.exists():
        for line in env.read_text().splitlines():
            if line.startswith("GARUDA_ADMIN_PASSWORD="):
                return line.split("=", 1)[1].strip()
    raise SystemExit("GARUDA_ADMIN_PASSWORD not set and not found in .env")


def call(base: str, method: str, path: str, body=None, headers=None):
    data = None
    if body is not None:
        data = json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=20) as response:
            return response.status, json.loads(response.read().decode() or "{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode(errors="replace")
        raise SystemExit(f"{method} {path} -> HTTP {exc.code}: {raw}") from None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:18090")
    parser.add_argument("--password", default=None)
    parser.add_argument("--user", default="admin")
    parser.add_argument("--name", default="poc-endpoint-e2e")
    args = parser.parse_args()
    base = args.base.rstrip("/")

    status, login = call(base, "POST", "/api/login", {
        "username": args.user,
        "password": load_password(args.password),
    })
    if status != 200 or not login.get("token"):
        raise SystemExit(f"login failed: {status} {login}")
    bearer = {"Authorization": "Bearer " + login["token"]}

    status, token_result = call(base, "POST", "/api/dlp/tokens",
                                {"channel": "endpoint", "name": args.name}, bearer)
    ingest_token = token_result.get("token")
    if status != 200 or not ingest_token:
        raise SystemExit(f"token create failed: {status} {token_result}")

    run_id = time.strftime("%Y%m%d%H%M%S", time.gmtime())
    now = time.time()
    events = []
    hosts = {}
    for index, (dest_type, destination, path, policy) in enumerate(VECTORS):
        host = f"poc-{run_id}-{dest_type}"
        hosts[dest_type] = host
        events.append({
            "channel": "endpoint",
            "source": "cakra-dlp-poc",
            "host": host,
            "user": r"poc\dlp",
            "destination_type": dest_type,
            "destination": destination,
            "path": path,
            "policy": policy,
            "action": "report",
            "severity": "high",
            "data_class": "PII",
            "confidence": 0.97,
            "validators": ["nik"],
            "match_count": 1,
            "evidence": "nik:3201****0001",
            "bytes": 4096,
            "ts": now + index,
        })

    status, ingest = call(base, "POST", "/api/dlp/ingest", {
        "channel": "endpoint",
        "source": "cakra-dlp-poc",
        "events": events,
    }, {"X-DLP-Token": ingest_token})
    if status != 200 or ingest.get("accepted") != len(events):
        raise SystemExit(f"ingest failed: {status} {ingest}")

    status, state = call(base, "GET", "/api/dlp/state", headers=bearer)
    vectors = state.get("stats", {}).get("endpoint_vectors", {})
    missing = [name for name in hosts if vectors.get(name, 0) < 1]
    detected_hosts = {
        str((det.get("evidence") or {}).get("host") or "")
        for det in state.get("detections", [])
        if det.get("rule_id") == "DLP-ENDPOINT-001"
    }
    undetected = [name for name, host in hosts.items() if host not in detected_hosts]
    if missing or undetected:
        raise SystemExit(json.dumps({
            "vectors": vectors,
            "missing": missing,
            "undetected": undetected,
            "detections": state.get("detections", []),
        }, ensure_ascii=False, indent=2))

    print(json.dumps({
        "ok": True,
        "accepted": ingest["accepted"],
        "detections_created": len(ingest.get("detections", [])),
        "vectors": vectors,
        "hosts": hosts,
        "detected_hosts": sorted(detected_hosts),
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
