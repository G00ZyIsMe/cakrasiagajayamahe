#!/usr/bin/env python3
"""DLP exfiltration drill untuk Cakra Siaga.

Mengirim event sintetis ke /api/dlp/ingest untuk menguji jalur deteksi dan SOAR.
Tidak menyentuh email asli, tidak mengunggah data nyata, tidak memakai kredensial
produksi kecuali token yang diberikan operator.

Contoh:
  python3 tools/dlp_exfil_drill.py --base http://127.0.0.1:8000 \
      --token "$TOK" --scenario labeled_email
  python3 tools/dlp_exfil_drill.py --base "$BASE" --token "$TOK" \
      --scenario slow_insider --count 6 --sleep 2
"""
from __future__ import annotations

import argparse
import json
import time
import urllib.error
import urllib.request


def post(base: str, token: str, tenant: str, payload: dict,
         timeout: int = 20) -> dict:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        base.rstrip("/") + "/api/dlp/ingest", data=data, method="POST",
        headers={"Authorization": "Bearer " + token,
                 "Content-Type": "application/json",
                 "X-Tenant": tenant})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as r:
            return json.loads(r.read(1_000_000).decode("utf-8", "replace") or "{}")
    except urllib.error.HTTPError as e:
        raise SystemExit("HTTP %s: %s" % (
            e.code, e.read(1000).decode("utf-8", "replace")))
    except urllib.error.URLError as e:
        raise SystemExit("koneksi gagal: %s" % e)


def event(kind: str, i: int, tenant: str) -> dict:
    now = time.time()
    if kind == "labeled_email":
        return {
            "sender": "budi@corp.id", "recipient": "pihak.luar@gmail.com",
            "policy": "PII-External", "action": "block", "severity": "high",
            "data_class": "PII", "message_id": "drill-email-%s-%d" % (tenant, i),
            "subject": "Laporan nasabah Q4", "bytes": 48213,
            "external": True, "ts": now,
        }
    if kind == "personal_cloud":
        return {
            "user": "sari@corp.id", "url": "https://www.dropbox.com/upload/%d.zip" % i,
            "policy": "Cloud-Personal", "action": "block", "severity": "high",
            "data_class": "CONFIDENTIAL", "bytes": 8_400_000,
            "external": True, "ts": now,
        }
    if kind == "mass_download":
        return {
            "user": "insider@corp.id",
            "url": "https://files.example.net/export/%d.csv" % i,
            "policy": "Mass-Export", "action": "report", "severity": "high",
            "data_class": "FINANCE", "bytes": 12_000_000,
            "external": True, "ts": now,
        }
    if kind == "slow_insider":
        return {
            "sender": "insider@corp.id", "recipient": "drop%d@gmail.com" % i,
            "policy": "PII", "action": "report", "severity": "high",
            "data_class": "PII", "message_id": "drill-slow-%s-%d" % (tenant, i),
            "bytes": 120_000, "external": True, "ts": now,
        }
    raise SystemExit("scenario tidak dikenal: %s" % kind)


SCENARIOS = ("labeled_email", "personal_cloud", "mass_download", "slow_insider")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", default="http://127.0.0.1:8000")
    ap.add_argument("--token", required=True)
    ap.add_argument("--tenant", default="default")
    ap.add_argument("--scenario", choices=SCENARIOS, default="labeled_email")
    ap.add_argument("--count", type=int, default=1)
    ap.add_argument("--sleep", type=float, default=0.0)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    total = {"accepted": 0, "detections": 0, "suppressed": 0, "duplicates": 0}
    for i in range(max(1, args.count)):
        ev = event(args.scenario, i, args.tenant)
        if args.dry_run:
            print(json.dumps(ev, ensure_ascii=False))
            continue
        out = post(args.base, args.token, args.tenant, {"channel": "web"
                   if args.scenario in ("personal_cloud", "mass_download") else "email",
                   "events": [ev]})
        for k in total:
            val = out.get(k)
            total[k] += len(val) if isinstance(val, list) else int(val or 0)
        print("event %d: accepted=%s detections=%s suppressed=%s" % (
            i + 1, out.get("accepted"), out.get("detections"),
            out.get("suppressed")))
        if args.sleep and i + 1 < args.count:
            time.sleep(max(0.0, args.sleep))
    if not args.dry_run:
        print("TOTAL", json.dumps(total, ensure_ascii=False))


if __name__ == "__main__":
    main()
