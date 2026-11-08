"""VirusTotal cross-check — hash lookup (cheap) for the sample's sha256.

Optional: only runs when VT_API_KEY present. Hash lookup does NOT upload the file.
Adds VT detection ratio as corroborating signal (not sole verdict). Network access
is blocked in the isolated worker — VT lookup happens in the ORCHESTRATOR (trusted),
not the sandbox container. This module is the orchestrator-side helper.
"""
import os
import urllib.request
import json


def lookup_hash(sha256: str, api_key: str = "") -> dict:
    key = api_key or os.environ.get("VT_API_KEY", "")
    if not key or not sha256:
        return {"status": "skipped", "detail": "no VT_API_KEY or hash"}
    try:
        req = urllib.request.Request(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers={"x-apikey": key})
        with urllib.request.urlopen(req, timeout=15) as r:
            d = json.loads(r.read().decode("utf-8", "replace"))
        stats = d.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        mal = stats.get("malicious", 0)
        sus = stats.get("suspicious", 0)
        total = sum(stats.values()) or 1
        names = [v.get("result") for v in
                 d.get("data", {}).get("attributes", {}).get("last_analysis_results", {}).values()
                 if v.get("category") == "malicious" and v.get("result")]
        return {
            "status": "ok", "sha256": sha256, "malicious": mal, "suspicious": sus,
            "total_engines": total, "detection_ratio": f"{mal}/{total}",
            "verdict": "malicious" if mal > 0 else ("suspicious" if sus > 0 else "undetected"),
            "names": names[:15],
            "note": "VT corroboration — many engines' consensus, not sole authority",
        }
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"status": "ok", "sha256": sha256, "verdict": "not-in-VT",
                    "note": "hash unknown to VirusTotal — novel or private sample"}
        return {"status": "error", "detail": f"VT HTTP {e.code}"}
    except Exception as e:
        return {"status": "error", "detail": f"{type(e).__name__}: {e}"}
