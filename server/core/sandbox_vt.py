"""VirusTotal integration — runs in ORCHESTRATOR (has network), NOT the sandbox worker.

Hash lookup is free/quota-light and does NOT upload the sample. File submit is
opt-in (VT_SUBMIT=1) to avoid leaking internal samples. Merges VT consensus with
the static verdict — VT corroborates, never solely decides.
"""
from __future__ import annotations
import json
import os
import urllib.request

from . import events


def _vt_key() -> str:
    return os.environ.get("VT_API_KEY", "")


def hash_lookup(sha256: str) -> dict:
    """Query VT for a file hash. No upload. Returns detection consensus."""
    key = _vt_key()
    if not key:
        return {"status": "no-key", "note": "VT_API_KEY tidak diset — skip cross-check"}
    if not sha256:
        return {"status": "error", "detail": "no sha256"}
    try:
        req = urllib.request.Request(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers={"x-apikey": key, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=20) as r:
            d = json.loads(r.read().decode("utf-8", "replace"))
        attrs = d.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
        total = sum(stats.values()) or 1
        names = [v.get("result") for v in attrs.get("last_analysis_results", {}).values()
                 if v.get("category") in ("malicious", "suspicious") and v.get("result")]
        events.audit("sandbox", "VT_LOOKUP", f"sha256={sha256[:16]} {mal}/{total}")
        return {"status": "ok", "positives": mal, "suspicious": sus, "total": total,
                "detection_ratio": f"{mal}/{total}",
                "reputation": attrs.get("reputation", 0),
                "names": names[:15],
                "verdict": "malicious" if mal >= 3 else ("suspicious" if mal or sus else "undetected")}
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"status": "not-found", "note": "hash tidak dikenal VT — novel/private sample",
                    "positives": 0}
        return {"status": "error", "detail": f"VT HTTP {e.code}"}
    except Exception as e:
        return {"status": "error", "detail": f"{type(e).__name__}: {e}"}


def merge_verdict(vt: dict, static_risk: str, static_indicators: int) -> dict:
    """Gabungkan VT consensus + static risk → verdict akhir yang bisa dipertanggungjawabkan."""
    pos = vt.get("positives", 0)
    if vt.get("status") == "ok":
        if pos >= 10:
            final, conf = "malicious", "high"
        elif pos >= 3:
            final, conf = "malicious", "medium"
        elif pos >= 1:
            final = "suspicious" if static_risk in ("high", "critical") else "low-rep"
            conf = "medium"
        else:
            final = "undetected-by-VT" if static_indicators == 0 else f"static-{static_risk}"
            conf = "low" if static_indicators == 0 else "medium"
    else:  # no VT data — rely on static
        final = f"static-{static_risk}" if static_indicators else "no-indicators"
        conf = "low" if not static_indicators else "medium"
    return {"final_verdict": final, "confidence": conf,
            "vt_positives": pos, "static_risk": static_risk,
            "reasoning": (f"VT {pos} positif + static risk {static_risk} "
                          f"({static_indicators} indikator) → {final}"),
            "note": "VT corroborates static analysis — neither alone is authoritative"}


def submit_file(data: bytes, filename: str) -> dict:
    """Upload sample to VT — OPT-IN only (VT_SUBMIT=1). Avoids leaking internal samples."""
    if os.environ.get("VT_SUBMIT", "") not in ("1", "true", "yes"):
        return {"status": "disabled", "note": "VT submit opt-in — set VT_SUBMIT=1. "
                "Default OFF agar sample internal tidak bocor."}
    key = _vt_key()
    if not key:
        return {"status": "no-key"}
    if len(data) > 32 * 1024 * 1024:
        return {"status": "error", "detail": "sample > 32MB"}
    try:
        boundary = "----garudavt"
        body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
                f"filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                ).encode() + data + f"\r\n--{boundary}--\r\n".encode()
        req = urllib.request.Request("https://www.virustotal.com/api/v3/files",
                                     data=body, headers={"x-apikey": key,
                                     "Content-Type": f"multipart/form-data; boundary={boundary}"})
        with urllib.request.urlopen(req, timeout=60) as r:
            d = json.loads(r.read().decode("utf-8", "replace"))
        events.audit("sandbox", "VT_SUBMIT", f"{filename} submitted to VT")
        return {"status": "ok", "submitted": True, "analysis_id": d.get("data", {}).get("id", "")}
    except Exception as e:
        return {"status": "error", "detail": f"{type(e).__name__}: {e}"}
