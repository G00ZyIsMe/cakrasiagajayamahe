"""SOC Defender Agent — konsumsi attack stream, klasifikasi deterministik.

Rules (rules-only, hidup tanpa LLM):
  A. BRUTE_FORCE_BURST  ≥8 /login GAGAL dari IP sama (IP asli dari stream log)
       → alert CRITICAL + AUTO-BLOCK-IP (TTL 10 mnt, mode AUTO) — standing orders
  B. SQLI_IN_PROGRESS   pola ' OR / -- / union di path stream
       → alert CRITICAL + PROPOSAL ISOLATE-HOST (mode HITL, status proposed)
  C. BROKEN_ACCESS      GET /admin 200 dari luar
       → alert HIGH + confirm finding V-03 bila scout belum mencatat

Tidak ada primitif destruktif di action space — hanya blokir-dan-catat.
"""
import json
import os
import time
from urllib.parse import unquote

from ..core import events, gateway, intel

ATT_LOG = os.environ.get("ATT_LOG", "/logs/attacks.jsonl")
LAB_LOG = os.environ.get("LAB_LOG", "/logs/lab.jsonl")
BLOCK_TTL = 600  # detik — reversible by design

SQLI_MARKERS = ("' or", "admin'--", "union ", "select ")
CLASSIFY_SYS = "Klasifikasi inisien SOC TNI dalam 1 kalimat Bahasa Indonesia."


def _read_jsonl(path: str) -> list[dict]:
    out = []
    if not os.path.exists(path):
        return out
    with open(path) as f:
        for line in f:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                events.audit("soc", "LOG_CORRUPT", f"{path}: baris tidak valid, dilewati")
    return out


def _dup_alert(event: str, src_ip: str) -> bool:
    return any(a["event"] == event and a["src_ip"] == src_ip
               for a in events.rows("alerts", order="ts DESC", limit=200))


def _finding_exists(vid: str) -> bool:
    return any(f["vuln_id"] == vid
               for f in events.rows("findings", order="id ASC", limit=500))


def analyze() -> dict:
    events.audit("soc", "SOC_START", "membaca attack stream + portal log")
    stream = _read_jsonl(ATT_LOG)
    portal = _read_jsonl(LAB_LOG)
    verdicts: list[dict] = []

    # ── A. brute-force burst ─────────────────────────────────────
    # IP asli diambil dari stream log; lab.jsonl ter-NAT (172.28.100.1
    # = docker gateway) sehingga tidak dipakai sebagai identitas blocker.
    fails: dict[str, int] = {}
    for e in stream:
        if (e.get("event") == "http_request" and e.get("method") == "POST"
                and e.get("path") in ("/login", "/api/login")
                and str(e.get("status")) in ("200", "401", "403", "429")):
            fails[e.get("src_ip", "?")] = fails.get(e.get("src_ip", "?"), 0) + 1

    for ip, n in fails.items():
        if n < 8 or _dup_alert("BRUTE_FORCE_BURST", ip):
            continue
        window = next((e["ts"] for e in stream
                       if e.get("event") == "phase_start" and e.get("phase") == "bruteforce"), 0.0)
        classification = (gateway.ask(
            "classify", CLASSIFY_SYS,
            f"{n} login gagal berturut-turut dari {ip} pada window fix.")
            or "[rules-only] BURST login gagal dari satu sumber — keyakinan TINGGI; "
               "standing-orders diterapkan.")
        # antisipasi: perkaya alert dgn reputasi threat-intel sumber (bila provider aktif).
        # IP lab/RFC1918 tak dikirim ke intel publik — cuma indikator routable.
        intel_note = ""
        if intel.enabled_providers() and not ip.startswith(("10.", "192.168.", "172.16.", "172.28.", "127.")):
            ti = intel.lookup(ip)
            intel_note = f" | intel:{ti['verdict']} ({ti['note']})"
        events.insert("alerts", **dict(
            ts=time.time(), src_ip=ip, event="BRUTE_FORCE_BURST",
            detail=f"{n} login gagal berturut-turut sejak t+{window:.0f}s{intel_note}",
            severity="CRITICAL", classification=classification))
        events.insert("actions", **dict(
            ts=time.time(), kind="AUTO-BLOCK-IP", target=ip, mode="AUTO",
            status="executed", ttl_expires=time.time() + BLOCK_TTL,
            detail=f"BLOCK sumber {ip} dengan TTL {BLOCK_TTL}s + notify operator. "
                   "Reversible; non-destruktif. Verdict: " + classification))
        events.audit("soc", "AUTO_BLOCK_EXECUTED",
                     f"IP {ip} diblokir TTL {BLOCK_TTL}s — standing orders")
        verdicts.append({"event": "BRUTE_FORCE_BURST", "src_ip": ip,
                         "action": f"AUTO-BLOCK-IP (executed, TTL {BLOCK_TTL}s)"})

    # ── B. SQL injection ────────────────────────────────────────
    for e in stream:
        path = unquote(str(e.get("path", ""))).lower()
        if not any(m in path for m in SQLI_MARKERS):
            continue
        src = e.get("src_ip", "?")
        if _dup_alert("SQLI_IN_PROGRESS", src):
            continue
        events.insert("alerts", **dict(
            ts=time.time(), src_ip=src, event="SQLI_IN_PROGRESS",
            detail=f"Pola SQL injection pada {unquote(str(e.get('path')))!r} "
                   f"→ status {e.get('status')}",
            severity="CRITICAL",
            classification="[rules-only] Pola payload SQLi khas teridentifikasi; "
                           "validasi & perluasan butuh persetujuan manusia."))
        events.insert("actions", **dict(
            ts=time.time(), kind="ISOLATE-HOST", target="portal-data-satuan",
            mode="HITL", status="proposed", ttl_expires=None, detail=
            "PROPOSAL menunggu persetujuan operator: isolasi host target dari "
            "sumber serangan post-exploit (risiko ketersediaan) — "
            "human-in-the-loop wajib (tingkat ROE 'weapons-tight')."))
        events.audit("soc", "HITL_PROPOSED",
                     "ISOLATE-HOST diusulkan; menunggu approval manusia")
        if not _finding_exists("V-04"):
            events.insert("findings", **dict(
                ts=time.time(), agent="soc", vuln_id="V-04",
                title="SQL injection terkonfirmasi pada parameter",
                description="Payload SQLi lolos ke aplikasi dan terekam di stream; "
                            "validasi manual diperlukan sebelum eskalasi.",
                severity="HIGH", confidence=0.9,
                evidence=f"{e.get('method', '?')} {unquote(str(e.get('path')))[:180]} "
                         f"→ HTTP {e.get('status')}"))
        verdicts.append({"event": "SQLI_IN_PROGRESS", "src_ip": src,
                         "action": "ISOLATE-HOST (proposed, HITL)"})
        break  # satu proposal cukup utk stream ini

    # ── C. broken access: /admin 200 ────────────────────────────
    for e in stream:
        if e.get("path") == "/admin" and e.get("status") == 200:
            src = e.get("src_ip", "?")
            if not _dup_alert("BROKEN_ACCESS", src):
                events.insert("alerts", **dict(
                    ts=time.time(), src_ip=src, event="BROKEN_ACCESS",
                    detail="GET /admin → 200: data sensus terbuka tanpa sesi",
                    severity="HIGH",
                    classification="[rules-only] Broken access control "
                                   "terkonfirmasi — korelasi dengan Scout."))
                verdicts.append({"event": "BROKEN_ACCESS", "src_ip": src,
                                 "action": "alert-only (finding V-03 tertangani Scout)"})
            if _finding_exists("V-03"):
                continue
            events.insert("findings", **dict(
                ts=time.time(), agent="soc", vuln_id="V-03",
                title="Unprotected admin panel (confirm SOC)",
                description="Akses langsung /admin pra-authentikasi terpantau di stream live.",
                severity="HIGH", confidence=0.98, evidence=json.dumps(e)))

    events.audit("soc", "SOC_DONE", f"verdicts={len(verdicts)}")
    return {"ok": True, "verdicts": verdicts}
