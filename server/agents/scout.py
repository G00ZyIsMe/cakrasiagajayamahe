"""Scout Agent — recon & enumerasi. Scope-locked: ROE check sebelum packet pertama."""
import os
import time
from urllib.parse import urlparse

import httpx

from ..core import events
from ..core.scope import ScopeViolation, enforce

BASE_URL = os.environ.get("BASE_URL", "http://portal-data-satuan:5000")

# (path, vuln_id|None, judul, deskripsi, severity, confidence)
PROBES = [
    ("/login", "V-02", "Brute-force surface",
     "Halaman login terbuka dan tidak menunjukkan tanda rate-limit — permukaan "
     "brute-force terdeteksi (belum aktif melakukan test kredensial).", "MEDIUM", 0.75),
    ("/admin", "V-03", "Unprotected admin panel",
     "Endpoint /admin merespons 200 tanpa pemeriksaan sesi/role — data sensus "
     "sangat rentan diakses siapa pun yang tahu URL.", "HIGH", 0.95),
]


def run() -> dict:
    events.audit("scout", "PIPELINE_START", f"recon target={BASE_URL}")
    host = urlparse(BASE_URL).hostname
    port = str(urlparse(BASE_URL).port or "80")
    try:
        enforce(host, actor="scout")  # ⚠ ROE hard-refuse by design
    except ScopeViolation as e:
        events.audit("scout", "RECON_ABORTED", str(e))
        return {"ok": False, "reason": "scope-locked"}

    found, reachable = [], []
    with httpx.Client(timeout=3.0) as cl:
        for path, vid, title, desc, sev, conf in PROBES:
            try:
                r = cl.get(BASE_URL + path)
            except httpx.HTTPError as e:
                events.audit("scout", "PROBE_ERROR", f"{path}: {type(e).__name__}")
                continue
            reachable.append(f"{path}={r.status_code}")
            if not events.exists("assets", service=f"portal{path}"):
                events.insert("assets", **dict(
                    service=f"portal{path}", ip=host, port=port,
                    note=f"{path} → HTTP {r.status_code}"))
            if vid and r.status_code == 200:
                payload = dict(ts=time.time(), agent="scout", vuln_id=vid,
                               title=title, description=desc, severity=sev,
                               confidence=conf,
                               evidence=f"GET {BASE_URL}{path} → HTTP {r.status_code}")
                if events.exists("findings", vuln_id=vid, agent="scout"):
                    with events.db() as c:
                        c.execute("UPDATE findings SET evidence=?, confidence=? "
                                  "WHERE vuln_id=? AND agent='scout'",
                                  (payload["evidence"], conf, vid))
                else:
                    fid = events.insert("findings", **payload)
                    found.append({"id": fid, "vuln_id": vid,
                                  "title": title, "severity": sev})

    events.audit("scout", "RECON_DONE",
                 f"reachable={reachable} vulns={[f['vuln_id'] for f in found]}")
    return {"ok": True, "findings": found, "paths": reachable}
