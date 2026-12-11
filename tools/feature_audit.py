#!/usr/bin/env python3
"""Audit fitur CAKRA SIAGA terhadap server yang sedang berjalan.

Kriteria lulus (ditetapkan di sini, bukan oleh server):
  PASS  : HTTP 200 DAN bentuk data sesuai (key/tipe/jumlah minimum).
  FAIL  : HTTP != 200, key wajib hilang, tipe salah, atau halaman tanpa shell.
  SKIP  : fitur bergantung jaringan eksternal (Radar/MISP) dan sumber tidak
          dapat dihubungi; bukan kegagalan produk.

Jalankan: python3 tools/feature_audit.py [--base http://127.0.0.1:8080]
Keluar dengan kode 1 bila ada FAIL.
"""
import argparse
import json
import sys
import urllib.error
import urllib.request

PASS, FAIL, SKIP = "PASS", "FAIL", "SKIP"
RESULTS = []


def record(name, status, detail):
    RESULTS.append({"check": name, "status": status, "detail": detail})
    print(f"[{status:4}] {name:38} {detail}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def req(base, path, method="GET", body=None, token=None, cookie=None, timeout=20,
        follow=True):
    url = base + path
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", "Bearer " + token)
    if cookie:
        r.add_header("Cookie", "garuda_token=" + cookie)
    try:
        opener = urllib.request.build_opener() if follow else urllib.request.build_opener(_NoRedirect)
        with opener.open(r, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, dict(resp.headers), raw
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()
    except Exception as e:  # network/timeout
        return 0, {}, str(e).encode()


def jget(base, path, token=None, method="GET", body=None, timeout=20):
    status, headers, raw = req(base, path, method, body, token, timeout=timeout)
    try:
        return status, headers, json.loads(raw.decode() or "{}")
    except Exception:
        return status, headers, {}


def need(cond, name, detail_ok, detail_bad):
    record(name, PASS if cond else FAIL, detail_ok if cond else detail_bad)
    return cond


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8080")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default="garuda-3n9iO0FlEx8i")
    args = ap.parse_args()
    base = args.base.rstrip("/")

    # ── Gerbang auth ─────────────────────────────────────────────
    status, _, _ = req(base, "/api/state")
    need(status == 401, "auth: /api/state tanpa token", "401", f"status={status}")

    status, headers, _ = req(base, "/siem", follow=False)
    loc = headers.get("location", "")
    need(status in (302, 303) and loc.startswith("/?next="), "page guard: /siem tanpa sesi",
         f"{status} -> {loc}", f"status={status} loc={loc}")

    status, _, data = jget(base, "/api/health")
    need(status == 200 and (data.get("ok") is True or data.get("status") == "ok"),
         "health", f"{data.get('status') or data.get('ok')}", f"status={status}")

    status, _, data = jget(base, "/api/login", method="POST",
                           body={"username": args.user, "password": args.password})
    token = data.get("token", "")
    need(status == 200 and bool(token), "login + token", "token terbit",
         f"status={status} body={str(data)[:120]}")
    if not token:
        print("\nTidak bisa melanjutkan tanpa token.")
        return 1

    status, _, data = jget(base, "/api/me", token=token)
    need(status == 200 and data.get("username") == args.user, "profil /api/me",
         data.get("username", "?"), f"status={status}")

    # ── State inti ───────────────────────────────────────────────
    checks = [
        ("state dashboard", "/api/state", ("findings", "alerts", "actions", "assets", "audit")),
        ("pipeline agen", "/api/agents", ("agents",)),
        ("EDR state", "/api/edr/state", ("stats", "endpoints", "fim", "actions", "detections")),
        ("SIEM state", "/api/siem/state", ("stats", "sources", "events", "detections", "rules")),
        ("SOAR state", "/api/soar/state", ("playbooks", "triggers", "runs")),
        ("sigma rules", "/api/sigma/state", ("rules", "count")),
        ("hunts tersimpan", "/api/hunts", ("hunts",)),
        ("vuln management", "/api/vuln/state", ("entries", "by_severity")),
        ("source health", "/api/siem/sources/health", ("sources",)),
        ("UEBA", "/api/ueba/users", ("users",)),
        ("deception", "/api/deception/state", ("tokens",)),
        ("OT/ICS", "/api/ot/state", ("devices",)),
        ("EDR artifacts", "/api/edr/artifacts", ("artifacts",)),
        ("C2 lab state", "/api/c2/state", ("listeners", "implants", "sessions")),
        ("users", "/api/users", ("users",)),
        ("hunting providers", "/api/hunting/providers", ("providers",)),
        ("sandbox health", "/api/sandbox/health", ("ok", "isolation")),
        ("sandbox jobs", "/api/sandbox/jobs", None),
    ]
    for name, path, keys in checks:
        status, _, data = jget(base, path, token=token)
        if status != 200:
            record(name, FAIL, f"status={status}")
            continue
        if keys is None:
            record(name, PASS, "200")
            continue
        missing = [k for k in keys if k not in data]
        record(name, PASS if not missing else FAIL,
               "keys lengkap" if not missing else "hilang: " + ",".join(missing))

    # ── MITRE & rule count ──────────────────────────────────────
    status, _, data = jget(base, "/api/siem/mitre", token=token)
    tactics = data.get("tactics") or []
    need(status == 200 and len(tactics) == 14, "MITRE 14 taktik",
         f"{len(tactics)} taktik", f"status={status} n={len(tactics)}")

    status, _, data = jget(base, "/api/siem/state", token=token)
    rules = data.get("rules") or {}
    need(status == 200 and len(rules) >= 17, "rule native >= 17",
         f"{len(rules)} rule", f"n={len(rules)}")

    status, _, data = jget(base, "/api/sigma/state", token=token)
    scount = data.get("count") or len(data.get("rules") or [])
    need(status == 200 and scount >= 6, "sigma >= 6",
         f"{scount} sigma", f"n={scount}")

    # ── Laporan & halaman ───────────────────────────────────────
    status, headers, raw = req(base, "/api/report", token=token)
    ctype = headers.get("content-type", "")
    need(status == 200 and "text/html" in ctype and b"CAKRA" in raw,
         "laporan HTML", "200 text/html", f"status={status} type={ctype}")

    pages = ["/dlp.html", "/report.html", "/index.html", "/my.html", "/admin.html",
             "/users.html", "/siem.html", "/soar.html", "/playbooks.html", "/remote.html"]
    bad = []
    for page in pages:
        status, _, raw = req(base, page, cookie=token)
        if status != 200 or b"garuda.js?v=" not in raw:
            bad.append(f"{page}:{status}")
    need(not bad, "10 halaman + shell", "semua 200 + shell", "gagal: " + ",".join(bad))

    # ── Fitur aktif (mutasi aman + cleanup) ─────────────────────
    import time as _time
    stamp = str(int(_time.time()))

    status, _, data = jget(base, "/api/sigma/reload", token=token, method="POST", body={})
    need(status == 200 and data.get("ok") is True, "sigma reload panas",
         f"{data.get('count', '?')} rule", f"status={status}")

    status, _, data = jget(base, "/api/siem/sources/health/check", token=token,
                           method="POST", body={})
    need(status == 200 and data.get("ok") is True, "source health check",
         f"created={data.get('created')}", f"status={status}")

    status, _, data = jget(base, "/api/deception/tokens", token=token, method="POST",
                           body={"kind": "honeytoken_user", "value": "audit-" + stamp,
                                 "note": "feature audit"})
    tid = data.get("id")
    if status == 200 and not tid:
        _, _, st = jget(base, "/api/deception/state", token=token)
        for row in st.get("tokens") or []:
            if row.get("value") == "audit-" + stamp:
                tid = row.get("id")
                break
    ok_add = status == 200 and bool(tid)
    if ok_add:
        ds, _, _ = req(base, f"/api/deception/tokens/{tid}", method="DELETE", token=token)
        ok_add = ds in (200, 204)
    need(ok_add, "deception add+delete", "token dibuat & dihapus", f"status={status}")

    status, _, data = jget(base, "/api/soar/playbooks", token=token, method="POST",
                           body={"name": "audit-" + stamp, "description": "feature audit",
                                 "steps": [{"kind": "add_note", "note": "feature audit"}], "enabled": False})
    pid = data.get("id")
    ok_pb = status == 200 and bool(pid)
    if ok_pb:
        ds, _, _ = req(base, f"/api/soar/playbooks/{pid}", method="DELETE", token=token)
        ok_pb = ds in (200, 204)
    need(ok_pb, "SOAR playbook create+delete", "playbook dibuat & dihapus", f"status={status}")

    status, _, data = jget(base, "/api/hunts", token=token, method="POST",
                           body={"name": "audit-" + stamp, "query": "", "source": "siem",
                                 "type": "", "schedule_sec": 300, "threshold": 1})
    hid = data.get("id")
    ok_h = status == 200 and bool(hid)
    if ok_h:
        rs, _, _ = jget(base, f"/api/hunts/{hid}/run", token=token, method="POST", body={})
        ok_h = rs == 200
    if hid:
        ds, _, _ = req(base, f"/api/hunts/{hid}", method="DELETE", token=token)
        ok_h = ok_h and ds in (200, 204)
    need(ok_h, "hunt save+run+delete", "hunt dijalankan & dihapus", f"status={status}")

    # ── Fitur bergantung jaringan (SKIP bila offline) ───────────
    status, _, data = jget(base, "/api/radar/v2/feed", token=token,
                           method="POST", body={"limit": 5}, timeout=30)
    if status == 200 and (data.get("results") is not None):
        record("radar feed (jaringan)", PASS, f"{data.get('count', len(data.get('results', [])))} CVE")
    elif status in (0, 500, 502, 503, 504):
        record("radar feed (jaringan)", SKIP, f"offline/status={status}")
    else:
        record("radar feed (jaringan)", FAIL, f"status={status}")

    # ── Kontrak UI statis ───────────────────────────────────────
    js = open("server/web/ui/assets/js/garuda.js", encoding="utf-8").read()
    need("table-tools" in js and "MutationObserver" in js,
         "UI: pencarian/paginasi tabel", "enhancer hadir", "enhancer hilang")
    need(js.count("      items: [") == 3 and js.index("dlp.html") < js.index("index.html"),
         "UI: 3 grup navigasi, DLP pertama", "3 grup", "struktur nav tidak sesuai")
    tpl = open("server/web/templates/ui/index.html", encoding="utf-8").read()
    need("garuda.js?v=" in tpl, "cache-bust JS", "ada versi", "tanpa versi")

    # ── Ringkasan ───────────────────────────────────────────────
    counts = {k: sum(1 for r in RESULTS if r["status"] == k) for k in (PASS, FAIL, SKIP)}
    print("\nRingkasan:", counts)
    out = {"summary": counts, "results": RESULTS}
    with open("feature-audit.json", "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2, ensure_ascii=False)
    return 1 if counts[FAIL] else 0


if __name__ == "__main__":
    sys.exit(main())
