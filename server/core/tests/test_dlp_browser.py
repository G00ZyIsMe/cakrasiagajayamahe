"""Events from the browser extension (agent/browser-extension, CAKRA-33).

The events are built by the extension code itself (node) when node is installed,
otherwise by the copy below. Run from the project root:
    python3 -m server.core.tests.test_dlp_browser
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-dlp-browser-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import auth, dlp, events, siem, soar  # noqa: E402

client = TestClient(webapp.app)
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
SAMPLES = os.path.join(ROOT, "agent", "browser-extension", "tests", "sample_events.js")
_N = iter(range(10**6))

# What sample_events.js printed for extension 1.0.0 (used when node is missing).
_COMMON = {"host": "PC-KEU-01", "action": "report", "origin_app": "Edge 131",
           "vendor": "cakra-browser/1.0.0", "user": "budi"}
FALLBACK = {
    "upload_sensitive": {**_COMMON, "policy": "BROWSER-UPLOAD-SENSITIVE", "severity": "high",
                         "activity": "upload", "url": "https://drive.google.com/drive/my-drive",
                         "path": "nasabah.csv", "bytes": 2048, "origin_type": "local",
                         "origin_path": "nasabah.csv", "subject": "Upload (input), nama file berisi 'nasabah'",
                         "dest_provider": "Google Drive", "sha256": "ab" * 32, "validators": ["nik"],
                         "match_count": 2, "data_class": "PII",
                         "evidence": "nik x2: 3201**********01, 3201**********02"},
    "upload_second": {**_COMMON, "policy": "BROWSER-UPLOAD", "severity": "low", "activity": "upload",
                      "url": "https://drive.google.com/drive/my-drive", "path": "foto.jpg",
                      "bytes": 9000, "origin_type": "local", "origin_path": "foto.jpg",
                      "subject": "Upload (drop)", "dest_provider": "Google Drive", "sha256": "cd" * 32},
    "upload_payroll_mail": {**_COMMON, "policy": "BROWSER-UPLOAD", "severity": "medium",
                            "activity": "upload", "url": "https://mail.google.com/mail/u/0/",
                            "path": "payroll.xlsx", "bytes": 5000, "origin_type": "local",
                            "origin_path": "payroll.xlsx", "dest_provider": "Gmail",
                            "subject": "Upload (input), nama file berisi 'payroll'", "sha256": "ef" * 32},
    "download": {**_COMMON, "policy": "BROWSER-DOWNLOAD", "severity": "low", "activity": "download",
                 "url": "https://files.example.net/a.csv", "origin_type": "web",
                 "origin_url": "https://files.example.net/a.csv",
                 "referrer_url": "https://portal.example.net/list",
                 "path": "C:\\Users\\budi\\Downloads\\a.csv", "bytes": 4096, "subject": "Unduhan text/csv"},
    "text_paste": {**_COMMON, "policy": "BROWSER-TEXT-SENSITIVE", "severity": "high", "activity": "send",
                   "url": "https://web.whatsapp.com/", "origin_type": "clipboard",
                   "subject": "Teks sensitif ditempel ke halaman", "dest_provider": "WhatsApp Web",
                   "validators": ["password"], "match_count": 1, "data_class": "CREDENTIAL",
                   "evidence": "password x1: password=********"},
}


def samples(now: float | None = None) -> dict:
    now = now or time.time()
    node = shutil.which("node")
    if node:
        out = subprocess.run([node, SAMPLES, str(int(now * 1000))], capture_output=True,
                             text=True, timeout=30, check=True)
        return json.loads(out.stdout)
    return {k: {**v, "ts": int(now)} for k, v in FALLBACK.items()}


def _boot() -> None:
    for mod in (events, siem, soar, auth, dlp):
        mod.init_db()
    auth.ensure_superadmin()
    dlp.set_setting("internal_domains", "contoh.id")


def _tenant() -> str:
    return "b%d" % next(_N)


def _staff(tenant: str) -> dict:
    name = "auditor_%d" % next(_N)
    auth.create_user(name, "Tes#2026-kuat", "auditor", "x", actor="admin")
    with events.db() as c:
        c.execute("UPDATE users SET tenant_id=? WHERE username=?", (tenant, name))
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username(name))["token"]}


def _send(token: str, evs: list) -> dict:
    r = client.post("/api/dlp/ingest", headers={"X-DLP-Token": token},
                    json={"channel": "web", "events": evs})
    assert r.status_code == 200, r.text
    return r.json()


def _flow(tenant: str) -> dict:
    return {e["file_name"] or e["details"].get("policy"): e
            for e in client.get("/api/dlp/flow", headers=_staff(tenant)).json()["events"]}


def test_node_and_fallback_agree() -> None:
    if not shutil.which("node"):
        print("  (node not installed: fallback copy used)")
        return
    built = samples(1765000000)
    for key, ev in FALLBACK.items():
        got = {k: v for k, v in built[key].items() if k != "ts"}
        assert got == ev, (key, got)


def test_extension_events_are_accepted_and_shown() -> None:
    tenant = _tenant()
    tok = dlp.create_ingest_token("web", "browser", tenant=tenant, shared=True)["token"]
    s = samples()
    out = _send(tok, list(s.values()))
    assert (out["accepted"], out["skipped"], out["duplicates"]) == (5, 0, 0), out
    flow = _flow(tenant)

    up = flow["nasabah.csv"]
    assert (up["channel"], up["direction"], up["origin_type"], up["dest_type"]) == (
        "web", "out", "local", "web"), up
    assert (up["origin"], up["dest"], up["user"], up["host"]) == (
        "nasabah.csv", "Google Drive", "budi", "PC-KEU-01"), up
    assert up["sha256"] == "ab" * 32
    d = up["details"]
    assert d["origin_app"] == "Edge 131" and d["url"] == "https://drive.google.com/drive/my-drive"
    assert d["validators"] == ["nik"] and d["match_count"] == 2 and d["activity"] == "upload"
    assert d["sensitive"] is True and "3201011205900001" not in json.dumps(up)

    dl = flow["a.csv"]
    assert (dl["direction"], dl["origin_type"], dl["origin"], dl["dest_type"], dl["dest"]) == (
        "in", "web", "files.example.net", "local", "PC-KEU-01"), dl
    assert dl["details"]["referrer_url"] == "https://portal.example.net/list"
    assert dl["details"]["path"] == "C:\\Users\\budi\\Downloads\\a.csv"
    assert "RAHASIA" not in json.dumps(dl)

    txt = flow["BROWSER-TEXT-SENSITIVE"]
    assert (txt["direction"], txt["origin_type"], txt["dest"]) == ("out", "clipboard", "WhatsApp Web")
    assert txt["details"]["evidence"] == "password x1: password=********"
    assert txt["file_name"] is None

    mail = flow["payroll.xlsx"]
    assert mail["direction"] == "out" and mail["dest"] == "Gmail"


def test_risk_and_alerts() -> None:
    tenant = _tenant()
    tok = dlp.create_ingest_token("web", "browser", tenant=tenant, shared=True)["token"]
    s = samples()
    out = _send(tok, [s["upload_sensitive"], s["upload_second"], s["text_paste"], s["download"]])
    rules = {d.get("rule_id") or d.get("rule") for d in out["detections"]}
    flow = _flow(tenant)
    # a NIK file to a personal drive and a pasted password raise an alert; a photo
    # upload and an ordinary download are recorded without one
    assert flow["nasabah.csv"]["risk_score"] >= 70, flow["nasabah.csv"]
    assert flow["foto.jpg"]["risk_score"] < 70, flow["foto.jpg"]
    assert flow["a.csv"]["risk_score"] < 70, flow["a.csv"]
    assert "DLP-WEB-001" in rules, out["detections"]


def test_files_to_the_same_page_are_separate_and_resends_are_duplicates() -> None:
    tenant = _tenant()
    tok = dlp.create_ingest_token("web", "browser", tenant=tenant, shared=True)["token"]
    s = samples()
    a, b = s["upload_sensitive"], s["upload_second"]
    assert a["url"] == b["url"]
    assert _send(tok, [a, b])["accepted"] == 2
    again = _send(tok, [a, b])
    assert (again["accepted"], again["duplicates"]) == (0, 2), again
    changed = {**b, "sha256": "12" * 32}
    assert _send(tok, [changed])["accepted"] == 1, "same name, other content"


def test_other_web_sources_keep_their_duplicate_filter() -> None:
    tenant = _tenant()
    ev = {"user": "ani", "url": "https://www.dropbox.com/upload", "activity": "upload",
          "policy": "Cloud", "action": "block", "severity": "high"}
    assert dlp.ingest("web", [ev], tenant=tenant)["accepted"] == 1
    assert dlp.ingest("web", [dict(ev)], tenant=tenant)["duplicates"] == 1


def test_internal_site_is_internal() -> None:
    tenant = _tenant()
    tok = dlp.create_ingest_token("web", "browser", tenant=tenant, shared=True)["token"]
    ev = {**samples()["upload_second"], "url": "https://contoh.id/portal/upload", "path": "memo.pdf"}
    ev.pop("dest_provider", None)
    _send(tok, [ev])
    assert _flow(tenant)["memo.pdf"]["direction"] == "internal"


def test_browser_config_check() -> None:
    tenant = _tenant()
    web = dlp.create_ingest_token("web", "browser", tenant=tenant, shared=True)["token"]
    ep = dlp.create_ingest_token("endpoint", "pc", tenant=tenant)["token"]
    r = client.get("/api/dlp/browser/config", headers={"X-DLP-Token": web})
    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["channel"], body["tenant"], body["report_only"]) == ("web", tenant, True)
    assert "token" not in json.dumps(body).lower()
    assert client.get("/api/dlp/browser/config", headers={"X-DLP-Token": ep}).status_code == 403
    assert client.get("/api/dlp/browser/config", headers={"X-DLP-Token": "cakra_dlp_salah"}).status_code == 401
    assert client.get("/api/dlp/browser/config").status_code == 401
    # a web token cannot send endpoint events
    r = client.post("/api/dlp/ingest", headers={"X-DLP-Token": web},
                    json={"channel": "endpoint", "events": [samples()["download"]]})
    assert r.status_code == 403


def main() -> int:
    _boot()
    failed = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print("PASS", name)
        except AssertionError as exc:
            failed += 1
            print("FAIL", name, "->", exc)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print("ERROR", name, "->", type(exc).__name__, exc)
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
