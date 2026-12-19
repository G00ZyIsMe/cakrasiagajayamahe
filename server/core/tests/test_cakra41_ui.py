"""CAKRA-41 UI/UX audit, group A: the server side of U1, U2, U4, U14, U18, U23.

Run from the project root:
    PYTHONPATH=. python3 server/core/tests/test_cakra41_ui.py
"""
from __future__ import annotations

import os
import re
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra41-test-")
os.environ["ENABLE_REMOTE_ASSIST"] = "true"
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"  # auth on: roles count

from server.core import (auth, dlp, dlp_policy, dspm, events, pam, remote_assist,  # noqa: E402
                         secure_audit, siem, soar, summary, tenancy, ueba)

PW = "Rahasia#2026x"
UI = Path(__file__).resolve().parents[2] / "web" / "templates" / "ui"


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    siem.init_db()
    dlp.init_db()
    dspm.init_db()
    ueba.init_db()
    soar.init_db()
    remote_assist.init_db()
    tenancy.create_tenant("acme")


def _client():
    from starlette.testclient import TestClient
    from server import app as appmod
    return TestClient(appmod.app)


def _head(role: str, tenant: str = "") -> dict:
    name = "c41-%s-%s" % (role, tenant or "default")
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant=tenant)
    return {"Authorization": "Bearer "
            + auth.create_session(auth.get_user_by_username(name))["token"]}


def _event(typ: str, action: str, age: float = 60, tenant: str = "default") -> None:
    with events.db(write=True) as c:
        c.execute("INSERT INTO siem_events(ts,source,type,host,user,action,tenant_id) "
                  "VALUES(?,?,?,?,?,?,?)",
                  (time.time() - age, "test", typ, "WS-1", "budi", action, tenant))


def _det(rule: str, status: str = "open", age: float = 60, tenant: str = "default") -> int:
    with events.db(write=True) as c:
        cur = c.execute("INSERT INTO siem_detections(ts,rule_id,category,severity,confidence,"
                        "entity,title,description,status,source,tenant_id) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                        (time.time() - age, rule, "dlp", "high", 0.9, "budi", rule, "",
                         status, "test", tenant))
        return int(cur.lastrowid)


def _seed() -> None:
    for action in ("block", "quarantine", "report", "report", "allow"):
        _event("dlp_endpoint", action)
    _event("dlp_email", "report")
    _event("dlp_endpoint", "block", age=3 * 86400)      # older than 24 hours
    _event("auth_fail", "block")                         # not a DLP event
    _event("dlp_web", "block", tenant="acme")            # another tenant
    _det("DLP-EP-001")
    _det("DSPM-001")
    _det("DLP-EP-002", status="ack")
    _det("DLP-EP-003", age=3 * 86400)                    # open, old: still counts as open
    _det("BRUTE-001")                                    # SIEM, not DLP
    _det("DLP-EP-009", tenant="acme")
    dlp_policy.record("default", "WS-1", "2.6.0", "0", "applied")
    dlp_policy.record("default", "WS-2", "2.6.0", "0", "applied")
    with events.db(write=True) as c:   # WS-2 last seen two days ago: offline
        c.execute("UPDATE dlp_agent_status SET last_seen=? WHERE host='WS-2'",
                  (time.time() - 2 * 86400,))


# ── U2: one definition per number ───────────────────────────────────────────
def test_summary_definitions() -> None:
    s = summary.counts("default")
    assert s["events_24h"] == 6, s
    assert s["blocked_24h"] == 2, s
    assert s["reported_24h"] == 3, s
    assert s["alerts_open"] == 3, s          # DLP-EP-001, DSPM-001, DLP-EP-003; not BRUTE, not ack
    assert s["alerts_24h"] == 3, s           # DLP-EP-001, DSPM-001, DLP-EP-002
    assert (s["pcs_total"], s["pcs_online"]) == (2, 1), s
    for key in ("events_24h", "alerts_open", "pcs_online"):
        assert s["ranges"][key], key
    assert summary.counts("acme")["events_24h"] == 1


def test_pages_agree() -> None:
    c, h = _client(), _head("superadmin")
    s = c.get("/api/summary", headers=h).json()
    st = c.get("/api/dlp/state", headers=h).json()["stats"]
    ov = c.get("/admin/overview", headers=h).json()
    assert st["detections_open"] == ov["alerts_open"] == s["alerts_open"] == 3
    assert st["events_24h"] == s["events_24h"] and st["blocked_24h"] == s["blocked_24h"]
    assert ov["alerts_24h"] == s["alerts_24h"]
    assert (ov["pcs_online"], ov["pcs_total"]) == (s["pcs_online"], s["pcs_total"])


def test_summary_access() -> None:
    c = _client()
    for role in ("admin", "operator", "supervisor", "investigator", "auditor"):
        assert c.get("/api/summary", headers=_head(role)).status_code == 200, role
    assert c.get("/api/summary", headers=_head("user")).status_code == 403
    assert c.get("/api/summary").status_code == 401
    acme = c.get("/api/summary", headers=_head("admin", "acme")).json()
    assert acme["alerts_open"] == 1 and acme["events_24h"] == 1, acme
    assert c.get("/api/summary?tenant=default", headers=_head("admin", "acme")).status_code == 403


def test_pages_use_summary() -> None:
    for page in ("index", "remote"):
        assert "/api/summary" in page_source(UI / (page + ".html")), page
    for page in ("index", "dlp", "admin", "remote"):
        html = page_source(UI / (page + ".html"))
        assert "24 jam terakhir" in html, page


# ── U1: the printed report has every row ───────────────────────────────────
def test_report_print_css() -> None:
    html = page_source(UI / "report.html")
    m = re.search(r"@media print\{(.*?)\n\}\n</style>", html, re.S)
    assert m, "no print block"
    assert "table-row" not in m.group(1)  # the shared rule lives in garuda.css
    css = (UI.parents[1] / "ui" / "assets" / "css" / "garuda.css").read_text()
    block = css[css.rindex("CAKRA-41: every table prints whole"):]
    rule = re.search(r"\.garuda-table-scroll[^{]*\{([^}]*)\}", block)
    assert rule and "max-height: none" in rule.group(1) and "overflow: visible" in rule.group(1), block
    assert "infra-console-page .garuda-table-scroll" in block
    assert "table tbody tr[hidden] { display: table-row !important; }" in block
    assert ".table-tools" in block and ".table-search" in block


# ── U4: DLP settings only for roles that may change them ──────────────────
def test_dlp_settings_locked_for_readers() -> None:
    html = page_source(UI / "dlp.html")
    # threshold card only (mode card left with CAKRA-44, token cards with CAKRA-46)
    assert len(re.findall(r'<details class="card ops-write"', html)) == 1  # CAKRA-80: collapsed card at the end of Ringkasan
    assert "OPS_ROLES=['superadmin','admin','operator']" in html
    peng = page_source(UI / "pengaturan.html")
    body = re.search(r"async function revokeToken\(id\)\{(.*?)\n\}", peng, re.S).group(1)
    assert "Cakra.ask(" in body and "t.name" in body  # CAKRA-54: asks the reason too
    c = _client()
    for role in ("auditor", "investigator", "supervisor"):
        h = _head(role)
        assert c.put("/api/dlp/mode", headers=h, json={"mode": "detect"}).status_code == 403
        assert c.post("/api/dlp/tokens", headers=h, json={"channel": "email",
                                                          "name": "x"}).status_code == 403


# ── U14: the remote page knows what this role may use ──────────────────────
def test_remote_rights() -> None:
    c = _client()
    want = {"admin": (True, True, False), "operator": (False, False, False),
            "investigator": (False, True, True), "auditor": (False, False, False),
            "superadmin": (True, True, True)}
    for role, (edit, req, rec) in want.items():
        m = c.get("/api/dlp/remote/consent-modes", headers=_head(role)).json()
        got = (m["can_edit"], m["can_request"], m["can_view_recordings"])
        assert got == (edit, req, rec), (role, got)
        code = c.get("/api/dlp/remote/recordings", headers=_head(role)).status_code
        assert (code == 200) == rec, (role, code)
    html = page_source(UI / "remote.html")
    assert "can_view_recordings)loadRecordings()" in html
    assert "Belum ada PC" in html and "Pasang agen di PC, lalu PC muncul di sini." in html


# ── U18: privacy text follows the real mode; consent shows its date ────────
def test_privacy_state() -> None:
    c, h = _client(), _head("user")
    p = c.get("/my/privacy", headers=h).json()
    assert p["acknowledged"] is False and p["acked_at"] is None
    assert p["direct_roles"] == [] and "admin" in p["ask_roles"]
    remote_assist.set_consent_mode("investigator", "direct", "admin", "default")
    try:
        p = c.get("/my/privacy", headers=h).json()
        assert p["direct_roles"] == ["investigator"], p
        assert "investigator" not in p["ask_roles"]
        acme = c.get("/my/privacy", headers=_head("user", "acme")).json()
        assert acme["direct_roles"] == [], acme   # the mode is per tenant
    finally:
        remote_assist.set_consent_mode("investigator", "ask", "admin", "default")
    ack = c.post("/my/privacy-ack", headers=h).json()
    p = c.get("/my/privacy", headers=h).json()
    assert p["acknowledged"] is True and abs(p["acked_at"] - ack["ts"]) < 1, (p, ack)
    other = c.get("/my/privacy", headers=_head("auditor")).json()
    assert other["acknowledged"] is False
    html = page_source(UI / "my.html")
    assert "Sudah Anda setujui pada" in html and "loadPrivacy()" in html


# ── U23: Admin links to an existing incident instead of making another ─────
def test_admin_incident_link() -> None:
    det = _det("BRUTE-050")   # not DLP: leaves the DLP counts alone
    inc = pam.escalate_alert(det, "admin")["incident"]
    rows = _client().get("/admin/alerts?q=BRUTE-050", headers=_head("admin")).json()["alerts"]
    assert rows and rows[0]["incident_id"] == inc["id"], rows
    html = page_source(UI / "admin.html")
    assert 'href="dlp.html#insiden-${Number(a.incident_id)}">Lihat insiden #' in html
    assert "Buka halaman Pengguna" not in html
    assert "#insiden-(\\d+)" in page_source(UI / "dlp.html")


def main() -> int:
    _boot()
    _seed()
    failed = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print("PASS", name)
        except AssertionError as exc:
            failed += 1
            print("FAIL", name, "line", traceback.extract_tb(exc.__traceback__)[-1].lineno, "->", exc)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print("ERROR", name, "->", type(exc).__name__, exc)
            traceback.print_exc()
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
