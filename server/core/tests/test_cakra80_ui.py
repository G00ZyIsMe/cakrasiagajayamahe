"""CAKRA-80: shorter menus, no duplicates, no Playbook Builder page.

- The Playbook Builder page is gone; /playbooks(.html) lead to Pengaturan > Kebijakan.
  Its still-needed part, document fingerprints, is the "Dokumen dilindungi" card there
  (GET/POST/DELETE /api/dlp/protected-docs). Agents still pull the signed playbooks.
- Page headers do not repeat the menu and hold at most two actions.
- The report page makes one request: GET /api/dlp/report.
- One loading / empty / error component, dense tables with a Detail toggle, the logo
  has a name, the login is a real form, a thin footer shows the build.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra80_ui.py
"""
from __future__ import annotations

import base64
import json
import os
import re
import time
try:  # CAKRA-57: temp dirs removed on exit
    from _pagesrc import page_source  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import page_source  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra80-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import auth, dlp, dlp_playbooks, events, secure_audit, siem, soar, tenancy  # noqa: E402

WEB = Path(__file__).resolve().parents[2] / "web"
UI = WEB / "templates" / "ui"
ASSETS = WEB / "ui" / "assets"
JS = (ASSETS / "js" / "garuda.js").read_text()
BOOT = (ASSETS / "js" / "cakra-boot.js").read_text()
CSS = (ASSETS / "css" / "garuda.css").read_text()
PW = "Rahasia#2026x"
client = TestClient(webapp.app)


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    for mod in (siem, soar, dlp, dlp_playbooks):
        mod.init_db()
    auth.ensure_superadmin()


def _head(role: str, tenant: str = "") -> dict:
    name = ("%s-c80%s" % (role, "-" + tenant if tenant else ""))[:32]
    if tenant and not tenancy.get_tenant(tenant):
        tenancy.create_tenant(tenant, actor="admin")
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant=tenant)
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username(name))["token"]}


# ── Playbook Builder page gone ─────────────────────────────────────────────
def test_playbooks_page_redirects_to_pengaturan() -> None:
    assert not (UI / "playbooks.html").exists()
    assert not (ASSETS / "js" / "pages" / "playbooks.js").exists()
    for url in ("/playbooks", "/playbooks.html"):
        r = client.get(url, headers=_head("admin"), follow_redirects=False)
        assert r.status_code == 302 and r.headers["location"] == "/pengaturan.html#kebijakan", (url, r.status_code)
        anon = client.get(url, follow_redirects=False)  # not logged in: the page guard, no redirect target leak
        assert anon.status_code != 200 and "pengaturan" not in anon.headers.get("location", ""), (url, anon.status_code)


def test_nothing_links_to_the_builder() -> None:
    for path in [*UI.glob("*.html"), *(ASSETS / "js").rglob("*.js")]:
        text = path.read_text()
        assert "playbooks.html" not in text and "Playbook Builder" not in text, path.name
    assert "href: 'playbooks.html'" not in JS


def test_agents_still_get_signed_playbooks() -> None:
    r = client.get("/api/dlp/playbooks", headers=_head("operator"))
    assert r.status_code == 200 and r.json()["ok"], r.text[:200]
    assert client.get("/api/dlp/playbooks/agent-key", headers=_head("operator")).status_code == 200


# ── Dokumen dilindungi ─────────────────────────────────────────────────────
def _payload_rules(tenant: str = "default") -> list:
    raw = dlp_playbooks.agent_payload(tenant)["playbook_payload"]
    body = json.loads(base64.b64decode(raw)) if raw else {"playbooks": []}
    return [r for pb in body["playbooks"] for r in pb["rules"]]


def test_protected_docs_upload_list_remove() -> None:
    h = _head("admin")
    data = b"Laporan keuangan rahasia CAKRA-80 " * 40
    r = client.post("/api/dlp/protected-docs", headers=h,
                    params={"name": "laporan-q4.docx"}, content=data)
    assert r.status_code == 200, r.text[:200]
    sha = r.json()["sha256"]
    import hashlib
    assert sha == hashlib.sha256(data).hexdigest()
    docs = client.get("/api/dlp/protected-docs", headers=h).json()["docs"]
    mine = [d for d in docs if d["sha256"] == sha]
    assert len(mine) == 1 and mine[0]["active"] and mine[0]["filename"] == "laporan-q4.docx", docs
    assert mine[0]["playbook"] == dlp_playbooks.PROTECTED_NAME
    # agents get it in the signed payload
    assert any(r["rule_type"] == "fingerprint" and r["config"]["sha256"] == sha for r in _payload_rules())
    # the same document twice: refused
    again = client.post("/api/dlp/protected-docs", headers=h,
                        params={"name": "salinan.docx"}, content=data)
    assert again.status_code == 409, again.text[:200]
    # a second document goes into the same playbook
    r2 = client.post("/api/dlp/protected-docs", headers=h, params={"name": "b.pdf"}, content=b"dokumen kedua")
    assert r2.status_code == 200 and r2.json()["playbook_id"] == mine[0]["playbook_id"], r2.text[:200]
    # empty file: refused
    assert client.post("/api/dlp/protected-docs", headers=h, params={"name": "x.txt"}, content=b"").status_code == 400
    # remove the first: the second stays active and in the payload
    pid = mine[0]["playbook_id"]
    r = client.delete(f"/api/dlp/protected-docs/{sha}?playbook_id={pid}", headers=h)
    assert r.status_code == 200 and not r.json()["archived"], r.text[:200]
    shas = {r["config"]["sha256"] for r in _payload_rules() if r["rule_type"] == "fingerprint"}
    assert sha not in shas and r2.json()["sha256"] in shas, shas
    # remove the last one: the playbook stops, nothing is sent any more
    r = client.delete(f"/api/dlp/protected-docs/{r2.json()['sha256']}?playbook_id={pid}", headers=h)
    assert r.status_code == 200 and r.json()["archived"], r.text[:200]
    assert not [d for d in client.get("/api/dlp/protected-docs", headers=h).json()["docs"] if d["playbook_id"] == pid]
    assert client.delete(f"/api/dlp/protected-docs/{sha}?playbook_id={pid}", headers=h).status_code == 404
    # a new upload after that starts a new playbook again
    r3 = client.post("/api/dlp/protected-docs", headers=h, params={"name": "c.txt"}, content=b"dokumen ketiga")
    assert r3.status_code == 200 and r3.json()["playbook_id"] != pid, r3.text[:200]


def test_protected_docs_roles_and_tenants() -> None:
    up = {"params": {"name": "r.txt"}, "content": b"peran dan tenant"}
    for role in ("auditor", "investigator", "user"):
        r = client.post("/api/dlp/protected-docs", headers=_head(role), **up)
        assert r.status_code == 403, (role, r.status_code)
    assert client.get("/api/dlp/protected-docs", headers=_head("auditor")).status_code == 200
    assert client.get("/api/dlp/protected-docs", headers=_head("user")).status_code == 403
    # another tenant neither sees nor removes it
    h = _head("admin")
    sha = client.post("/api/dlp/protected-docs", headers=h, **up).json()["sha256"]
    pid = [d for d in client.get("/api/dlp/protected-docs", headers=h).json()["docs"] if d["sha256"] == sha][0]["playbook_id"]
    other = _head("admin", tenant="t80b")
    assert sha not in {d["sha256"] for d in client.get("/api/dlp/protected-docs", headers=other).json()["docs"]}
    assert client.delete(f"/api/dlp/protected-docs/{sha}?playbook_id={pid}", headers=other).status_code == 404
    assert sha in {r["config"]["sha256"] for r in _payload_rules() if r["rule_type"] == "fingerprint"}
    assert sha not in {r["config"].get("sha256") for r in _payload_rules("t80b")}


def test_pengaturan_card_calls_the_api() -> None:
    page = page_source(UI / "pengaturan.html")
    assert 'id="docs-card"' in page and "Dokumen dilindungi" in page
    for call in ("fetch('/api/dlp/protected-docs')", "fetch('/api/dlp/protected-docs?name='+encodeURIComponent(f.name),{method:'POST',headers:{'Content-Type':'application/octet-stream'},body:f})",
                 "'/api/dlp/protected-docs/'+encodeURIComponent(sha)+'?playbook_id='", "{method:'DELETE'}"):
        assert call in page, call
    assert "await Cakra.confirm({title:'Lepas perlindungan?'" in page
    assert "pengaturan-docs.js?v=" in page
    # inside the Kebijakan tab
    tab = page.split('id="panel-kebijakan"')[1].split('id="panel-koneksi"')[0]
    assert 'id="docs-card"' in tab
    guide = page_source(UI / "panduan.html")
    assert 'id="dokumen-dilindungi"' in guide and "panduan/pengaturan-dokumen.jpg" in guide
    assert (ASSETS / "panduan" / "pengaturan-dokumen.jpg").exists()


# ── Report: one aggregate request ──────────────────────────────────────────
def _ev(host: str, user: str, action: str, dest_type: str, dest: str) -> dict:
    return {"channel": "endpoint", "ts": time.time(), "host": host, "user": user, "policy": "PII",
            "action": action, "severity": "high", "data_class": "PII", "destination": dest,
            "destination_type": dest_type, "path": "C:\\data\\%s-%s.xlsx" % (host, time.time_ns()),
            "bytes": 10, "confidence": 0.98, "validators": ["nik"], "match_count": 2,
            "evidence": "NIK ****01", "agent": "cakra-dlp/2.8.4", "agent_role": "user"}


def test_report_endpoint() -> None:
    tenant = "t80r"
    evs = [_ev("PC-A", "budi", "block", "removable", "E:"), _ev("PC-A", "budi", "report", "removable", "E:"),
           _ev("PC-B", "sari", "report", "cloud", "OneDrive"), _ev("PC-B", "sari", "report", "network", "\\\\srv\\x")]
    out = dlp.ingest("endpoint", evs, actor="test", tenant=tenant)
    assert out["accepted"] == 4, out
    h = _head("operator", tenant=tenant)
    r = client.get("/api/dlp/report?days=7", headers=h)
    assert r.status_code == 200, r.text[:200]
    o = r.json()
    assert o["total"] == 4 and o["blocked"] == 1 and o["reported"] == 3, o
    assert {c["type"]: c["n"] for c in o["channels"]} == {"removable": 2, "cloud": 1, "network": 1}, o["channels"]
    assert {p["name"]: p["n"] for p in o["pcs"]} == {"PC-A": 2, "PC-B": 2}
    assert {p["name"]: p["blocked"] for p in o["people"]} == {"budi": 1, "sari": 0}
    assert len(o["events"]) == 4 and o["events"][0]["ts"] >= o["events"][-1]["ts"]
    # filters
    assert client.get("/api/dlp/report?days=7&person=sari", headers=h).json()["total"] == 2
    assert client.get("/api/dlp/report?days=7&host=pc-a", headers=h).json()["total"] == 2
    # same flow numbers as /api/dlp/flow
    flow = client.get("/api/dlp/flow?days=7&limit=1", headers=h).json()
    assert flow["total"] == o["total"] and flow["directions"] == o["directions"]
    # tenant and role checks like /api/dlp/flow
    assert client.get("/api/dlp/report?days=7", headers=_head("operator")).json()["total"] != 4 or tenant == "default"
    assert client.get("/api/dlp/report?days=7", headers=_head("user")).status_code == 403
    assert client.get("/api/dlp/report?days=7").status_code == 401
    assert client.get("/api/dlp/report?days=91", headers=h).status_code == 422


def test_report_page_makes_one_request() -> None:
    page = page_source(UI / "report.html")
    assert page.count("get('/api/dlp/report?'") == 1
    assert "/api/dlp/flow" not in page and "dest_type" not in page.split("report.js")[-1].split("PLACE=")[0]
    assert "Cakra.state('#ev-state','loading')" in page and "Memuat" not in page
    assert 'class="val loading" id="k-total"' in page


# ── headers, menu, shared look ────────────────────────────────────────────
def test_headers_do_not_repeat_the_menu() -> None:
    for path in UI.glob("*.html"):
        html = path.read_text()
        m = re.search(r'<div class="top-actions">(.*?)\n      </div>', html, re.S)
        if not m:
            continue
        acts = m.group(1)
        assert "<a " not in acts, (path.name, "menu link in the page header")
        buttons = [b for b in re.findall(r"<button[^>]*>", acts) if "theme-toggle" not in b]
        assert len(buttons) <= 2, (path.name, len(buttons))


def test_dlp_tab_renamed() -> None:
    html = (UI / "dlp.html").read_text()
    assert 'data-tab="playbook">Respons otomatis</button>' in html and "Playbook &amp; Hub" not in html


def test_shared_states_and_dense_tables() -> None:
    assert "window.CakraState = function (el, kind, o)" in BOOT
    for text in ("'Memuat data…'", "'Belum ada data pada periode ini'", "'Gagal memuat data'", "'Coba lagi'", "'Muat ulang'"):
        assert text in BOOT, text
    assert "ask, confirm: confirmAsk, state, denseTable" in JS
    for path in UI.glob("*.html"):
        if path.name != "panduan.html":
            assert "Memuat" not in path.read_text(), path.name
    for name, ids in (("remote.html", ("#session-table", "#rec-table")), ("aktivitas.html", ("#ev-table",))):
        page = page_source(UI / name)
        assert page.count('class="col-more"') >= 2 and "cols-priority sticky-first" in page, name
        for tid in ids:
            assert "Cakra.denseTable('%s')" % tid in page, (name, tid)
    for rule in ("table.cols-priority:not(.show-detail) .col-more { display: none; }",
                 "table.sticky-first th:first-child, table.sticky-first td:first-child {",
                 "flex-wrap: nowrap !important; overflow-x: auto;", ".cakra-state {", ".garuda-footer {"):
        assert rule in CSS, rule


def test_users_page_has_no_own_background() -> None:
    assert "--users-grid" not in CSS and "linear-gradient(var(--users-grid)" not in CSS
    assert ".users-page.garuda-ready .content { max-width: 1540px !important;" in CSS


def test_logo_login_footer() -> None:
    assert 'alt="Logo Cakra Siaga"' in JS
    html = (UI / "index.html").read_text()
    form = html.split('<form class="login" id="loginForm"')[1].split("</form>")[0]
    assert 'autocomplete="username"' in form and 'autocomplete="current-password"' in form
    assert '<button class="btn primary login-go" id="pwGo" type="submit">Masuk</button>' in form
    assert "footer.className = 'garuda-footer'" in JS and '<a href="panduan.html">Panduan</a>' in JS
    me = client.get("/api/me", headers=_head("operator")).json()
    assert me["build"] and me["build"] == webapp.build_label(), me
    assert "build" not in client.get("/api/health").json()  # not for anonymous callers


def test_dlp_summary_is_compact() -> None:
    page = page_source(UI / "dlp.html")
    ring = page.split('id="panel-ringkasan"')[1].split('id="panel-events"')[0]
    assert 'id="dom-card"' not in page and "Belum ada data dari agent 2.6" not in page
    # thresholds stay (operators cannot open Pengaturan) but collapsed, after the alert tables
    assert ring.index("Label data aktif") < ring.index('id="tuning-card"')
    assert '<details class="card ops-write"' in ring and "<summary class=\"card-h\">Ambang deteksi" in ring
    assert "Belum ada data alasan keputusan dari PC pada periode ini" in page
    assert "a.textContent='Pengaturan'" not in page  # no header link that repeats the menu
    from server.core import access
    assert "operator" in access.OPS and "operator" not in access.ADMIN


def test_row_actions_menu() -> None:
    assert "function rowMenus(table, wrap)" in JS and "className = 'row-menu'" in JS
    assert ".row-menu-list { position: fixed;" in CSS
    assert '<td class="actions-cell">\n        <button class="btn small" type="button" data-on-click="ackAlert"' in page_source(UI / "admin.html")


def test_footer_version_has_a_fallback() -> None:
    label = webapp.build_label()
    assert label.startswith("Panel " + webapp.PANEL_VERSION) and "agen " in label, label
    assert "Versi —" not in JS and 'id="garuda-build"' in JS


def main() -> int:
    _boot()
    tests = [(k, v) for k, v in globals().items() if k.startswith("test_") and callable(v)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print("PASS", name)
        except Exception:
            failed += 1
            print("FAIL", name)
            traceback.print_exc()
    print(f"{len(tests) - failed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
