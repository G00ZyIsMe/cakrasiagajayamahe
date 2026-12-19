"""CAKRA-44: Printer, DSPM, Mode kerja and Konektor DLP are out of the UI.

The rendered DLP and Pengaturan pages no longer carry the removed parts, the
token form offers Windows PCs only (DLP agent and the browser extension on the
same PCs), and the backend is unchanged: tokens of other channels made before
still authenticate and can be revoked, and the DLP mode keeps its value.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra44_takeout.py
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
import traceback

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra44-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import (auth, dlp, dlp_connectors, dlp_playbooks, dspm, events,  # noqa: E402
                         secure_audit, siem, soar)

PW = "Rahasia#2026x"
client = TestClient(webapp.app)
_HEADS: dict[str, dict] = {}


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    for mod in (siem, soar, dlp, dlp_playbooks, dspm, dlp_connectors):
        mod.init_db()
    auth.ensure_superadmin()


def _head(role: str) -> dict:
    if role not in _HEADS:
        name = "%s-c44" % role
        if not auth.get_user_by_username(name):
            auth.create_user(name, PW, role, actor="admin")
        _HEADS[role] = {"Authorization": "Bearer " +
                        auth.create_session(auth.get_user_by_username(name))["token"]}
    return _HEADS[role]


def _page(name: str, role: str = "superadmin") -> str:
    r = client.get("/%s.html" % name, headers=_head(role))
    assert r.status_code == 200, (name, role, r.status_code)
    return with_scripts(r.text)  # CAKRA-56: plus the page script it loads


def _channel_options(html: str) -> list[tuple[str, str]]:
    m = re.search(r'<select[^>]*id="tok-channel"[^>]*>(.*?)</select>', html, re.S)
    assert m, "tok-channel select missing"
    return re.findall(r'<option value="([^"]*)">([^<]*)</option>', m.group(1))


def test_dlp_page_has_no_printer_dspm_or_mode_card() -> None:
    for role in ("superadmin", "operator", "auditor"):
        html = _page("dlp", role)
        for gone in ('id="vec-print"', '<div class="lbl">Printer</div>',            # item 1
                     'data-tab="dspm"', 'id="panel-dspm"', "renderDspm", "/api/dspm/",
                     'id="s-dspm"', 't-dspm-risk', "addRepo", "scanRepo",          # item 2
                     "Mode kerja", 'id="dlp-mode"', 'id="mode-badge"', "saveMode",
                     "/api/dlp/mode"):                                              # item 4
            assert gone not in html, (role, gone)
        # the agent still reports printing: printer events keep their label and filter
        assert "print:'Printer'" in html
        assert re.search(r"\['#f-dest_type',\[[^\]]*'print'", html)
        # remaining stat rows are sized for 7 and 6 cards (CAKRA-67: + Aplikasi chat), tabs for 5
        assert len(re.findall(r'class="stat"', html.split('id="panel-events"')[0])) == 13
        assert 'class="stats stats-7"' in html and 'class="stats stats-6"' in html
        assert len(re.findall(r'<button class="tab[^"]*" data-tab=', html)) == 5


def test_old_dspm_link_lands_on_ringkasan() -> None:
    html = _page("dlp")
    assert 'class="panel active" id="panel-ringkasan"' in html
    # an unknown hash (dlp.html#dspm) is cleared instead of pointing at a missing panel
    assert ("else if(location.hash&&!document.getElementById('panel-'+location.hash.slice(1)))"
            "history.replaceState({},'',location.pathname+location.search);") in html


def test_pengaturan_has_no_dlp_connector_card() -> None:
    html = _page("pengaturan")
    for gone in ("Konektor DLP", 'id="conn-kind"', 'id="conn-body"', "renderConnectors",
                 "addConnector", "/api/dlp/connectors"):
        assert gone not in html, gone
    # the DLP mode is one switch next to "Mode audit di semua PC", asking before it blocks
    assert 'id="dlp-block"' in html and html.index('id="dlp-block"') < html.index('id="pol-audit"')
    assert "Mode audit di bawah tetap menang" in html
    assert re.search(r"async function setBlock\(box\)\{.*?on&&!await Cakra\.confirm\(.*?'/api/dlp/mode'.*?mode:on\?'prevent':'detect'", html, re.S)
    assert "box.disabled=!edit" in html  # read-only unless OV.platform (admin of the main tenant)


def test_token_form_offers_windows_pcs_only() -> None:
    # CAKRA-46: the form lives in Pengaturan > Koneksi only
    for page in ("pengaturan",):
        opts = _channel_options(_page(page))
        assert [v for v, _ in opts] == ["endpoint", "web"], (page, opts)
        assert all(label.startswith("PC Windows") for _, label in opts), (page, opts)
        assert "email" not in [v for v, _ in opts]


def test_tokens_of_other_channels_still_work() -> None:
    ops = _head("operator")
    made = {ch: dlp.create_ingest_token(ch, "lama-" + ch, actor="test", allow_legacy=True) for ch in ("email", "web", "endpoint")}
    listed = {t["id"]: t["channel"] for t in client.get("/api/dlp/tokens", headers=ops).json()["tokens"]}
    for ch, tok in made.items():
        assert listed.get(tok["id"]) == ch, (ch, listed)
    # email: ingest still accepted with the old token
    r = client.post("/api/dlp/ingest", headers={"X-DLP-Token": made["email"]["token"]},
                    json={"channel": "email", "events": [{"user": "budi", "recipient": "x@gmail.com",
                                                          "policy": "PII", "action": "report"}]})
    assert r.status_code == 200, r.text[:200]
    # web: the browser extension checks its token here, then sends events
    r = client.get("/api/dlp/browser/config", headers={"X-DLP-Token": made["web"]["token"]})
    assert r.status_code == 200, r.text[:200]
    r = client.post("/api/dlp/ingest", headers={"X-DLP-Token": made["web"]["token"]},
                    json={"channel": "web", "events": [{"user": "sari", "url": "https://drive.example.com/x",
                                                        "policy": "PII", "action": "report"}]})
    assert r.status_code == 200, r.text[:200]
    # endpoint: the Windows agent pulls its config
    r = client.get("/api/dlp/agent/config", headers={"X-DLP-Token": made["endpoint"]["token"]})
    assert r.status_code == 200, r.text[:200]
    # an old email token can still be revoked from the list, and then stops working
    assert client.delete("/api/dlp/tokens/%d" % made["email"]["id"], headers=ops).status_code == 200
    r = client.post("/api/dlp/ingest", headers={"X-DLP-Token": made["email"]["token"]},
                    json={"channel": "email", "events": [{"user": "budi"}]})
    assert r.status_code == 401, r.status_code


def test_block_switch_who_may_change() -> None:
    # who can reach the page: admin roles only; others get 403 (no control at all)
    for role in ("superadmin", "admin"):
        assert 'id="dlp-block"' in _page("pengaturan", role), role
    for role in ("operator", "supervisor", "investigator", "auditor", "user"):
        assert client.get("/pengaturan.html", headers=_head(role), follow_redirects=False).status_code in (302, 303, 307, 403), role
    # the API the switch calls: admin roles and operator may change it, the rest may not
    for role in ("supervisor", "investigator", "auditor", "user"):
        assert client.put("/api/dlp/mode", headers=_head(role), json={"mode": "prevent"}).status_code == 403, role
    assert client.get("/api/dlp/mode", headers=_head("admin")).json()["mode"] == "detect"
    for role, mode in (("admin", "prevent"), ("superadmin", "detect"), ("operator", "prevent"), ("admin", "detect")):
        r = client.put("/api/dlp/mode", headers=_head(role), json={"mode": mode})
        assert r.status_code == 200, (role, r.status_code, r.text[:150])
        assert dlp.mode() == mode, (role, mode)
        assert client.get("/api/dlp/mode", headers=_head("admin")).json()["mode"] == mode
    assert client.put("/api/dlp/mode", headers=_head("admin"), json={"mode": "block"}).status_code == 400


def test_backend_apis_kept() -> None:
    su = _head("superadmin")
    # CAKRA-48: new tokens are endpoint/web only (see test_cakra48_hub_tab.py)
    r = client.post("/api/dlp/tokens", headers=su, json={"channel": "endpoint", "name": "api"})
    assert r.status_code == 200, r.text[:200]
    # the mode keeps its stored value and can still be read and set through the API
    assert client.put("/api/dlp/mode", headers=su, json={"mode": "prevent"}).status_code == 200
    assert client.get("/api/dlp/mode", headers=su).json()["mode"] == "prevent"
    assert client.put("/api/dlp/mode", headers=su, json={"mode": "detect"}).status_code == 200
    # DSPM and connector data stay reachable
    assert client.get("/api/dspm/state", headers=su).status_code == 200
    assert client.get("/api/dlp/connectors", headers=su).status_code == 200
    # tuning saves without the removed repository field and keeps its value
    before = dlp.tuning()["dspm_risk_min"]
    body = {k: v for k, v in dlp.tuning().items() if k != "dspm_risk_min"}
    assert client.put("/api/dlp/tuning", headers=su, json=body).status_code == 200
    assert dlp.tuning()["dspm_risk_min"] == before


def main() -> int:
    _boot()
    failed = 0
    for name, fn in list(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print("PASS", name)
        except Exception:  # noqa: BLE001
            failed += 1
            print("FAIL", name)
            traceback.print_exc()
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
