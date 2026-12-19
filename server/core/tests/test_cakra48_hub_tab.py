"""CAKRA-48: Playbook & Hub tab without connectors or the add-hub form; new
ingest tokens are for Windows PCs only.

UI: the "Konektor bawaan", "Konektor terdaftar" and "Tambah hub" cards and
their JS are gone; "Playbook DLP" and "Hub terdaftar" (Test / Hapus) stay.
Server: POST /api/dlp/tokens accepts channel endpoint and web only (400 with
an Indonesian message otherwise); old tokens of other channels still ingest,
are listed, and can be revoked.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra48_hub_tab.py
"""
from __future__ import annotations

import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra48-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import auth, dlp, dlp_connectors, events, secure_audit, siem, soar  # noqa: E402

UI = Path(__file__).resolve().parents[2] / "web" / "templates" / "ui"
PW = "Rahasia#2026x"
client = TestClient(webapp.app)


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    for mod in (siem, soar, dlp, dlp_connectors):
        mod.init_db()
    auth.ensure_superadmin()


def _head(role: str) -> dict:
    name = "%s-c48" % role
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin")
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username(name))["token"]}


def test_hub_tab_has_no_connectors_or_add_hub() -> None:
    for role in ("superadmin", "operator", "supervisor", "auditor"):
        r = client.get("/dlp.html", headers=_head(role))
        assert r.status_code == 200, (role, r.status_code)
        html = with_scripts(r.text)
        tab = html.split('id="panel-playbook"')[1].split('id="panel-insiden"')[0]
        for gone in ("Konektor bawaan", "Konektor terdaftar", "Tambah hub"):
            assert gone not in tab, (role, gone)
        for gone in ('id="conn-', 'id="hub-name"', "renderConnectors", "addConnector", "testConnector",
                     "pollConnector", "delConnector", "addHub", "/api/dlp/connectors", "soar-write"):
            assert gone not in html, (role, gone)
        for kept in ("Playbook respons", "Hub notifikasi", 'id="hub-body"', "Riwayat respons"):  # CAKRA-80 names
            assert kept in tab, (role, kept)
        # hub rows keep Test and Hapus
        for kept in ("function testHub(id)", "async function delHub(id)", 'data-on-click="testHub" data-args="${CakraAct.args(h.id)}"',
                     'data-on-click="delHub" data-args="${CakraAct.args(h.id)}"', "Pengaturan &gt; Koneksi"):
            assert kept in html, (role, kept)


def test_hubs_still_added_in_pengaturan() -> None:
    html = with_scripts(client.get("/pengaturan.html", headers=_head("admin")).text)
    assert 'id="hub-card"' in html and "addHub" in html


def test_panduan_has_no_removed_cards() -> None:
    g = page_source(UI / "panduan.html")
    for gone in ("Konektor bawaan", "kartu <span class=\"ui\">Tambah hub</span>", "konektor."):
        assert gone not in g, gone
    sec = g[g.index("<h3>Tab Respons otomatis</h3>"):g.index("<h3>Tab Orang berisiko</h3>")]
    assert "Hub notifikasi" in sec and "Pengaturan</a> &gt; tab <span class=\"ui\">Koneksi</span>" in sec


def test_new_tokens_endpoint_and_web_only() -> None:
    from server.core import iam
    iam.init_db()  # CAKRA-54: a web token needs a department (unit)
    unit = iam.create_unit("default", "C48", "Unit C48", actor="test")["id"]
    for role in ("superadmin", "admin", "operator"):
        h = _head(role)
        for ch in ("endpoint", "web"):
            r = client.post("/api/dlp/tokens", headers=h,
                            json={"channel": ch, "name": "ok-" + ch, "unit_id": unit})
            assert r.status_code == 200, (role, ch, r.text[:200])
            assert r.json()["channel"] == ch
        for ch in ("email", "proxy", "casb", "", "EMAIL"):
            r = client.post("/api/dlp/tokens", headers=h, json={"channel": ch, "name": "no"})
            assert r.status_code == 400, (role, ch, r.status_code)
            assert "hanya untuk PC Windows" in r.json()["detail"], r.text[:200]
    # case and spaces are normalised before the check
    r = client.post("/api/dlp/tokens", headers=_head("admin"), json={"channel": " Endpoint ", "name": "x"})
    assert r.status_code == 200 and r.json()["channel"] == "endpoint", r.text[:200]
    # readers are still refused before the channel is looked at
    assert client.post("/api/dlp/tokens", headers=_head("auditor"),
                       json={"channel": "endpoint"}).status_code == 403
    # the module rule is the same for every caller
    try:
        dlp.create_ingest_token("email", "cli")
        raise AssertionError("email token made without allow_legacy")
    except ValueError as e:
        assert "endpoint" in str(e) and "web" in str(e)


def test_old_email_token_keeps_working() -> None:
    ops = _head("operator")
    old = dlp.create_ingest_token("email", "lama-email", actor="test", allow_legacy=True)
    listed = {t["id"]: t["channel"] for t in client.get("/api/dlp/tokens", headers=ops).json()["tokens"]}
    assert listed.get(old["id"]) == "email", listed
    r = client.post("/api/dlp/ingest", headers={"X-DLP-Token": old["token"]},
                    json={"events": [{"user": "budi", "recipient": "x@gmail.com", "policy": "PII",
                                      "action": "report"}]})
    assert r.status_code == 200, r.text[:200]
    assert client.delete("/api/dlp/tokens/%d" % old["id"], headers=ops).status_code == 200
    r = client.post("/api/dlp/ingest", headers={"X-DLP-Token": old["token"]}, json={"events": [{"user": "b"}]})
    assert r.status_code == 401, r.status_code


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
