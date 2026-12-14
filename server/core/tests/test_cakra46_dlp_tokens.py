"""CAKRA-46: the DLP page no longer manages ingest tokens.

The Ringkasan tab drops the "Token kirim data" form and the "Token terdaftar"
table (with their JS); the Domain internal card stays. Tokens are made and
revoked in Pengaturan > Koneksi only, and the Panduan says so.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra46_dlp_tokens.py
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
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra46-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import auth, dlp, events, secure_audit, siem, soar  # noqa: E402

UI = Path(__file__).resolve().parents[2] / "web" / "templates" / "ui"
ASSETS = Path(__file__).resolve().parents[2] / "web" / "ui" / "assets" / "panduan"
PW = "Rahasia#2026x"
client = TestClient(webapp.app)


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    for mod in (siem, soar, dlp):
        mod.init_db()
    auth.ensure_superadmin()


def _head(role: str) -> dict:
    name = "%s-c46" % role
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin")
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username(name))["token"]}


def test_dlp_page_has_no_token_cards() -> None:
    for role in ("superadmin", "operator", "auditor"):
        r = client.get("/dlp.html", headers=_head(role))
        assert r.status_code == 200, (role, r.status_code)
        html = with_scripts(r.text)
        for gone in ("Token kirim data", "Token terdaftar", 'id="tok-', "renderTokens", "tokenExpiry",
                     "createToken", "revokeToken", "/api/dlp/tokens"):
            assert gone not in html, (role, gone)
        # Domain internal stays, now a full-width card (no half-empty grid)
        assert '<div class="card" id="dom-card">' in html
        ring = html.split('id="panel-ringkasan"')[1].split('id="panel-events"')[0]
        assert not re.search(r'<div class="grid2">\s*<div class="card" id="dom-card">', ring)
        assert "openDomains" in html


def test_pengaturan_still_manages_tokens() -> None:
    html = with_scripts(client.get("/pengaturan.html", headers=_head("admin")).text)
    for kept in ("Token kirim data", "Token terdaftar", 'id="tok-channel"', 'data-on-click="createToken"', "revokeToken("):
        assert kept in html, kept


def test_panduan_points_to_pengaturan() -> None:
    g = page_source(UI / "panduan.html")
    sec = g[g.index('<h4 id="token-kirim">'):g.index("<h4>Ambang deteksi</h4>")]
    assert "Pengaturan</a> &gt; tab <span class=\"ui\">Koneksi</span>" in sec
    assert "pengaturan-token.jpg" in sec and "dlp-token.jpg" not in g
    assert (ASSETS / "pengaturan-token.jpg").is_file() and not (ASSETS / "dlp-token.jpg").exists()
    assert 'href="#token-kirim"' in g
    assert "Buat token kirim data untuk PC Windows di <a href=\"#dlp\">DLP</a>" not in g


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
