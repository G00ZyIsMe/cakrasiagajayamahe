"""CAKRA-47: the team's Cakra Siaga logo on the login screen, menu, prints and favicon.

Run from the project root:
    PYTHONPATH=. python3 server/core/tests/test_cakra47_logo.py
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

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra47-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"  # auth on, like the real server

from starlette.testclient import TestClient  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
UI = ROOT / "web" / "templates" / "ui"
ASSETS = ROOT / "web" / "ui" / "assets"
JS = (ASSETS / "js" / "garuda.js").read_text()
CSS = (ASSETS / "css" / "garuda.css").read_text()
APP = ROOT / "app.py"
FILES = ("logo-mark.png", "logo-mark.webp", "logo-full.jpg", "logo-full.webp", "logo-name.jpg",
         "favicon-32.png", "favicon-180.png")


def _brand() -> dict:
    block = re.search(r"const BRAND = \{(.*?)\};", JS, re.S).group(1)
    return {k: v for k, v in re.findall(r"(\w+): A \+ '([^']+)'", block)}


def test_brand_is_the_one_place() -> None:
    b = _brand()
    assert b == {"logo": "logo-mark.png", "logoWebp": "logo-mark.webp", "logoFull": "logo-full.jpg",
                 "logoFullWebp": "logo-full.webp", "logoPrint": "logo-name.jpg"}, b
    assert "const A = '/static/ui/assets/';" in JS
    assert "BRAND.fill = (pic, kind)" in JS


def test_assets_exist_small_and_old_svg_gone() -> None:
    total = 0
    for f in FILES:
        p = ASSETS / f
        assert p.is_file(), f
        total += p.stat().st_size
    assert total < 260_000, total  # web sizes only; the 3072 px source stays out of the repo
    assert not (ASSETS / "logo.svg").exists() and not (ASSETS / "favicon.svg").exists()
    assert not list(ASSETS.glob("*3072*"))
    for p in [*UI.glob("*.html"), APP, ASSETS / "js" / "garuda.js"]:
        t = p.read_text()
        assert "logo.svg" not in t and "favicon.svg" not in t, p.name


def test_image_sizes() -> None:
    from PIL import Image
    want = {"logo-mark.png": (240, 85), "logo-mark.webp": (240, 85), "logo-full.webp": (840, 560),
            "favicon-32.png": (32, 32), "favicon-180.png": (180, 180)}
    for f, size in want.items():
        assert Image.open(ASSETS / f).size == size, (f, Image.open(ASSETS / f).size)


def test_topbar_uses_wide_mark() -> None:
    # CAKRA-80: the logo has a name (the audit counted alt="" as missing)
    assert ('<picture class="garuda-mark"><source type="image/webp" srcset="${BRAND.logoWebp}">'
            '<img class="garuda-logo" src="${BRAND.logo}" alt="Logo Cakra Siaga" width="62" height="22"></picture>') in JS
    assert ".garuda-logo{display:block;width:62px;height:22px" in CSS
    # brand name stays readable for screen readers on a phone (only hidden visually)
    assert "@media (max-width:420px){.garuda-brand-text{position:absolute;width:1px" in CSS


def test_login_shows_full_logo() -> None:
    html = page_source(UI / "index.html")
    assert '<picture class="login-art" id="loginLogo">' in html
    assert '<source type="image/webp" srcset="/static/ui/assets/logo-full.webp">' in html
    assert '<img src="/static/ui/assets/logo-full.jpg" alt="Cakra Siaga" width="840" height="560">' in html
    assert "CAKRA_BRAND.fill($('#loginLogo'),'logoFull')" in html
    assert ".login{width:400px!important;max-width:calc(100vw - 32px)" in CSS


def test_prints_use_name_logo() -> None:
    rep = page_source(UI / "report.html")
    assert 'id="repLogo" src="/static/ui/assets/logo-name.jpg"' in rep and "CAKRA_BRAND.logoPrint" in rep
    pan = page_source(UI / "panduan.html")
    assert 'id="karLogo" src="/static/ui/assets/logo-name.jpg"' in pan and "CAKRA_BRAND.logoPrint" in pan


def test_favicon_png_everywhere() -> None:
    icon = '<link rel="icon" href="/static/ui/assets/favicon-32.png" type="image/png" sizes="32x32">'
    touch = '<link rel="apple-touch-icon" href="/static/ui/assets/favicon-180.png">'
    for p in [*UI.glob("*.html"), APP]:
        t = p.read_text()
        assert icon in t and touch in t, p.name


def test_assets_are_served() -> None:
    from server import app as webapp
    from server.core import auth, events, secure_audit
    events.init_db(); secure_audit.init_db(); auth.init_db()
    client = TestClient(webapp.app)  # no login: the login screen needs these
    for f in FILES:
        r = client.get("/static/ui/assets/" + f)
        assert r.status_code == 200 and r.content == (ASSETS / f).read_bytes(), f


def main() -> int:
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
