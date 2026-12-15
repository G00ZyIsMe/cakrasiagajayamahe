"""CAKRA-56 (M8): no inline scripts, and a Content-Security-Policy on every page.

* every HTML page the server sends carries CSP_POLICY: script-src 'self' without
  'unsafe-inline' / 'unsafe-eval'; JSON and downloads keep the small baseline;
* no served template, page script or server-built HTML has inline <script> code,
  on*= handler attributes or javascript: URLs (also not inside JS-built HTML);
* every data-on-* name is registered with CakraAct.allow on its page (or is a
  cakra-boot.js built-in), and cakra-boot.js runs first in <head>, not deferred;
* CAKRA_CSP_REPORT_ONLY switches the page policy to Report-Only.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra56_csp.py
"""
from __future__ import annotations

import os
import re
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _pagesrc import PAGES_JS, UI_TPL, page_script  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import PAGES_JS, UI_TPL, page_script  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra56-test-")
os.environ["REPORTS_DIR"] = tmpdir(prefix="garuda-cakra56-reports-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.agents import infra  # noqa: E402
from server.core import auth, dlp, dspm, events, legacy, remote_assist, secure_audit, siem, soar, ueba  # noqa: E402

WEB = Path(__file__).resolve().parents[2] / "web"
JS_DIR = WEB / "ui" / "assets" / "js"
BOOT = JS_DIR / "cakra-boot.js"
PW = "Rahasia#2026x"
client = TestClient(webapp.app)
PAGES = sorted(p.stem for p in UI_TPL.glob("*.html"))

INLINE_SCRIPT = re.compile(r"<script\b(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.S | re.I)
HANDLER_ATTR = re.compile(r"<[a-zA-Z][^<>]*?\son[a-z]+\s*=", re.S)
# also when a ${...} with ">" sits between the tag name and the handler
HANDLER_QUOTED = re.compile(r"""\son[a-z]+\s*=\s*(?:["'`]|\\["'])""")
JS_URL = re.compile(r"javascript:", re.I)
EVAL = re.compile(r"(?<![\w.])(?:eval\s*\(|new\s+Function\s*\(|set(?:Timeout|Interval)\s*\(\s*['\"`])")


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    for mod in (siem, dlp, dspm, ueba, soar, remote_assist):
        mod.init_db()


def _head(role: str) -> dict:
    name = "%s-c56" % role
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin")
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username(name))["token"]}


def _directives(csp: str) -> dict[str, list[str]]:
    out = {}
    for part in csp.split(";"):
        words = part.split()
        if words:
            out[words[0]] = words[1:]
    return out


def _check_policy(csp: str) -> None:
    d = _directives(csp)
    assert d.get("script-src") == ["'self'"], d.get("script-src")
    assert "'unsafe-inline'" not in d["script-src"] and "'unsafe-eval'" not in d["script-src"]
    assert d.get("default-src") == ["'self'"]
    assert d.get("object-src") == ["'none'"] and d.get("frame-ancestors") == ["'none'"]
    assert d.get("base-uri") == ["'self'"] and d.get("form-action") == ["'self'"]
    assert "'self'" in d.get("connect-src", [])   # same-origin fetch + ws/wss (PAM, Remote Assist)
    assert {"data:", "blob:"} <= set(d.get("img-src", []))  # screenshots, live frames


def _no_inline_code(text: str, where: str) -> None:
    for m in INLINE_SCRIPT.finditer(text):
        assert not m.group(1).strip(), (where, "inline <script>", m.group(1)[:80])
    m = HANDLER_ATTR.search(text)
    assert not m, (where, "on*= handler", m and m.group(0)[-80:])
    m = HANDLER_QUOTED.search(text)
    assert not m, (where, "on*= handler", m and text[max(0, m.start() - 60):m.end()])
    assert not JS_URL.search(text), (where, "javascript: URL")


# ── the header ──────────────────────────────────────────────────────────────
def test_policy_constant() -> None:
    _check_policy(webapp.CSP_POLICY)
    assert webapp.CSP_BASELINE == "frame-ancestors 'none'; base-uri 'self'"


def test_every_page_sends_the_policy() -> None:
    h = _head("superadmin")
    for page in PAGES:
        # /report (no .html) is the old infra report, see test_infra_report_page
        for url in ("/%s.html" % page, {"index": "/", "report": "/report.html"}.get(page, "/" + page)):
            r = client.get(url, headers=h, follow_redirects=False)
            assert r.status_code == 200, (url, r.status_code)
            assert "text/html" in r.headers["content-type"], url
            assert r.headers.get("content-security-policy") == webapp.CSP_POLICY, url
            assert "content-security-policy-report-only" not in r.headers, url
            _no_inline_code(r.text, url)


def test_login_redirect_and_landing_page() -> None:
    r = client.get("/", follow_redirects=False)  # login overlay lives on the landing page
    assert r.status_code == 200 and r.headers["content-security-policy"] == webapp.CSP_POLICY
    _no_inline_code(r.text, "/ (no session)")
    r = client.get("/dlp.html", follow_redirects=False)
    assert r.status_code == 303  # a redirect is not HTML: baseline only
    assert r.headers["content-security-policy"] == webapp.CSP_BASELINE


def test_denied_page() -> None:
    r = client.get("/users.html", headers=_head("auditor"), follow_redirects=False)
    assert r.status_code == 403 and "Akses ditolak" in r.text, r.status_code
    assert r.headers["content-security-policy"] == webapp.CSP_POLICY
    _no_inline_code(r.text, "_denied_page")
    assert '<script src="/static/ui/assets/js/cakra-boot.js?v=' in r.text


def test_infra_report_page() -> None:
    """The generated asesmen report (a legacy route, CAKRA-43) prints without onclick."""
    infra.make_report()
    old = os.environ.get(legacy.ENV)
    os.environ[legacy.ENV] = "1"
    try:
        r = client.get("/report", headers=_head("superadmin"))
    finally:
        if old is None:
            os.environ.pop(legacy.ENV, None)
        else:
            os.environ[legacy.ENV] = old
    assert r.status_code == 200, r.status_code
    assert r.headers["content-security-policy"] == webapp.CSP_POLICY
    _no_inline_code(r.text, "/report")
    assert 'data-on-click="cakra:print"' in r.text and "cakra-boot.js" in r.text


def test_json_and_static_keep_the_baseline() -> None:
    h = _head("superadmin")
    for url in ("/api/health", "/api/summary", "/static/ui/assets/js/garuda.js",
                "/static/ui/assets/js/cakra-boot.js", "/static/cakra-auth.js"):
        r = client.get(url, headers=h)
        assert r.status_code == 200, (url, r.status_code)
        assert r.headers["content-security-policy"] == webapp.CSP_BASELINE, url
        assert r.headers["x-frame-options"] == "DENY" and r.headers["x-content-type-options"] == "nosniff"


def test_report_only_switch() -> None:
    old = webapp.CSP_REPORT_ONLY
    webapp.CSP_REPORT_ONLY = True
    try:
        r = client.get("/index.html", headers=_head("superadmin"))
        assert r.headers["content-security-policy-report-only"] == webapp.CSP_POLICY
        assert r.headers["content-security-policy"] == webapp.CSP_BASELINE  # framing still refused
        j = client.get("/api/health")
        assert "content-security-policy-report-only" not in j.headers
    finally:
        webapp.CSP_REPORT_ONLY = old
    src = Path(webapp.__file__).read_text()
    assert 'os.environ.get("CAKRA_CSP_REPORT_ONLY"' in src


# ── static scan ─────────────────────────────────────────────────────────────
def _served_sources() -> list[Path]:
    return [*sorted(UI_TPL.glob("*.html")), *sorted(PAGES_JS.glob("*.js")), JS_DIR / "garuda.js",
            BOOT, WEB / "static" / "cakra-auth.js"]


def test_no_inline_code_in_sources() -> None:
    for p in _served_sources():
        text = p.read_text()
        _no_inline_code(text, p.name)
        assert not EVAL.search(text), (p.name, EVAL.search(text).group(0))
    body = webapp._denied_page("auditor", "/users.html").body.decode()
    _no_inline_code(body, "_denied_page")
    _no_inline_code(Path(infra.__file__).read_text(), "infra.py")


def test_scanner_catches_inline_code() -> None:
    bad = ['<head><script>\n  document.body.x=1;\n</script></head>',
           '<button class="btn" onclick="save()">x</button>',
           "`<td>${a>b?1:2}<button onclick=\"del(${x.id})\">`",
           '<a href="javascript:void(0)">x</a>',
           '<form class="f" onsubmit="event.preventDefault();load()">']
    for sample in bad:
        try:
            _no_inline_code(sample, "sample")
        except AssertionError:
            continue
        raise AssertionError("not caught: " + sample)
    _no_inline_code('<script src="/x.js"></script><b data-on-click="f">x.onclick=f</b>', "ok")


def test_templates_load_boot_first_and_page_script() -> None:
    for page in PAGES:
        html = (UI_TPL / ("%s.html" % page)).read_text()
        head = html[:html.index("</head>")]
        srcs = re.findall(r'<script src="([^"]+)"([^>]*)>', head)
        assert srcs and srcs[0][0].startswith("/static/ui/assets/js/cakra-boot.js?v="), (page, srcs[:1])
        assert "defer" not in srcs[0][1] and "async" not in srcs[0][1], page
        assert head.index("cakra-boot.js") < head.index("garuda.css"), page  # theme before first paint
        want = '<script src="/static/ui/assets/js/pages/%s.js?v=' % page
        assert want in html, page
        assert (PAGES_JS / ("%s.js" % page)).is_file(), page


def test_every_action_is_registered() -> None:
    boot = BOOT.read_text()
    builtins = set(re.findall(r"'(cakra:\w+)':", boot))
    assert builtins == {"cakra:hide", "cakra:print"}, builtins
    for page in PAGES:
        tpl = (UI_TPL / ("%s.html" % page)).read_text()
        js = page_script(page)
        used = set(re.findall(r'data-on-(?:click|change|input|submit)="([^"$]+)"', tpl + js))
        # every CakraAct.allow(...) of the page's scripts (CAKRA-63: pengaturan has two)
        allowed = {n for m in re.findall(r"CakraAct\.allow\(([^)]*)\);", js)
                   for n in re.findall(r'"(\w+)"', m)}
        missing = used - allowed - builtins
        assert not missing, (page, missing)
        for name in allowed:  # each one is a function the page defines globally
            assert re.search(r"(?:^|\n)(?:async )?function %s\(|window\.%s = " % (name, name), js), (page, name)
    # the two dynamic names on the DLP page (incBtn) are registered too
    assert '"detToIncident", "evToIncident"' in page_script("dlp")


def test_dispatcher_only_calls_registered_names() -> None:
    boot = BOOT.read_text()
    assert "if (!allowed.has(name)) return null;" in boot
    assert "JSON.parse(raw)" in boot and "new Function" not in boot and "eval(" not in boot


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
