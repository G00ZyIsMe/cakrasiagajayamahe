"""CAKRA-42: the user guide page (Panduan), its menu item and its screenshots.

The page is checked through the app and as text (layout, print and axe run with
Playwright outside this suite).

Run from the project root:
    PYTHONPATH=. python3 server/core/tests/test_cakra42_guide.py
"""
from __future__ import annotations

import os
import re
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _pagesrc import page_script, with_scripts  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import page_script, with_scripts  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra42-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"  # auth on: roles count
os.environ["ENABLE_REMOTE_ASSIST"] = "true"

from server.core import access, auth, events, remote_recording, secure_audit  # noqa: E402

PW = "Rahasia#2026x"
ROLES = ("superadmin", "admin", "operator", "supervisor", "investigator", "auditor", "user")
WEB = Path(__file__).resolve().parents[2] / "web"
PAGE = WEB / "templates" / "ui" / "panduan.html"
SHOTS = WEB / "ui" / "assets" / "panduan"
JS = (WEB / "ui" / "assets" / "js" / "garuda.js").read_text()
TEMPLATE = PAGE.read_text()
HTML = with_scripts(TEMPLATE)  # CAKRA-56: the page script lives in pages/panduan.js
_client_cache: list = []


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()


def _client():
    if not _client_cache:
        from starlette.testclient import TestClient
        from server import app as appmod
        _client_cache.append((TestClient(appmod.app), appmod))
    return _client_cache[0]


def _head(role: str) -> dict:
    name = "c42-" + role
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin")
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username(name))["token"]}


def _group(name: str) -> list[str]:
    """A role group from the page script, e.g. const OPS = [...ADMIN, 'operator'];"""
    script = page_script(PAGE)
    consts = dict(re.findall(r"const (\w+) = (\[[^\]]*\]);", script))
    inline = re.search(r"%s: (\[[^\]]*\])" % name, script)
    body = consts.get(name) or (inline.group(1) if inline else None)
    assert body, name
    out: list[str] = []
    for part in re.findall(r"\.\.\.(\w+)|'(\w+)'", body):
        out += _group(part[0]) if part[0] else [part[1]]
    return out


def test_every_role_can_open_the_guide() -> None:
    client, _ = _client()
    for role in ROLES:
        for url in ("/panduan.html", "/panduan"):
            r = client.get(url, headers=_head(role), follow_redirects=False)
            assert r.status_code == 200, (role, url, r.status_code)
            assert r.text == TEMPLATE, (role, url)
    assert access.page_allowed({"role": "user"}, "/panduan.html")


def test_guide_needs_a_login() -> None:
    client, _ = _client()
    for url in ("/panduan.html", "/panduan"):
        r = client.get(url, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/?next=" + url, (url, r.status_code)
    # the screenshots are plain static files of the app, like the logo
    assert client.get("/static/ui/assets/panduan/login.jpg").status_code == 200


def test_menu_item_for_every_role() -> None:
    assert re.search(r"id: 'panduan',\s*label: 'Panduan',", JS)
    assert "{ href: 'panduan.html', label: 'Panduan'," in JS
    # role user sees Portal Saya, Akses Server and Panduan
    assert "if (role === 'user') return href === 'my.html' || href === 'akses.html' || href === 'panduan.html';" in JS
    assert "label: 'Bantuan'" not in JS and "<h1>Bantuan" not in HTML  # the name is Panduan


def test_same_script_version_everywhere() -> None:
    _, app = _client()
    found = set(re.findall(r"garuda\.js\?v=(\d+)", Path(app.__file__).read_text()))
    for page in (WEB / "templates" / "ui").glob("*.html"):
        found |= set(re.findall(r"garuda\.js\?v=(\d+)", page.read_text()))
    assert len(found) == 1, found


def test_every_screenshot_exists_and_is_used() -> None:
    refs = re.findall(r'src="/static/ui/assets/panduan/([^"]+)"', HTML)
    assert len(refs) >= 30, len(refs)
    for name in refs:
        assert (SHOTS / name).is_file(), name
    files = {p.name for p in SHOTS.iterdir()}
    assert files == set(refs), sorted(files ^ set(refs))
    assert any(n.endswith("-390.jpg") for n in refs)  # phone width where it matters
    client, _ = _client()
    for name in set(refs):
        assert client.get("/static/ui/assets/panduan/" + name).status_code == 200, name


def test_images_have_alt_size_and_lazy_loading() -> None:
    for tag in re.findall(r"<img [^>]*>", HTML):
        if "/static/ui/assets/panduan/" not in tag:
            continue
        alt = re.search(r'alt="([^"]*)"', tag)
        assert alt and len(alt.group(1)) > 10, tag
        assert 'loading="lazy"' in tag and re.search(r'width="\d+" height="\d+"', tag), tag


def test_chapters_headings_and_toc() -> None:
    chapters = re.findall(r'<section class="chapter card[^"]*" id="(\w+)" data-roles="([^"]+)" '
                          r'aria-labelledby="h-(\w+)">\s*<div class="card-h"><h2 id="h-(\w+)">', HTML)
    ids = [c[0] for c in chapters]
    assert ids == ["mulai", "karyawan", "masuk", "layar", "dashboard", "dlp", "playbook", "remote",
                   "akses", "laporan", "portal", "admin", "pengguna", "pengaturan", "agen",
                   "istilah", "masalah"], ids
    for cid, _, lab, h2 in chapters:
        assert cid == lab == h2, cid
    assert HTML.count('class="chapter card') == len(ids)
    assert 'aria-label="Daftar isi"' in HTML and '<ol id="toc">' in HTML
    for target in set(re.findall(r'href="#(\w+)"', HTML)):
        assert target in ids, target
    assert len(re.findall(r'data-start="(\w+)"', HTML)) == len(ROLES)


def test_role_groups_match_the_server() -> None:
    assert _group("READ") == list(access.READ)
    assert _group("CASE") == list(access.CASE)
    assert _group("FLOW") == list(access.FLOW)
    assert _group("OPS") == list(access.OPS)
    assert _group("ADMIN") == list(access.ADMIN)
    _, app = _client()
    assert _group("CONTROL") == list(app.REMOTE_CONTROL_ROLES)
    assert _group("REC") == list(remote_recording.DEFAULT_ROLES)
    known = {"ALL", "READ", "CASE", "FLOW", "OPS", "ADMIN", "CONTROL", "REC", *ROLES}
    for spec in re.findall(r'data-(?:roles|who)="([^"]+)"', HTML):
        assert set(spec.split()) <= known, spec


def test_user_sees_only_their_chapters() -> None:
    def roles(spec):
        out = set()
        for t in spec.split():
            out |= set(ROLES) if t == "ALL" else set(_group(t)) if t.isupper() else {t}
        return out
    seen = [cid for cid, spec in re.findall(r'<section class="chapter card[^"]*" id="(\w+)" data-roles="([^"]+)"', HTML)
            if "user" in roles(spec)]
    assert seen == ["mulai", "karyawan", "masuk", "layar", "akses", "portal", "istilah", "masalah"], seen
    # the pages role user may open are the ones its chapters describe
    for page in ("dlp", "report", "admin", "users", "pengaturan", "remote", "playbooks", "index"):
        assert not access.page_allowed({"role": "user"}, "/%s.html" % page), page
    assert access.page_allowed({"role": "user"}, "/akses.html")  # /my is let through by the page guard


def test_glossary_uses_the_label_dictionary() -> None:
    block = JS[JS.index("const LABELS = {"):JS.index("const label = (kind, code)")]
    terms = re.findall(r'<dt data-term="(\w+):(\w+)">([^<]+)</dt>', HTML)
    assert len(terms) >= 30, len(terms)
    for kind, code, word in terms:
        section = re.search(r"\b%s: \{(.*?)\}" % kind, block, re.S)
        assert section, kind
        value = re.search(r"\b%s: '([^']+)'" % code, section.group(1))
        assert value and value.group(1) == word, (kind, code, word, value and value.group(1))


def test_print_rules() -> None:
    style = HTML[HTML.index("@media print"):HTML.index("</style>")]
    assert "@page{size:A4" in style
    assert "break-before:page" in style  # one chapter per page
    assert "body.print-karyawan .chapter:not(#karyawan){display:none!important}" in style
    assert 'id="btn-print"' in HTML and 'id="btn-print-kar"' in HTML
    assert "Cetak / PDF" in HTML
    # lazy images and folded answers are opened before printing
    assert "i.loading = 'eager'" in HTML and "addEventListener('beforeprint'" in HTML
    assert "openDetails()" in HTML


def test_role_tag_shows_once_per_group() -> None:
    """A heading and the block under it with the same roles get one "Untuk ..." tag
    (checked in a browser; here the rule must stay in roleTags())."""
    body = HTML[HTML.index("function roleTags"):HTML.index("function apply(")]
    assert "previousElementSibling" in body and "closest('[data-roles]')" in body
    assert "if (same(up) && up.matches(TAGGED)) return;" in body
    # the MFA heading and its block still carry the same set, which is why the rule exists
    mfa = re.findall(r'data-roles="superadmin admin supervisor investigator">\s*(?:<p>Peran Super|MFA)', HTML)
    assert mfa


def test_agent_chapter_links_the_shipped_files() -> None:
    for name in re.findall(r'href="/static/downloads/([^"]+)"', HTML):
        assert (WEB / "static" / "downloads" / name).is_file(), name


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
