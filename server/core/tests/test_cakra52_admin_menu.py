"""CAKRA-52: Admin, Pengguna and Pengaturan have their own menu group 'Admin'.

The menu in garuda.js is evaluated with node: for every role the groups and items
that stay visible after hideForbidden() are compared with the pages the server
lets that role open (core/access.py page_allowed). Portal Saya stays under Akun.

Run from the project root:
    PYTHONPATH=. python3 server/core/tests/test_cakra52_admin_menu.py
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
try:  # CAKRA-57: temp dirs removed on exit
    from _pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra52-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"  # auth on: roles count

from server.core import access  # noqa: E402

ROLES = ("superadmin", "admin", "operator", "supervisor", "investigator", "auditor", "user")
WEB = Path(__file__).resolve().parents[2] / "web"
UI = WEB / "templates" / "ui"
JS = (WEB / "ui" / "assets" / "js" / "garuda.js").read_text()
GUIDE = page_source(UI / "panduan.html")
ADMIN_PAGES = ["admin.html", "users.html", "pengaturan.html"]
# pages in the menu per role before CAKRA-52: nobody may lose one
BEFORE = {
    "user": {"my.html", "akses.html", "panduan.html"},
    **{r: {"dlp.html", "remote.html", "akses.html", "index.html", "report.html",  # playbooks.html: dropped in CAKRA-80
           "my.html", "panduan.html",
           "aktivitas.html"}  # CAKRA-64
       for r in ("operator", "supervisor", "investigator", "auditor")},
}
for _r in ("superadmin", "admin"):
    BEFORE[_r] = BEFORE["operator"] | set(ADMIN_PAGES)


def _menu() -> dict:
    """{role: [(group label, [visible item hrefs])]} from the real garuda.js code."""
    groups = re.search(r"const menuGroups = (\[.*?\n  \]);", JS, re.S).group(1)
    allowed = re.search(r"function hideForbidden\(role\) \{\n(.*?)\n    document\.querySelectorAll", JS, re.S).group(1)
    script = f"""
const menuGroups = {groups};
const out = {{}};
for (const role of {json.dumps(ROLES)}) {{
{allowed}
  out[role] = menuGroups.map((g) => [g.id, g.label, g.items.map((i) => i.href).filter(allowed), g.items.map((i) => i.label)])
                        .filter((g) => g[2].length);
}}
console.log(JSON.stringify(out));
"""
    res = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


def test_group_order_and_items() -> None:
    groups = re.search(r"const menuGroups = (\[.*?\n  \]);", JS, re.S).group(1)
    labels = re.findall(r"\n      label: '([^']+)'", groups)
    assert labels == ["DLP", "Akses", "Pemantauan", "Admin", "Akun", "Panduan"], labels
    admin = re.search(r"id: 'admin',.*?items: \[(.*?)\n      \]", groups, re.S).group(1)
    assert re.findall(r"href: '([^']+)'", admin) == ADMIN_PAGES
    account = re.search(r"id: 'account',.*?items: \[(.*?)\n      \]", groups, re.S).group(1)
    assert re.findall(r"href: '([^']+)'", account) == ["my.html"]


def test_admin_group_per_role() -> None:
    if not shutil.which("node"):
        print("  (node missing, skipped)")
        return
    menu = _menu()
    for role in ROLES:
        ids = [g[0] for g in menu[role]]
        hrefs = {h for g in menu[role] for h in g[2]}
        is_admin = role in ("superadmin", "admin")
        assert ("admin" in ids) == is_admin, (role, ids)
        if is_admin:
            assert dict((g[0], g[2]) for g in menu[role])["admin"] == ADMIN_PAGES, role
        assert "account" in ids, role  # Portal Saya for everyone
        assert hrefs == BEFORE[role], (role, hrefs ^ BEFORE[role])  # same pages as before
        # (Portal Saya is open to every signed-in role: app.py lets /my.html through)
        for href in hrefs - {"my.html"}:  # never a menu item the server refuses
            assert access.page_allowed({"role": role}, "/" + href), (role, href)
        for href in ADMIN_PAGES:  # and the server guard is still the same
            assert access.page_allowed({"role": role}, "/" + href) == is_admin, (role, href)
    assert [g[0] for g in menu["user"]] == ["akses", "account", "panduan"], menu["user"]


def test_breadcrumb_and_page_titles() -> None:
    # breadcrumb uses the group label, so the three pages read 'Admin / ...'
    assert "activeCategory = group.label;" in JS
    for page in ("admin", "users", "pengaturan"):
        assert '<div class="eyebrow">Admin</div>' in page_source(UI / f"{page}.html"), page
    assert '<div class="eyebrow">Akun</div>' in page_source(UI / "my.html")


def test_guide_text() -> None:
    for old in ("Akun → Admin", "Akun → Pengguna", "Akun → Pengaturan", "Admin, Pengguna, Pengaturan</span>"):
        assert old not in GUIDE, old
    for new in ("Admin → Admin", "Admin → Pengguna", "Admin → Pengaturan", "Akun → Portal Saya",
                '<li data-roles="ADMIN"><span class="ui">Admin</span>: Admin, Pengguna, Pengaturan.</li>',
                '<li><span class="ui">Akun</span>: Portal Saya.</li>'):
        assert new in GUIDE, new


def main() -> int:
    failed = 0
    for name, fn in list(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print("ok  ", name)
        except Exception:  # noqa: BLE001
            failed += 1
            print("FAIL", name)
            traceback.print_exc()
    print(f"\n{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
