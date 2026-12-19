"""CAKRA-45: no native browser dialogs; one shared in-page confirm in garuda.js.

Run from the project root:
    PYTHONPATH=. python3 server/core/tests/test_cakra45_confirm.py
"""
from __future__ import annotations

import re
import traceback
from pathlib import Path

from _pagesrc import PAGES_JS, page_source

ROOT = Path(__file__).resolve().parents[2]
UI = ROOT / "web" / "templates" / "ui"
JS = ROOT / "web" / "ui" / "assets" / "js" / "garuda.js"
CSS = ROOT / "web" / "ui" / "assets" / "css" / "garuda.css"
APP = ROOT / "app.py"

# a bare call (or window.x(...)), not a method like Cakra.confirm( or auth.mfa_confirm(
NATIVE = re.compile(r"(?<![\w.$])(?:window\.)?(confirm|alert|prompt)\s*\(")


def _templates() -> list[Path]:
    """Templates and the page scripts they load (CAKRA-56)."""
    return sorted([*(ROOT / "web" / "templates").rglob("*.html"), *PAGES_JS.glob("*.js")])


def test_no_native_dialogs_in_templates() -> None:
    hits = []
    for p in _templates():
        for n, line in enumerate(p.read_text().splitlines(), 1):
            if NATIVE.search(line):
                hits.append(f"{p.name}:{n}: {line.strip()[:120]}")
    assert not hits, "\n".join(hits)


def test_no_native_dialogs_in_shared_js() -> None:
    code = [ln for ln in JS.read_text().splitlines() if not ln.strip().startswith(("//", "*", "/*"))]
    hits = [ln.strip() for ln in code if NATIVE.search(ln)]
    assert not hits, hits


def test_helper_exists() -> None:
    src = JS.read_text()
    assert "function ask(o)" in src
    assert re.search(r"confirm: confirmAsk", src), "Cakra.confirm not exported"
    assert re.search(r"\bask, confirm: confirmAsk\b", src)
    assert "then((v) => v !== null)" in src  # confirm resolves to a boolean
    # focus on the safe button, Esc = cancel through the shared modal helper
    assert "data-ask=\"cancel\" id=\"cakra-ask-cancel\">Batal<" in src
    assert "(first || (o.cancel === false ? ok : cancel)).focus()" in src
    assert "'btn ' + (o.danger ? 'danger' : 'primary')" in src
    assert ".cakra-ask-f" in CSS.read_text()


def test_callers_use_helper() -> None:
    want = {
        "dlp.html": 2, "pengaturan.html": 16,  # CAKRA-91: +1 (allow re-enrollment); CAKRA-90: +3 (update agen: start, widen to all, stop); CAKRA-83: +1 (remove YARA rule); CAKRA-31: +1 (delete export); CAKRA-72: +1 dlp (delete evidence); CAKRA-54: revoke token asks a reason (Cakra.ask); CAKRA-63: +2 (USB tab); CAKRA-79: +1 (remove malware hash); CAKRA-81: +1 (open a .cakra file); CAKRA-80: +1 (dokumen); CAKRA-68: +1 (watermark)
        "remote.html": 4,  # playbooks.html: gone in CAKRA-80
    }
    for name, n in want.items():
        got = page_source(UI / name).count("await Cakra.confirm(")
        assert got == n, (name, got)
    remote = page_source(UI / "remote.html")
    assert "await Cakra.ask({title:'Buka sesi remote'" in remote
    assert "Cakra.toast(`Insiden dibuat" in page_source(UI / "admin.html")


def test_cancel_restores_state() -> None:
    peng = page_source(UI / "pengaturan.html")
    assert re.search(r"if\(on&&!await Cakra\.confirm\(\{[^}]*\}\)\)\{box\.checked=!on;", peng)
    assert re.search(r"if\(mode==='direct'&&!await Cakra\.confirm\(\{[^}]*\}\)\)\{el\.value=old;", peng)
    remote = page_source(UI / "remote.html")
    assert re.search(r"if\(mode==='direct'&&!await Cakra\.confirm\(\{[^}]*\}\)\)\{el\.value=old;", remote)


def test_old_local_dialogs_gone() -> None:
    for name in ("akses.html", "users.html"):
        html = page_source(UI / name)
        assert "let ASK" not in html and 'id="ask-modal"' not in html and 'id="modal-ask"' not in html, name
        assert "Cakra.ask(o)" in html, name


def test_cache_bust_consistent() -> None:
    seen = set()
    for p in _templates() + [APP]:
        seen |= {m for m in re.findall(r"garuda\.(?:js|css)\?v=\d+", p.read_text())}
    js = {s for s in seen if s.startswith("garuda.js")}
    css = {s for s in seen if s.startswith("garuda.css")}
    # one version of each everywhere (the number itself moves with every change)
    assert len(js) == 1, js
    assert len(css) == 1, css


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
