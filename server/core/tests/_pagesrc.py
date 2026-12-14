"""CAKRA-56: a page's code is its template plus the page script it loads.

Since the CSP (M8) the templates hold no inline JS: every page loads
``/static/ui/assets/js/pages/<page>.js``. Tests that check what a page *does*
read both through these helpers. Imports nothing from ``server``.
"""
from __future__ import annotations

import re
from pathlib import Path

WEB = Path(__file__).resolve().parents[2] / "web"
UI_TPL = WEB / "templates" / "ui"
PAGES_JS = WEB / "ui" / "assets" / "js" / "pages"
_SRC = re.compile(r'<script src="/static/ui/assets/js/pages/([\w-]+\.js)(?:\?v=\d+)?"></script>')


def page_scripts(html: str) -> str:
    """The page scripts an HTML document loads, concatenated."""
    return "\n".join((PAGES_JS / name).read_text() for name in _SRC.findall(html))


def with_scripts(html: str) -> str:
    """HTML (template text or a served page) followed by its page scripts."""
    return html + "\n" + page_scripts(html)


def page_source(page) -> str:
    """Template + page script. ``page`` is a path or a name like "dlp" / "dlp.html"."""
    path = Path(page)
    if not path.is_absolute() and path.parent == Path("."):
        path = UI_TPL / (path.name if path.suffix else path.name + ".html")
    return with_scripts(path.read_text())


def page_script(page) -> str:
    """Only the page script of a template (what used to be its last inline <script>)."""
    path = Path(page)
    if not path.is_absolute() and path.parent == Path("."):
        path = UI_TPL / (path.name if path.suffix else path.name + ".html")
    return page_scripts(path.read_text())
