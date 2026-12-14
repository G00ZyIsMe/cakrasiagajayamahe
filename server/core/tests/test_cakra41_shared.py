"""CAKRA-41 UI/UX audit, wave 2: the shared parts (U6-U9, U12, U13, U15, U16, U20-U22).

The server side is tested through the app; the shared JavaScript and CSS are checked
as text (the browser checks run with Playwright outside this suite).

Run from the project root:
    PYTHONPATH=. python3 server/core/tests/test_cakra41_shared.py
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

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra41b-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"  # auth on: roles count

from server.core import auth, dlp, dlp_policy, events, secure_audit  # noqa: E402

PW = "Rahasia#2026x"
WEB = Path(__file__).resolve().parents[2] / "web"
UI = WEB / "templates" / "ui"
JS = (WEB / "ui" / "assets" / "js" / "garuda.js").read_text()
CSS = (WEB / "ui" / "assets" / "css" / "garuda.css").read_text()


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    dlp.init_db()


def _client():
    from starlette.testclient import TestClient
    from server import app as appmod
    return TestClient(appmod.app)


def _head(role: str) -> dict:
    name = "c41b-" + role
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin")
    return {"Authorization": "Bearer "
            + auth.create_session(auth.get_user_by_username(name))["token"]}


def _shared_block() -> str:
    return CSS[CSS.index("CAKRA-41: shared components"):]


# ── U13 ───────────────────────────────────────────────────────────────────
def test_refused_page_keeps_the_app_frame() -> None:
    c = _client()
    for role, label in (("investigator", "Investigator"), ("operator", "Operator"),
                        ("auditor", "Auditor"), ("supervisor", "Supervisor")):
        for page in ("/admin.html", "/admin", "/users.html", "/pengaturan.html"):
            r = c.get(page, headers=_head(role), follow_redirects=False)
            assert r.status_code == 403, (role, page, r.status_code)
            text = r.text
            assert "/static/ui/assets/js/garuda.js" in text and "garuda.css" in text, page
            assert "Halaman ini khusus admin" in text, page
            assert "<b>%s</b>" % label in text, (role, page)
            assert 'href="/index.html"' in text and "Ke Dashboard" in text
            assert "<main" in text
    assert c.get("/admin.html", headers=_head("admin")).status_code == 200


def test_refused_page_escapes_the_role() -> None:
    from server import app as appmod
    body = appmod._denied_page("<script>x</script>", "/users.html").body.decode()
    assert "<script>x</script>" not in body and "&lt;script&gt;" in body


# ── U9: server errors name the field as on screen ─────────────────────────
def test_policy_labels_cover_every_key() -> None:
    assert set(dlp_policy.FIELD_LABELS) == set(dlp_policy.DEFAULT_POLICY)


def test_policy_error_uses_the_screen_name() -> None:
    cases = (({"max_file_mb": 9999}, "max_file_mb", "Batas ukuran file (MB) harus antara 1 dan"),
             ({"confidence_min": 0.1}, "confidence_min", "Skor minimum harus antara"),
             ({"source_code_skip": {"enabled": "x"}}, "source_code_skip", "Lewati file kode sumber"),
             ({"file_types": [""]}, "file_types", "Jenis file"))
    for values, key, start in cases:
        try:
            dlp_policy.validate(values)
        except dlp_policy.PolicyError as exc:
            assert exc.field == key, (values, exc.field)
            assert str(exc).startswith(start), str(exc)
            assert not re.search(r"\b[a-z]+_[a-z_]+\b", str(exc)), str(exc)  # no raw key
        else:
            raise AssertionError("diterima: %r" % values)
    try:
        dlp_policy.validate({"bukan_kunci": 1})
    except dlp_policy.PolicyError as exc:
        assert exc.field == "" and "kunci tidak dikenal" in str(exc)


def test_policy_error_reaches_the_page_with_its_field() -> None:
    c = _client()
    r = c.put("/api/dlp/agent/policy", headers=_head("admin"),
              json={"policy": {"max_file_mb": 9999}, "expected_version": 0})
    assert r.status_code == 400, r.text
    body = r.json()
    assert body["field"] == "max_file_mb" and "max_file_mb" not in body["detail"], body
    assert "Batas ukuran file (MB)" in body["detail"]
    page = page_source(UI / "pengaturan.html")
    assert "api.field" in page and "policyErr(api.err||'gagal menyimpan',api.field)" in page


# ── U9: one dictionary for codes, used by the pages ──────────────────────
def test_one_label_dictionary() -> None:
    for word in ("terbuka", "diselidiki", "ditangani", "selesai", "ditutup",
                 "rendah", "sedang", "tinggi", "kritis", "dilaporkan", "diblokir"):
        assert "'%s'" % word in JS, word
    for code, word in (("investigating", "diselidiki"), ("contained", "ditangani"),
                       ("resolved", "selesai"), ("medium", "sedang"), ("report", "dilaporkan"),
                       ("block", "diblokir"), ("sensitive_access", "buka data sensitif")):
        assert re.search(r"\b%s: '%s'" % (code, word), JS), code
    assert "window.Cakra" in JS and "label, detailText, detailCell, toast" in JS
    # the old per-page word lists are gone; every page that shows codes uses Cakra.label
    for name in ("dlp", "index", "admin", "my", "remote", "playbooks", "akses"):
        text = page_source(UI / f"{name}.html")
        assert "Cakra.label" in text, name
        for old in ("SEV_ID", "DET_ID", "SESSION_ST", "const ACTION=", "const ST = {"):
            assert old not in text, (name, old)
    dlp_page = page_source(UI / "dlp.html")
    assert "<option>medium</option>" not in dlp_page and 'value="medium" selected>sedang' in dlp_page
    assert "${s}</option>" not in dlp_page  # incident status choices show words
    assert "sesi terminated" not in page_source(UI / "remote.html")
    assert "playbooks ON" not in page_source(UI / "playbooks.html")


def test_audit_detail_is_text_with_json_behind_a_button() -> None:
    assert "<details class=\"detail-json\"><summary>Detail</summary>" in JS
    for name in ("admin", "remote", "akses"):
        text = page_source(UI / f"{name}.html")
        assert "Cakra.detailCell" in text, name
    assert "JSON.stringify(a.detail) : a.detail" not in page_source(UI / "admin.html")


# ── U15: one modal helper and one modal style ─────────────────────────────
def test_one_modal_helper_and_style() -> None:
    for part in ("modalStack", "e.key === 'Escape'", "e.key !== 'Tab'", "opener.focus",
                 "data-ask=\"cancel\"", "modalKeys === 'own'", "modalEsc === 'off'"):
        assert part in JS, part
    shared = _shared_block()
    assert re.search(r"^\.modal-back \{ position: fixed", shared, re.M)
    assert re.search(r"^\.modal \{ display: flex", shared, re.M)
    assert ".users-page .modal {" not in CSS and ".users-page .modal-back" not in CSS
    akses = page_source(UI / "akses.html")
    assert ".modal-back{" not in akses and ".modal{" not in akses
    assert 'data-modal-keys="own"' in akses  # the terminal needs Esc and Tab itself
    assert 'data-modal-esc="off"' in page_source(UI / "index.html")  # login stays
    users = page_source(UI / "users.html")
    assert "modalOpener" not in users and "e.key !== 'Escape'" not in users
    assert "e.key==='Escape'&&ASK" not in akses


# ── U22: toasts, buttons, labels ──────────────────────────────────────────
def test_two_toasts_at_most_and_one_style() -> None:
    assert "TOAST_MAX = 2" in JS and "trimToasts" in JS
    shared = _shared_block()
    for rule in (r"^\.toast \{", r"^#toasts \{", r"^\.btn, \.infra-console-page \.btn",
                 r"text-transform: none", r"^\.tag, \.badge, \.pill"):
        assert re.search(rule, shared, re.M), rule
    assert "showToast(msg, isSuccess = true) { window.Cakra?.toast" in page_source(UI / "users.html")


# ── U6, U7, U8, U12, U16, U20, U21 ───────────────────────────────────────
def _luminance(hexcol: str) -> float:
    rgb = [int(hexcol[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _ratio(a: str, b: str) -> float:
    la, lb = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def test_small_text_contrast() -> None:
    shared = _shared_block()
    light = dict(re.findall(r"(--g-[a-z-]+): (#[0-9a-f]{6})", shared.split(':root[data-theme="light"] {')[1].split("}")[0]))
    for surface in ("#eef3f5", "#f8fafb", "#ffffff", "#e8f0f3"):
        for key in ("--g-text-muted", "--g-text-dim", "--g-accent", "--g-error", "--g-ok", "--g-warn"):
            assert _ratio(light[key], surface) >= 4.5, (key, surface, _ratio(light[key], surface))
    dark_dim = re.search(r"--g-text-dim: (#[0-9a-f]{6})", shared).group(1)
    for surface in ("#03070a", "#070d12", "#091118", "#0e1b24", "#111f2a"):
        assert _ratio(dark_dim, surface) >= 4.5, (surface, _ratio(dark_dim, surface))
    assert re.search(r"\.table th, table th[^{]*\{[^}]*font: 600 12px", shared)


def test_header_menu_tables_and_fields() -> None:
    shared = _shared_block()
    # U6: role under the name, cut with an ellipsis
    assert "flex-direction: column !important" in shared and "text-overflow: ellipsis" in shared
    # U7: tables become cards on phones; Dashboard and Portal Saya use it
    assert "@media (max-width: 600px)" in shared and "td.card-first { order: -1; }" in shared
    assert page_source(UI / "index.html").count("cards-sm") >= 2
    assert "cards-sm" in page_source(UI / "my.html")
    assert "card-first" in JS and "data-label" in JS
    # U8: two tab columns, 14px
    assert "grid-template-columns: repeat(2, minmax(0, 1fr)) !important" in shared
    assert "font-size: 14px !important" in shared
    # U12: text fields are as wide as their field
    assert re.search(r"\.field \.input[^{]*\{\s*width: 100%", shared)
    # U20: main landmark, focusable named table scroll, hidden "Aksi", named selects
    for part in ("role', 'main'", "wrap.tabIndex = 0", "'Tabel '", "sr-only\">Aksi<", "nameControl"):
        assert part in JS, part
    assert 'aria-label="Mode untuk peran' in page_source(UI / "remote.html")
    assert 'aria-label="Mode untuk peran' in page_source(UI / "pengaturan.html")
    # U21: keys on the menu
    for key in ("'ArrowDown'", "'ArrowUp'", "'Home'", "'End'", "'Enter', ' '"):
        assert key in JS, key
    assert "role', 'menuitem'" in JS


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
