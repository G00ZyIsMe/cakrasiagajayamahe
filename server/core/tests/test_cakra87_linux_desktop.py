"""CAKRA-87: Linux agent phase 2 (Ubuntu desktop session), panel side.

- X-Cakra-Desktop from the Linux user-session loop is cleaned, stored per PC, kept
  when the root daemon pulls without it, and shown as a short Indonesian note in
  the three PC lists (Wayland: watermark and Remote Assist not supported);
- the watermark task may report "unsupported" (Wayland) and the card shows
  "tidak didukung" instead of "belum sesuai";
- a Linux remote agent that cannot show its screen says so on connect
  (X-Cakra-Remote-Screen); the Remote page shows why and disables "Minta Sesi";
  a Linux agent on 2.12.0 is not refused as too old;
- linux_desktop.py ships in the zip and the tarball; the Panduan explains it.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra87_linux_desktop.py
"""
from __future__ import annotations

import os
import sys
import traceback
try:  # CAKRA-57: temp dirs removed on exit
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra87-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ["ENABLE_REMOTE_ASSIST"] = "true"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import (auth, dlp, dlp_device_policy, dlp_playbooks,  # noqa: E402
                         dlp_policy, dlp_watermark, events, remote_assist, secure_audit,
                         siem, soar)

ROOT = Path(__file__).resolve().parents[3]
AGENT = ROOT / "agent" / "python"
UI = ROOT / "server" / "web" / "templates" / "ui"
JS = ROOT / "server" / "web" / "ui" / "assets" / "js" / "pages"
client = TestClient(webapp.app)
WAYLAND = "session=wayland clipboard=xwayland chatapp=partial watermark=no remote=no"


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    for mod in (siem, soar, dlp, dlp_playbooks, dlp_policy, dlp_device_policy, dlp_watermark,
                remote_assist):
        mod.init_db()
    auth.ensure_superadmin()


def _fleet(host: str) -> dict:
    return {h["host"]: h for h in dlp_policy.fleet("default")["hosts"]}.get(host) or {}


# ── desktop session report ───────────────────────────────────────────────────
def test_clean_and_note() -> None:
    assert dlp_policy.clean_desktop(WAYLAND) == WAYLAND
    assert dlp_policy.clean_desktop("remote=no session=x11 evil=1 <b>=x") == \
        "session=x11 remote=no"
    assert dlp_policy.clean_desktop("clipboard=x11") == ""          # no session: nothing
    assert dlp_policy.clean_desktop("session=" + "x" * 40) == ""
    note = dlp_policy.desktop_note(WAYLAND)
    assert note == ("Sesi Wayland · tidak didukung: watermark, Remote Assist · sebagian: "
                    "aplikasi chat (hanya aplikasi XWayland)"), note
    assert dlp_policy.desktop_note("session=x11 clipboard=x11 chatapp=ok watermark=ok "
                                   "remote=ok") == "Sesi X11"
    assert "python3-tk" in dlp_policy.desktop_note("session=x11 remote=no-tk")
    assert "clipboard" in dlp_policy.desktop_note("session=x11 clipboard=none")
    assert dlp_policy.desktop_note("") == ""


def test_config_pull_records_desktop_and_daemon_keeps_it() -> None:
    made = dlp.create_ingest_token("endpoint", "ubuntu", host="UBU-87")
    h = {"X-DLP-Token": made["token"], "X-Cakra-Host": "UBU-87",
         "X-Cakra-Agent-Version": "2.12.0", "X-Cakra-Policy-Version": "0",
         "X-Cakra-OS": "Ubuntu 24.04.1 LTS", "X-Cakra-Desktop": WAYLAND}
    r = client.get("/api/dlp/agent/config", headers=h)
    assert r.status_code == 200, r.text
    row = _fleet("UBU-87")
    assert row["agent_desktop"] == WAYLAND and row["desktop_note"].startswith("Sesi Wayland"), row
    usb = {x["host"]: x for x in dlp_device_policy.hosts("default")}
    assert usb["UBU-87"]["desktop_note"] == row["desktop_note"], usb["UBU-87"]
    # the root daemon pulls without the header: the session report stays
    del h["X-Cakra-Desktop"]
    assert client.get("/api/dlp/agent/config", headers=h).status_code == 200
    assert _fleet("UBU-87")["agent_desktop"] == WAYLAND
    # the user logs in with "Ubuntu on Xorg": the next report replaces it
    h["X-Cakra-Desktop"] = "session=x11 clipboard=x11 chatapp=ok watermark=ok remote=ok"
    assert client.get("/api/dlp/agent/config", headers=h).status_code == 200
    assert _fleet("UBU-87")["desktop_note"] == "Sesi X11"
    # garbage is dropped, the last good report stays
    h["X-Cakra-Desktop"] = '<script>alert(1)</script> session="x"'
    assert client.get("/api/dlp/agent/config", headers=h).status_code == 200
    assert _fleet("UBU-87")["desktop_note"] == "Sesi X11"
    # a Windows PC has no note
    dlp_policy.record("default", "WIN-87", "2.12.0", "0", "local", agent_os="Windows 11")
    assert _fleet("WIN-87")["desktop_note"] == ""


def test_column_added_to_existing_table() -> None:
    with events.db() as c:
        c.execute("ALTER TABLE dlp_agent_status DROP COLUMN agent_desktop")
    dlp_policy.init_db()
    with events.db() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(dlp_agent_status)")}
    assert "agent_desktop" in cols and "agent_os" in cols
    dlp_policy.init_db()   # idempotent


def test_watermark_unsupported_state() -> None:
    made = dlp.create_ingest_token("endpoint", "ubuntu wm", host="UBU-WM")
    h = {"X-DLP-Token": made["token"], "X-Cakra-Host": "UBU-WM",
         "X-Cakra-Agent-Version": "2.12.0", "X-Cakra-Watermark": "unsupported",
         "X-Cakra-Watermark-Detail": "Wayland: GNOME tidak mengizinkan lapisan di atas semua "
                                     "jendela; masuk dengan sesi Ubuntu on Xorg"}
    assert client.get("/api/dlp/agent/config", headers=h).status_code == 200
    st = {s["host"]: s for s in dlp_watermark.status("default")}["UBU-WM"]
    assert st["state"] == "unsupported" and "Wayland" in st["detail"], st
    js = (JS / "pengaturan-watermark.js").read_text(encoding="utf-8")
    assert "unsupported:s=>" in js and "tidak didukung" in js
    assert "s.state!=='unsupported'" in js       # not counted as "belum sesuai"


def test_pc_lists_show_desktop_note() -> None:
    for name in ("index.js", "pengaturan.js", "pengaturan-usb.js"):
        assert "h.desktop_note" in (JS / name).read_text(encoding="utf-8"), name
    assert "pages/index.js?v=6" in (UI / "index.html").read_text(encoding="utf-8")
    page = (UI / "pengaturan.html").read_text(encoding="utf-8")
    for needle in ("pages/pengaturan.js?v=8", "pages/pengaturan-usb.js?v=3",
                   "pages/pengaturan-watermark.js?v=2"):
        assert needle in page, needle


# ── Remote Assist ────────────────────────────────────────────────────────────
def test_clean_screen() -> None:
    assert remote_assist.clean_screen("") == ""
    assert remote_assist.clean_screen("ok") == ""
    assert remote_assist.clean_screen("unavailable:wayland") == "wayland"
    assert remote_assist.clean_screen("UNAVAILABLE:no-tk") == "no-tk"
    assert remote_assist.clean_screen("unavailable:<b>x</b>") == "error"
    assert remote_assist.clean_screen("unavailable") == "error"


def _ws(token, headers):
    from starlette.testclient import TestClient as TC
    from server.core.tests.test_remote_assist_ws import _ws as ws
    return ws(TC(webapp.app), "/ws/dlp/remote/agent",
              headers={"Authorization": "Bearer " + token, **headers})


def _until(ws, *types):
    for _ in range(20):
        m = ws.receive_json()
        if m["type"] in types:
            return m
    raise AssertionError(types)


def _agent(agent_id):
    return [a for a in remote_assist.list_agents() if a["agent_id"] == agent_id][0]


def test_linux_agent_without_screen_is_marked() -> None:
    tok = remote_assist.provision_agent("ubu-wl", "UBU-WL", "tester")["token"]
    with _ws(tok, {"User-Agent": "CakraDlpRemote/2.12.0",
                   "X-Cakra-Remote-Screen": "unavailable:wayland"}) as ws:
        _until(ws, "hello")
        a = _agent("ubu-wl")
        assert a["online"] and a["outdated_version"] == "", a
        assert a["agent_version"] == "2.12.0"
        assert "Wayland" in a["screen_unavailable"] and "Xorg" in a["screen_unavailable"], a
    tok = remote_assist.provision_agent("ubu-x11", "UBU-X11", "tester")["token"]
    with _ws(tok, {"User-Agent": "CakraDlpRemote/2.12.0", "X-Cakra-Remote-Screen": "ok"}) as ws:
        _until(ws, "hello")
        assert _agent("ubu-x11")["screen_unavailable"] == ""
    tok = remote_assist.provision_agent("win-87", "WIN-87", "tester")["token"]
    with _ws(tok, {"User-Agent": "CakraDlpRemote/2.12.0"}) as ws:   # Windows: no header
        _until(ws, "hello")
        assert _agent("win-87")["screen_unavailable"] == ""
    tok = remote_assist.provision_agent("ubu-tk", "UBU-TK", "tester")["token"]
    with _ws(tok, {"User-Agent": "CakraDlpRemote/2.12.0",
                   "X-Cakra-Remote-Screen": "unavailable:no-tk"}) as ws:
        _until(ws, "hello")
        assert "python3-tk" in _agent("ubu-tk")["screen_unavailable"]


def test_remote_page_disables_request() -> None:
    js = (JS / "remote.js").read_text(encoding="utf-8")
    assert "a.screen_unavailable" in js and "Layar PC ini tidak bisa dilihat" in js
    assert "remote.js?v=4" in (UI / "remote.html").read_text(encoding="utf-8")


# ── packaging and guide ───────────────────────────────────────────────────────
def test_module_ships_in_both_packages() -> None:
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "bundle87", ROOT / "deploy" / "build-python-agent-bundle.py")
    b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)
    assert "linux_desktop.py" in b.FILES and "linux_desktop.py" in b.LINUX_FILES
    req = (AGENT / "requirements.txt").read_text(encoding="utf-8")
    assert 'python-xlib>=0.33; sys_platform == "linux"' in req


def test_installer_session_units() -> None:
    src = (AGENT / "install-linux.sh").read_text(encoding="utf-8")
    for needle in ("--remote-token", "--no-session", "--install-optional",
                   "systemctl --global enable", "cakra-dlp-clipboard.service",
                   "cakra-dlp-watermark.service", "cakra-dlp-remote.service",
                   "WantedBy=graphical-session.target", "python3-tk",
                   # CAKRA-85 sandbox of the root service is unchanged
                   "ProtectSystem=strict", "NoNewPrivileges=yes", "CapabilityBoundingSet="):
        assert needle in src, needle


def test_guide_explains_linux_desktop() -> None:
    text = (UI / "panduan.html").read_text(encoding="utf-8")
    for needle in ("Ubuntu on Xorg", "Wayland", "cakra-dlp-clipboard", "python3-tk",
                   "tidak didukung"):
        assert needle in text, needle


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
    sys.exit(main())
