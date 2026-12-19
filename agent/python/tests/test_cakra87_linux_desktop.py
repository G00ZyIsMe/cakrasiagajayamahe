"""CAKRA-87: Linux agent phase 2 (Ubuntu desktop session).

Unit tests use fakes (no desktop needed). The Live* classes start their own Xvfb
and really exercise the X11 clipboard (read, files, INCR, clear), the foreground
window, the watermark overlay (ARGB and no-compositor shape mode, click-through)
and the Remote Assist snapshot. They skip when Xvfb or python-xlib is missing.
Nothing here installs anything or touches the host's systemd."""
import io
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
if AGENT not in sys.path:
    sys.path.insert(0, AGENT)

import chat_guard  # noqa: E402
import cakra_watermark as cw  # noqa: E402
import endpoint_vectors as ev  # noqa: E402
import linux_desktop as ld  # noqa: E402
import user_notice  # noqa: E402

LINUX = sys.platform.startswith("linux")
try:
    import Xlib.display  # noqa: F401
    HAS_XLIB = True
except Exception:  # noqa: BLE001
    HAS_XLIB = False
XVFB = shutil.which("Xvfb")


def _read(path, encoding="utf-8"):
    with open(path, encoding=encoding) as f:
        return f.read()


# ============================================================================ session
class SessionTests(unittest.TestCase):
    def test_x11(self):
        info = ld.session_info({"XDG_SESSION_TYPE": "x11", "DISPLAY": ":0"}, loginctl=False)
        self.assertEqual(info["type"], "x11")
        self.assertFalse(info["xwayland"])

    def test_gnome_wayland_with_xwayland(self):
        env = {"XDG_SESSION_TYPE": "wayland", "WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":0",
               "XDG_CURRENT_DESKTOP": "ubuntu:GNOME"}
        info = ld.session_info(env, loginctl=False)
        self.assertEqual(info["type"], "wayland")
        self.assertTrue(info["xwayland"])

    def test_type_from_loginctl_when_unit_lacks_env(self):
        info = ld.session_info({"WAYLAND_DISPLAY": "wayland-0"}, loginctl=lambda: "wayland")
        self.assertEqual(info["type"], "wayland")
        info = ld.session_info({"DISPLAY": ":1"}, loginctl=lambda: "x11")
        self.assertEqual(info["type"], "x11")
        self.assertEqual(ld.session_info({}, loginctl=lambda: "tty")["type"], "tty")
        self.assertEqual(ld.session_info({}, loginctl=lambda: "")["type"], "none")

    def test_loginctl_type(self):
        calls = []

        def run(cmd, timeout=5):
            calls.append(cmd)
            if "show-user" in cmd:
                return 0, b"2\n", b""
            return 0, b"wayland\n", b""
        self.assertEqual(ld._loginctl_type(runner=run, user="budi"), "wayland")
        self.assertIn("2", calls[1])

    def test_xauthority_from_gdm(self):
        env = {"DISPLAY": ":0"}
        ld.ensure_x_env(env, exists=lambda p: p == "/run/user/1000/gdm/Xauthority", uid=1000)
        self.assertEqual(env["XAUTHORITY"], "/run/user/1000/gdm/Xauthority")
        env = {"DISPLAY": ":0", "XAUTHORITY": "/x"}
        ld.ensure_x_env(env, exists=lambda p: True, uid=1000)
        self.assertEqual(env["XAUTHORITY"], "/x")

    def test_capabilities_and_header(self):
        x11 = ld.capabilities({"type": "x11", "display": ":0"}, clip_kind="x11", tk=True)
        self.assertEqual(ld.desktop_header(x11),
                         "session=x11 clipboard=x11 chatapp=ok watermark=ok remote=ok")
        wl = ld.capabilities({"type": "wayland", "display": ":0"}, clip_kind="xwayland",
                             tk=True)
        self.assertEqual(ld.desktop_header(wl), "session=wayland clipboard=xwayland "
                         "chatapp=partial watermark=no remote=no")
        self.assertEqual(ld.capabilities({"type": "x11", "display": ":0"}, tk=False)["remote"],
                         "no-tk")
        self.assertEqual(ld.capabilities({"type": "wayland", "display": ":0"},
                                         xwayland_watermark=True)["watermark"], "xwayland")
        self.assertEqual(ld.capabilities({"type": "none"})["clipboard"], "none")

    def test_remote_screen(self):
        self.assertEqual(ld.remote_screen({"type": "x11"}, tk=True), "ok")
        self.assertEqual(ld.remote_screen({"type": "x11"}, tk=False), "unavailable:no-tk")
        self.assertEqual(ld.remote_screen({"type": "wayland"}, tk=True), "unavailable:wayland")
        self.assertEqual(ld.remote_screen({"type": "none"}, tk=True), "unavailable:no-display")


# ========================================================================== clipboard
class FakeRunner:
    def __init__(self):
        self.text = b""
        self.uris = b""
        self.calls = []

    def __call__(self, cmd, timeout=5):
        self.calls.append(cmd)
        if cmd[:1] == ["xclip"] and "-i" in cmd:
            self.text, self.uris = b"", b""
            return 0, b"", b""
        if "text/uri-list" in cmd:
            return (0, self.uris, b"") if self.uris else (1, b"", b"no target")
        if cmd[:1] == ["xclip"]:
            return (0, self.text, b"") if self.text else (1, b"", b"no target")
        return 1, b"", b""


class ClipboardTests(unittest.TestCase):
    def test_parse_uri_list(self):
        raw = b"copy\nfile:///home/budi/Dok%20Rahasia.docx\r\n# c\nhttps://x/y\nfile://localhost/tmp/a.pdf\n"
        self.assertEqual(ld.parse_uri_list(raw), ["/home/budi/Dok Rahasia.docx", "/tmp/a.pdf"])
        self.assertEqual(ld.parse_uri_list("file://other-host/x"), [])

    def test_decode_text(self):
        self.assertEqual(ld.decode_text("STRING", b"caf\xe9"), "caf\xe9")
        self.assertEqual(ld.decode_text("UTF8_STRING", "é".encode()), "é")
        self.assertIsNone(ld.decode_text("UTF8_STRING", None))

    def test_cli_backend(self):
        fake = FakeRunner()
        cb = ld.CliClipboard("xclip", runner=fake)
        self.assertEqual(cb.get_text(), ("", ""))
        s0 = cb.sequence()
        fake.text = "NIK 3171234567890001".encode()
        fake.uris = b"file:///home/b/x.docx\n"
        cb._cache = (0.0, None)
        self.assertNotEqual(cb.sequence(), s0)
        self.assertEqual(cb.get_text()[0], "NIK 3171234567890001")
        self.assertEqual(cb.get_files(), ["/home/b/x.docx"])
        self.assertTrue(cb.clear())
        self.assertIn(["xclip", "-selection", "clipboard", "-i", "/dev/null"], fake.calls)
        self.assertEqual(cb.get_text(), ("", ""))

    def test_cli_timeout_means_busy(self):
        def slow(cmd, timeout=5):
            raise subprocess.TimeoutExpired(cmd, timeout)
        cb = ld.CliClipboard("xsel", runner=slow)
        self.assertIsNone(cb.get_text())
        self.assertEqual(cb.get_files(), [])     # xsel has no uri-list

    def test_pick_backend(self):
        class Watch:
            def __init__(self, ok):
                self.ok = ok

            def start(self):
                return self.ok

            def alive(self):
                return self.ok
            seq = 3
        tools = {"wl-paste", "wl-copy", "xclip"}
        which = lambda t: "/usr/bin/" + t if t in tools else ""   # noqa: E731
        wl = {"type": "wayland", "display": ":0"}
        cb = ld.make_clipboard(wl, xlib_ok=False, which_fn=which, wl_watch=Watch(True))
        self.assertEqual((type(cb).__name__, cb.kind, cb.sequence()), ("CliClipboard", "wayland", 3))
        # GNOME: wl-paste --watch refused -> X11 bridge (xclip here, no python-xlib)
        cb = ld.make_clipboard(wl, xlib_ok=False, which_fn=which, wl_watch=Watch(False))
        self.assertEqual((cb.tool, cb.kind), ("xclip", "cli"))
        # Wayland without XWayland and without data-control: nothing
        self.assertIsNone(ld.make_clipboard({"type": "wayland", "display": ""}, xlib_ok=False,
                                            which_fn=which, wl_watch=Watch(False)))
        self.assertIsNone(ld.make_clipboard({"type": "tty", "display": ""}, which_fn=which))


class FakeLinuxClip:
    kind = "x11"

    def __init__(self, text="", target="UTF8_STRING", files=()):
        self.text, self.target, self.files = text, target, list(files)
        self.seq = 1
        self.cleared = False

    def get_text(self):
        return (self.text, self.target)

    def get_files(self):
        return list(self.files)

    def clear(self):
        self.cleared = True
        self.text, self.files = "", []
        self.seq += 1
        return True

    def sequence(self):
        return self.seq


class ScannerLinuxTests(unittest.TestCase):
    def test_scanner_uses_linux_backend(self):
        fake = FakeLinuxClip("NIK 3171234567890001", files=["/home/b/a.docx"])
        with mock.patch.object(ev, "_linux_clip", lambda: fake):
            sc = ev.ClipboardScanner()
            sc.only_changes = True
            self.assertTrue(sc.available())
            cands = sc.candidates()
            self.assertEqual([c["path"] for c in cands], ["clipboard://text", "/home/b/a.docx"])
            self.assertEqual(cands[0]["dest_type"], "clipboard")
            self.assertEqual(sc.candidates(), [])          # same sequence: not again
            self.assertTrue(sc.clear())
            self.assertTrue(fake.cleared)
            self.assertEqual(sc.candidates(), [])          # changed, but now empty
            self.assertEqual(sc.context()["sequence"], 2)

    def test_html_only_is_stripped(self):
        fake = FakeLinuxClip("<html><b>NIK</b> 3171234567890001</html>", target="text/html")
        with mock.patch.object(ev, "_linux_clip", lambda: fake):
            self.assertEqual(ev.ClipboardScanner().get_text(), "NIK 3171234567890001")

    def test_busy_clipboard_retried(self):
        fake = FakeLinuxClip()
        fake.get_text = lambda: None
        with mock.patch.object(ev, "_linux_clip", lambda: fake):
            sc = ev.ClipboardScanner()
            sc.only_changes = True
            self.assertEqual(sc.candidates(), [])
            self.assertIsNone(sc._last_seq)                # next round reads again

    def test_no_linux_backend_keeps_old_path(self):
        with mock.patch.object(ev, "_linux_clip", lambda: None), \
                mock.patch.object(ev, "HAS_PYPERCLIP", False), \
                mock.patch.object(ev, "HAS_WIN32_CLIP", False):
            sc = ev.ClipboardScanner()
            self.assertFalse(sc.available())
            self.assertIsNone(sc.get_text())


# ========================================================================== chat apps
class ChatLinuxTests(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(chat_guard, "CURRENT_OS", "linux")
        p.start()
        self.addCleanup(p.stop)

    def test_app_names_follow_panel_list(self):
        sc = chat_guard.ChatAppScanner(cfg=None)          # default: WhatsApp + Zoom
        self.assertTrue(sc.available())
        self.assertEqual(sc.app_of("zoom"), "Zoom")
        self.assertEqual(sc.app_of("whatsapp-for-linux"), "WhatsApp Desktop")
        self.assertEqual(sc.app_of("zapzap"), "WhatsApp Desktop")
        self.assertEqual(sc.app_of("telegram-desktop"), "")   # not in the panel list
        self.assertEqual(sc.app_of("firefox"), "")
        sc = chat_guard.ChatAppScanner(cfg={"action": "block",
                                            "processes": ["Zoom.exe", "Telegram.exe", "zapzap"]})
        self.assertEqual(sc.app_of("telegram-desktop"), "Telegram")
        self.assertEqual(sc.app_of("whatsapp-for-linux"), "")
        self.assertEqual(sc.app_of("zapzap"), "zapzap")

    def test_identity_from_cmdline_and_wm_class(self):
        proc = types.SimpleNamespace(name=lambda: "python3",
                                     cmdline=lambda: ["/usr/bin/python3", "/usr/bin/zapzap"])
        with mock.patch.object(chat_guard, "HAS_PSUTIL", True):
            self.assertEqual(chat_guard.linux_identity(10, (), proc=proc), "zapzap")
        self.assertEqual(chat_guard.linux_identity(None, ("telegram-desktop", "TelegramDesktop")),
                         "telegram-desktop")
        self.assertEqual(chat_guard.linux_identity(None, ("Navigator", "firefox")), "navigator")

    def test_foreground_from_linux_desktop(self):
        fake = types.SimpleNamespace(foreground=lambda: (None, ["zoom", "zoom"]))
        with mock.patch.dict(sys.modules, {"linux_desktop": fake}):
            self.assertEqual(chat_guard.foreground_process(), (None, "zoom"))
        fake = types.SimpleNamespace(foreground=lambda: (None, []))   # Wayland window
        with mock.patch.dict(sys.modules, {"linux_desktop": fake}):
            self.assertEqual(chat_guard.foreground_process(), (None, ""))

    def test_clipboard_into_zoom(self):
        clip = FakeLinuxClip("NIK 3171234567890001")
        clip.get_text = lambda: "NIK 3171234567890001"     # ClipboardScanner API
        sc = chat_guard.ChatAppScanner(clipboard=clip, cfg={"action": "block"},
                                       foreground=lambda: (42, "zoom"), processes=lambda: [])
        self.assertTrue(sc.pending())
        cands = sc.clipboard_candidates()
        self.assertEqual(cands[0]["destination"], "Zoom")
        self.assertEqual(cands[0]["chat_source"], "clipboard")
        self.assertFalse(sc.clipboard_due())

    def test_cache_folders_and_internal_dirs(self):
        home = tempfile.mkdtemp(prefix="c87h-")
        self.addCleanup(shutil.rmtree, home, True)
        tg = os.path.join(home, "Downloads", "Telegram Desktop")
        os.makedirs(tg)
        cfgdir = os.path.join(home, ".config", "zoom")
        os.makedirs(cfgdir)
        with open(os.path.join(tg, "gaji.xlsx"), "w") as f:
            f.write("x")
        inner = os.path.join(cfgdir, "cache.docx")
        with open(inner, "w") as f:
            f.write("x")
        user_doc = os.path.join(home, "Dokumen", "kontrak.docx")
        os.makedirs(os.path.dirname(user_doc))
        with open(user_doc, "w") as f:
            f.write("x")
        self.assertIn("Telegram", chat_guard.default_cache_folders())
        with mock.patch.dict(os.environ, {"HOME": home}):
            sc = chat_guard.ChatAppScanner(
                cfg={"processes": ["Zoom.exe", "Telegram.exe"]}, exts=[".docx", ".xlsx"],
                processes=lambda: [(7, "zoom")], foreground=lambda: (None, ""),
                cache_folders=chat_guard.LINUX_CACHE_FOLDERS)
            sc._open_files = lambda pid: [inner, user_doc]
            out = sc.file_candidates(force=True)
        got = {(c["chat_source"], os.path.basename(c["path"])) for c in out}
        self.assertIn(("open", "kontrak.docx"), got)
        self.assertIn(("cache", "gaji.xlsx"), got)
        self.assertNotIn(("open", "cache.docx"), got)     # ~/.config: app internal

    def test_processes_only_own_user(self):
        me = os.getuid()
        procs = [types.SimpleNamespace(info={"pid": 1, "name": "zoom",
                                             "uids": types.SimpleNamespace(real=me)}),
                 types.SimpleNamespace(info={"pid": 2, "name": "zoom",
                                             "uids": types.SimpleNamespace(real=me + 1)})]
        fake_psutil = types.SimpleNamespace(process_iter=lambda attrs: iter(procs))
        with mock.patch.object(chat_guard, "psutil", fake_psutil), \
                mock.patch.object(chat_guard, "HAS_PSUTIL", True):
            sc = chat_guard.ChatAppScanner(cfg=None)
            self.assertEqual(sc._processes(), [(1, "zoom")])


# ========================================================================== watermark
def _wm_plan(**over):
    wm = {"enabled": True, "scope": "all", "template": "{nama} {pc} {jam}", "opacity": 40,
          "font_size": 20, "angle": 30, "density": 3}
    wm.update(over)
    return cw.plan(wm, "PC-UJI", {"user": "budi", "display": "Budi Santoso"})


class WatermarkLinuxTests(unittest.TestCase):
    def test_wayland_reports_unsupported(self):
        ov = ld.XOverlay(print, cw.layout, cw.font_px, cw.alpha,
                         info={"type": "wayland", "display": ":0"})
        ov.set_plan({"show": False, "reason": "watermark dimatikan di panel"})
        self.assertEqual(ov.status()["state"], "off")
        ov.set_plan(_wm_plan())
        st = ov.status()
        self.assertEqual(st["state"], "unsupported")
        self.assertIn("Wayland", st["detail"])
        t0 = time.time()
        ov.run(stop_after=0.2)       # draws nothing, returns
        self.assertLess(time.time() - t0, 3)

    def test_xwayland_opt_in_and_no_display(self):
        ov = ld.XOverlay(print, cw.layout, cw.font_px, cw.alpha,
                         info={"type": "wayland", "display": ":0"}, allow_xwayland=True)
        self.assertEqual(ov.unsupported, "" if HAS_XLIB else "python-xlib belum terpasang")
        ov = ld.XOverlay(print, cw.layout, cw.font_px, cw.alpha, info={"type": "none"})
        ov.set_plan(_wm_plan())
        self.assertEqual(ov.status()["state"], "unsupported")

    def test_render_mask_and_pixels(self):
        mask, n = ld.render_mask(400, 300, "Budi PC-UJI 08:05", 20, 30, 3, cw.layout)
        self.assertEqual(mask.size, (400, 300))
        self.assertGreater(n, 2)
        self.assertGreater(mask.getbbox()[2], 0)
        data = ld.argb_bytes(mask, cw.alpha(40))
        self.assertEqual(len(data), 400 * 300 * 4)
        b, g, r, a = max((data[i:i + 4] for i in range(0, len(data), 4)), key=lambda p: p[3])
        self.assertEqual(a, cw.alpha(40))
        self.assertEqual(b, (a * ld.GRAY + 127) // 255)   # premultiplied gray
        bits, stride = ld.bitmap_rows(mask, pad_bits=32)
        self.assertEqual(stride % 4, 0)
        self.assertEqual(len(bits), stride * 300)

    def test_guard_runs_on_linux(self):
        g = cw.OverlayGuard(grace=0, users_fn=lambda: set())
        with mock.patch.object(cw, "_OVERLAY_OS", True):
            res = g.check({"enabled": True, "scope": "all"}, "PC", "budi", now=10)
        self.assertEqual(res["state"], "missing")
        self.assertTrue(res["report"])
        with mock.patch.object(cw, "_OVERLAY_OS", True):
            res = cw.OverlayGuard(users_fn=lambda: {"budi"}).check(
                {"enabled": True, "scope": "all"}, "PC", "budi")
        self.assertEqual(res["state"], "running")
        self.assertEqual(cw._OVERLAY_OS, sys.platform == "win32" or LINUX)

    @unittest.skipUnless(LINUX, "flock")
    def test_single_instance_per_user(self):
        d = tempfile.mkdtemp(prefix="c87w-")
        self.addCleanup(shutil.rmtree, d, True)
        old = cw._LINUX_LOCK
        try:
            self.assertTrue(cw._linux_single_instance(d))
            fh = open(os.path.join(d, ".watermark.lock"), "w")
            import fcntl
            with self.assertRaises(OSError):
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fh.close()
        finally:
            if cw._LINUX_LOCK is not None and cw._LINUX_LOCK is not old:
                cw._LINUX_LOCK.close()
            cw._LINUX_LOCK = old

    def test_main_without_session_logs_and_exits(self):
        d = tempfile.mkdtemp(prefix="c87m-")
        self.addCleanup(shutil.rmtree, d, True)
        cfgp = os.path.join(d, "c.json")
        with open(cfgp, "w") as f:
            json.dump({"agent_state_dir": "state"}, f)
        out = io.StringIO()
        fake = types.SimpleNamespace(ensure_x_env=lambda: None,
                                     session_info=lambda: {"type": "none"})
        with mock.patch.dict(sys.modules, {"linux_desktop": fake}), \
                mock.patch.object(cw.sys, "platform", "linux"), \
                mock.patch("sys.stdout", out):
            rc = cw.main(["--config", cfgp, "--preview", "{nama} {pc}"])
        self.assertEqual(rc, 0)
        self.assertIn("tidak ada sesi grafis", out.getvalue())
        self.assertIn('"show": true', out.getvalue())

    def test_state_unsupported_goes_to_panel(self):
        src = types.SimpleNamespace(store=types.SimpleNamespace(headers=lambda: {}),
                                    shipper=None)
        sent = {}

        class Ship:
            def fetch_agent_config(self, headers):
                sent.update(headers)
                return None
        src.shipper = Ship()
        cw.PolicySource.pull(src, {"state": "unsupported", "detail": "Wayland: GNOME ..."})
        self.assertEqual(sent["X-Cakra-Watermark"], "unsupported")


# ============================================================================= remote
class FakeWs:
    def __init__(self):
        self.sent = []

    def settimeout(self, t):
        pass

    def send(self, data):
        self.sent.append(json.loads(data))


class RemoteLinuxTests(unittest.TestCase):
    def _agent(self, screen):
        import consent_ui
        import remote_agent
        d = tempfile.mkdtemp(prefix="c87r-")
        self.addCleanup(shutil.rmtree, d, True)
        cfg = {"panel_url": "https://panel.example", "remote_token": "t" * 32,
               "_base_dir": d, "agent_state_dir": "state"}
        with mock.patch.object(remote_agent, "linux_screen", lambda: screen), \
                mock.patch.object(remote_agent.sys, "platform", "linux"):
            agent = remote_agent.RemoteAgent(cfg, consent_ui.NoUi("uji"))
            headers = agent._headers()
        return remote_agent, agent, headers

    def test_headers_and_version(self):
        ra, agent, headers = self._agent("ok")
        self.assertIn("X-Cakra-Remote-Screen: ok", headers)
        ua = [h for h in headers if h.startswith("User-Agent: ")][0]
        self.assertEqual(ua, "User-Agent: CakraDlpRemote/%s" % ra.VERSION)
        parts = tuple(int(x) for x in ra.VERSION.split("."))
        self.assertGreaterEqual(parts, (2, 3, 0))          # server minimum for remote

    def test_wayland_declines_before_any_ui(self):
        ra, agent, headers = self._agent("unavailable:wayland")
        self.assertIn("X-Cakra-Remote-Screen: unavailable:wayland", headers)
        shown = []
        agent.ui = types.SimpleNamespace(ask=lambda *a: shown.append(a),
                                         show=lambda *a: shown.append(a))
        ws = FakeWs()
        agent._request(ws, {"type": "consent_request", "session_id": "s1", "mode": "direct"})
        self.assertEqual(shown, [])
        self.assertEqual(ws.sent[-1]["decision"], "deny")
        self.assertIn("s1", agent.declined)
        self.assertIn("Wayland", ra.linux_screen_reason("unavailable:wayland"))
        self.assertIn("python3-tk", ra.linux_screen_reason("unavailable:no-tk"))

    def test_windows_sends_no_screen_header(self):
        import consent_ui
        import remote_agent
        d = tempfile.mkdtemp(prefix="c87r-")
        self.addCleanup(shutil.rmtree, d, True)
        with mock.patch.object(remote_agent.sys, "platform", "win32"):
            agent = remote_agent.RemoteAgent({"panel_url": "https://p", "remote_token": "x",
                                              "_base_dir": d}, consent_ui.NoUi("uji"))
            self.assertEqual(agent.screen, "ok")
            self.assertFalse([h for h in agent._headers() if "Remote-Screen" in h])


# ==================================================================== agent plumbing
class PlumbingTests(unittest.TestCase):
    def test_desktop_header_from_clipboard_loop(self):
        import dlp_agent
        fake = types.SimpleNamespace(
            session_info=lambda: {"type": "wayland", "display": ":0"},
            clipboard_kind=lambda: "xwayland",
            capabilities=ld.capabilities, desktop_header=ld.desktop_header)
        with mock.patch.dict(sys.modules, {"linux_desktop": fake}), \
                mock.patch.object(ld, "have_tk", lambda: True):
            h = dlp_agent._linux_desktop_headers({})
        self.assertEqual(h["X-Cakra-Desktop"], "session=wayland clipboard=xwayland "
                         "chatapp=partial watermark=no remote=no")

    def test_pull_headers_only_in_session_loop(self):
        import dlp_agent
        agent = dlp_agent.DLPAgent.__new__(dlp_agent.DLPAgent)
        agent.policy_store = types.SimpleNamespace(headers=lambda: {"X-Cakra-Policy-Version": "3"})
        agent.usb_policy = None
        agent.malware = None
        agent.config = {}
        with mock.patch.object(dlp_agent, "_linux_desktop_headers",
                               lambda cfg: {"X-Cakra-Desktop": "session=x11"}), \
                mock.patch.object(dlp_agent.sys, "platform", "linux"):
            self.assertNotIn("X-Cakra-Desktop", agent._config_pull_headers())
            agent.desktop_session = True
            self.assertEqual(agent._config_pull_headers()["X-Cakra-Desktop"], "session=x11")

    def test_popup_uses_notify_send_on_linux(self):
        got = []
        fake = types.SimpleNamespace(notify_user=lambda t, x, user="": got.append((t, user))
                                     or True)
        with mock.patch.dict(sys.modules, {"cakra_platform": fake}), \
                mock.patch.object(user_notice.sys, "platform", "linux"):
            self.assertTrue(user_notice._default_sender("Judul", "Isi", 10))
        self.assertEqual(got[0][0], "Judul")
        self.assertTrue(got[0][1])

    def test_prepare_user_config(self):
        d = tempfile.mkdtemp(prefix="c87c-")
        self.addCleanup(shutil.rmtree, d, True)
        shared = os.path.join(d, "user-config.json")
        with open(shared, "w") as f:
            json.dump({"panel_url": "https://p", "dlp_token": "x", "agent_state_dir": "state",
                       "actions_config": {"quarantine_dir": "/var/lib/cakra-dlp/q"},
                       "visibility": {"enabled": True}}, f)
        home = os.path.join(d, "home")
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": ""}):
            out = ld.prepare_user_config(shared, home=home)
        cfg = json.loads(_read(out))
        self.assertEqual(out, os.path.join(home, ".config", "cakra-dlp", "config-user.json"))
        self.assertTrue(cfg["agent_state_dir"].startswith(os.path.join(home, ".local", "state")))
        self.assertTrue(cfg["actions_config"]["quarantine_dir"].startswith(home))
        self.assertFalse(cfg["visibility"]["enabled"])
        self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)

    def test_new_module_shipped_and_tracked(self):
        integ = _read(os.path.join(AGENT, "cakra_integrity.py"))
        ps = _read(os.path.join(AGENT, "Install-PythonAgent.ps1"), "utf-8-sig")
        req = _read(os.path.join(AGENT, "requirements.txt"))
        self.assertIn('"linux_desktop.py"', integ)
        self.assertEqual(ps.count('"linux_desktop.py"'), 2)
        self.assertIn('python-xlib>=0.33; sys_platform == "linux"', req)


# ========================================================================== installer
@unittest.skipUnless(LINUX and shutil.which("bash"), "bash")
class InstallerSessionTests(unittest.TestCase):
    def _install(self, *extra, env_extra=None):
        tmp = tempfile.mkdtemp(prefix="c87-inst-")
        self.addCleanup(shutil.rmtree, tmp, True)
        env = dict(os.environ, CAKRA_DLP_TOKEN="dummytoken0123456789")
        env.update(env_extra or {})
        p = subprocess.run(["bash", os.path.join(AGENT, "install-linux.sh"), "--prefix", tmp,
                            "--panel-url", "https://panel.example", "--skip-deps",
                            "--skip-panel-check", "--no-venv", "--python", sys.executable]
                           + list(extra), capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return tmp, p

    def test_user_units_and_shared_config(self):
        tmp, p = self._install(env_extra={"CAKRA_REMOTE_TOKEN": "remotetoken0123456789abc"})
        udir = os.path.join(tmp, "etc/systemd/user")
        units = sorted(os.listdir(udir))
        self.assertEqual(units, ["cakra-dlp-clipboard.service", "cakra-dlp-remote.service",
                                 "cakra-dlp-watermark.service"])
        clip = _read(os.path.join(udir, "cakra-dlp-clipboard.service"))
        for needle in ("WantedBy=graphical-session.target", "PartOf=graphical-session.target",
                       "ConditionUser=!@system", "--clipboard-watch", "NoNewPrivileges=yes",
                       "%h/.config/cakra-dlp/config-user.json",
                       "linux_desktop.py --prepare-config %s/etc/cakra-dlp/user-config.json"
                       % tmp):
            self.assertIn(needle, clip)
        self.assertNotIn("User=root", clip)
        self.assertIn("cakra_watermark.py", _read(os.path.join(udir,
                                                              "cakra-dlp-watermark.service")))
        shared = os.path.join(tmp, "etc/cakra-dlp/user-config.json")
        self.assertEqual(os.stat(shared).st_mode & 0o777, 0o644)
        self.assertEqual(os.stat(os.path.join(tmp, "etc/cakra-dlp/dlp_config.json")).st_mode
                         & 0o777, 0o600)
        ucfg = json.loads(_read(shared))
        self.assertEqual(ucfg["remote_token"], "remotetoken0123456789abc")
        self.assertNotIn("quarantine_dir", ucfg["actions_config"])
        auto = _read(os.path.join(tmp, "etc/xdg/autostart/cakra-dlp-session.desktop"))
        self.assertIn("cakra-dlp-remote.service", auto)
        # the root service keeps its CAKRA-85 sandbox
        root = _read(os.path.join(tmp, "etc/systemd/system/cakra-dlp.service"))
        for key in ("ProtectSystem=strict", "NoNewPrivileges=yes", "PrivateTmp=yes",
                    "CapabilityBoundingSet="):
            self.assertIn(key, root)
        self.assertNotIn("ReadWritePaths=" + tmp + "/var/lib/cakra-dlp -/etc/udev/rules.d -/run/user",
                         root)
        if shutil.which("systemd-analyze"):
            for u in units:
                v = subprocess.run(["systemd-analyze", "--user", "verify", "--man=no",
                                    os.path.join(udir, u)],
                                   capture_output=True, text=True, timeout=60)
                # %h needs a user manager; only real syntax errors count here
                self.assertNotIn("Unknown key", v.stdout + v.stderr)
                self.assertNotIn("Invalid", v.stdout + v.stderr)

    def test_no_remote_unit_without_token_and_no_session(self):
        tmp, p = self._install()
        self.assertEqual(sorted(os.listdir(os.path.join(tmp, "etc/systemd/user"))),
                         ["cakra-dlp-clipboard.service", "cakra-dlp-watermark.service"])
        self.assertIn("Paket desktop opsional", p.stderr)
        tmp2, _p = self._install("--no-session")
        self.assertFalse(os.path.exists(os.path.join(tmp2, "etc/systemd/user",
                                                     "cakra-dlp-clipboard.service")))
        self.assertFalse(os.path.exists(os.path.join(tmp2, "etc/cakra-dlp/user-config.json")))

    def test_bad_remote_token(self):
        tmp = tempfile.mkdtemp(prefix="c87-inst-")
        self.addCleanup(shutil.rmtree, tmp, True)
        p = subprocess.run(["bash", os.path.join(AGENT, "install-linux.sh"), "--prefix", tmp,
                            "--panel-url", "https://p", "--token", "dummytoken0123456789",
                            "--skip-panel-check", "--no-venv", "--python", sys.executable,
                            "--remote-token", "bad token;rm"],
                           capture_output=True, text=True, timeout=60)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("--remote-token", p.stderr)


# ================================================================ live X11 (Xvfb)
class _Xvfb:
    proc = None
    display = ""

    @classmethod
    def start(cls):
        if cls.proc is not None:
            return cls.display
        for n in range(170, 200):
            if os.path.exists("/tmp/.X11-unix/X%d" % n) or os.path.exists("/tmp/.X%d-lock" % n):
                continue
            proc = subprocess.Popen(["Xvfb", ":%d" % n, "-screen", "0", "800x600x24",
                                     "-nolisten", "tcp", "-noreset"], stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
            for _ in range(50):
                if os.path.exists("/tmp/.X11-unix/X%d" % n):
                    cls.proc, cls.display = proc, ":%d" % n
                    time.sleep(0.2)
                    return cls.display
                if proc.poll() is not None:
                    break
                time.sleep(0.1)
            proc.kill()
        raise unittest.SkipTest("Xvfb tidak bisa dijalankan")

    @classmethod
    def stop(cls):
        if cls.proc is not None:
            cls.proc.terminate()
            cls.proc.wait(5)
            cls.proc = None


def tearDownModule():
    _Xvfb.stop()


class Owner:
    """A fake X11 app that copied something: owns CLIPBOARD and answers
    UTF8_STRING (INCR when large) and text/uri-list."""
    CHUNK = 60000

    def __init__(self, display, text, uris=None):
        from Xlib import X, display as xdisplay
        self.X = X
        self.d = xdisplay.Display(display)
        self.win = self.d.screen().root.create_window(0, 0, 1, 1, 0, X.CopyFromParent)
        self.text, self.uris, self.incr = text.encode("utf-8"), uris, {}
        self.a = {n: self.d.intern_atom(n) for n in ("CLIPBOARD", "UTF8_STRING",
                                                     "text/uri-list", "INCR")}
        self.stop = threading.Event()
        self.win.set_selection_owner(self.a["CLIPBOARD"], X.CurrentTime)
        self.d.flush()
        self.t = threading.Thread(target=self.loop, daemon=True)
        self.t.start()

    def loop(self):
        from Xlib.protocol import event
        X = self.X
        while not self.stop.is_set():
            while self.d.pending_events():
                e = self.d.next_event()
                if e.type == X.SelectionRequest:
                    prop = e.property
                    if e.target == self.a["UTF8_STRING"]:
                        if len(self.text) > self.CHUNK:
                            e.requestor.change_attributes(event_mask=X.PropertyChangeMask)
                            e.requestor.change_property(prop, self.a["INCR"], 32,
                                                        [len(self.text)])
                            self.incr[(e.requestor.id, prop)] = [e.requestor, 0]
                        else:
                            e.requestor.change_property(prop, self.a["UTF8_STRING"], 8,
                                                        self.text)
                    elif e.target == self.a["text/uri-list"] and self.uris:
                        e.requestor.change_property(prop, self.a["text/uri-list"], 8,
                                                    self.uris.encode())
                    else:
                        prop = X.NONE
                    e.requestor.send_event(event.SelectionNotify(
                        time=e.time, requestor=e.requestor, selection=e.selection,
                        target=e.target, property=prop), event_mask=0)
                    self.d.flush()
                elif e.type == X.PropertyNotify and e.state == X.PropertyDelete:
                    key = (e.window.id, e.atom)
                    if key in self.incr:
                        req, off = self.incr[key]
                        chunk = self.text[off:off + self.CHUNK]
                        req.change_property(e.atom, self.a["UTF8_STRING"], 8, chunk)
                        if chunk:
                            self.incr[key][1] = off + self.CHUNK
                        else:
                            del self.incr[key]
                        self.d.flush()
            select.select([self.d.fileno()], [], [], 0.05)

    def close(self):
        self.stop.set()
        self.t.join(2)
        self.d.close()


@unittest.skipUnless(LINUX and XVFB and HAS_XLIB, "Xvfb + python-xlib")
class LiveX11Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.display = _Xvfb.start()

    def _until(self, fn, timeout=3.0):
        end = time.time() + timeout
        while time.time() < end:
            v = fn()
            if v:
                return v
            time.sleep(0.05)
        return fn()

    def test_clipboard_read_files_clear(self):
        cb = ld.XlibClipboard(display_name=self.display).start()
        self.addCleanup(cb.stop)
        s0 = cb.sequence()
        owner = Owner(self.display, "NIK 3171234567890001 gaji",
                      uris="file:///home/budi/Dok%20A.docx\r\nfile:///tmp/b.pdf\r\n")
        self.addCleanup(owner.close)
        self.assertTrue(self._until(lambda: cb.sequence() != s0))
        self.assertEqual(cb.get_text(), ("NIK 3171234567890001 gaji", "UTF8_STRING"))
        self.assertEqual(cb.get_files(), ["/home/budi/Dok A.docx", "/tmp/b.pdf"])
        s1 = cb.sequence()
        self.assertTrue(cb.clear())
        self.assertTrue(self._until(lambda: cb.sequence() != s1))
        self.assertEqual(cb.get_text(), ("", ""))     # paste now gets nothing
        self.assertEqual(cb.get_files(), [])

    def test_large_clipboard_incr(self):
        cb = ld.XlibClipboard(display_name=self.display).start()
        self.addCleanup(cb.stop)
        owner = Owner(self.display, "ab" * 150000)
        self.addCleanup(owner.close)
        time.sleep(0.2)
        text, target = cb.get_text()
        self.assertEqual(len(text), 300000)

    def test_scanner_end_to_end(self):
        cb = ld.XlibClipboard(display_name=self.display).start()
        self.addCleanup(cb.stop)
        owner = Owner(self.display, "NIK 3171234567890001")
        self.addCleanup(owner.close)
        time.sleep(0.2)
        with mock.patch.object(ev, "_linux_clip", lambda: cb):
            sc = ev.ClipboardScanner()
            sc.only_changes = True
            self.assertEqual(sc.candidates()[0]["text"], "NIK 3171234567890001")
            self.assertTrue(sc.clear())
            time.sleep(0.3)
            self.assertEqual(sc.candidates(), [])

    def test_foreground_window(self):
        from Xlib import X, Xatom, display as xdisplay
        d = xdisplay.Display(self.display)
        self.addCleanup(d.close)
        root = d.screen().root
        w = root.create_window(0, 0, 10, 10, 0, X.CopyFromParent)
        w.set_wm_class("zoom", "zoom")
        w.change_property(d.intern_atom("_NET_WM_PID"), Xatom.CARDINAL, 32, [os.getpid()])
        root.change_property(d.intern_atom("_NET_ACTIVE_WINDOW"), Xatom.WINDOW, 32, [w.id])
        d.sync()
        fg = ld.XForeground(display_name=self.display)
        self.addCleanup(lambda: fg.d is not None and fg.d.close())
        pid, names = fg()
        self.assertEqual(pid, os.getpid())
        self.assertEqual(names, ["zoom", "zoom"])
        with mock.patch.object(chat_guard, "CURRENT_OS", "linux"):
            sc = chat_guard.ChatAppScanner(cfg=None)
            self.assertEqual(sc.app_of(chat_guard.linux_identity(pid, names)), "Zoom")
        root.change_property(d.intern_atom("_NET_ACTIVE_WINDOW"), Xatom.WINDOW, 32, [0])
        d.sync()
        self.assertEqual(fg(), (None, []))

    def _overlay(self, fake_compositor):
        from Xlib import X, display as xdisplay
        from Xlib.ext import shape
        d = xdisplay.Display(self.display)
        self.addCleanup(d.close)
        if fake_compositor:
            cm = d.screen().root.create_window(0, 0, 1, 1, 0, X.CopyFromParent)
            cm.set_selection_owner(d.intern_atom("_NET_WM_CM_S0"), X.CurrentTime)
            d.flush()
        logs = []
        ov = ld.XOverlay(logs.append, cw.layout, cw.font_px, cw.alpha,
                         info={"type": "x11", "display": self.display},
                         display_name=self.display)
        ov.set_plan(_wm_plan())
        t = threading.Thread(target=ov.run, kwargs={"stop_after": 4.5})
        t.start()
        self.addCleanup(t.join)
        self.assertTrue(self._until(lambda: ov.status()["state"] == "on"
                                    and any(i["key"] for i in ov.windows.values()), 4))
        # own connection: the overlay's X connection belongs to its thread
        win = d.create_resource_object("window", list(ov.windows.values())[0]["win"].id)
        self.assertEqual(len(win.shape_get_rectangles(shape.SK.Input).rectangles), 0)
        attrs = win.get_attributes()
        self.assertTrue(attrs.override_redirect)
        # what is on screen: gray text pixels, the rest untouched
        img = d.screen().root.get_image(0, 0, 800, 600, X.ZPixmap, 0xFFFFFFFF)
        data = img.data
        vals = {data[i] for i in range(0, len(data), 4 * 5)}
        if fake_compositor:
            self.assertEqual(ov.mode, "argb")
            self.assertIn((cw.alpha(40) * ld.GRAY + 127) // 255, vals)
        else:
            self.assertEqual(ov.mode, "shape")
            self.assertIn(ld.GRAY, vals)
            self.assertIn("tanpa-compositor", ov.status()["detail"])
            self.assertGreater(len(win.shape_get_rectangles(shape.SK.Bounding).rectangles), 10)
        # the window is hidden by someone else -> rebuilt
        old = win.id
        win.unmap()
        d.sync()
        self.assertTrue(self._until(lambda: ov.windows and list(ov.windows.values())[0]["win"].id
                                    != old, 4))
        # panel switches it off -> windows gone
        ov.set_plan({"show": False, "reason": "watermark dimatikan di panel"})
        self.assertTrue(self._until(lambda: not ov.windows, 4))
        self.assertEqual(ov.status()["state"], "off")
        return logs

    def test_overlay_without_compositor(self):
        self._overlay(False)

    def test_overlay_argb_with_compositor(self):
        self._overlay(True)

    def test_remote_snapshot(self):
        try:
            import mss  # noqa: F401
        except Exception:  # noqa: BLE001
            self.skipTest("mss")
        import remote_agent
        with mock.patch.dict(os.environ, {"DISPLAY": self.display}):
            jpg = remote_agent._capture_jpeg(60)
        from PIL import Image
        img = Image.open(io.BytesIO(jpg))
        self.assertEqual(img.size, (800, 600))

    def test_status_report_runs(self):
        with mock.patch.dict(os.environ, {"DISPLAY": self.display, "XDG_SESSION_TYPE": "x11"}), \
                mock.patch.dict(ld._CLIP, {"backend": None, "tried": False}), \
                mock.patch.dict(ld._FG, {"fn": None, "tried": False}):
            rep = ld.status_report()
            if ld._CLIP["backend"] is not None:
                ld._CLIP["backend"].stop()
            if ld._FG["fn"] is not None and ld._FG["fn"].d is not None:
                ld._FG["fn"].d.close()
        self.assertEqual(rep["session"]["type"], "x11")
        self.assertEqual(rep["capabilities"]["clipboard"], "x11")
        self.assertTrue(rep["header"].startswith("session=x11 clipboard=x11"))


if __name__ == "__main__":
    unittest.main()
