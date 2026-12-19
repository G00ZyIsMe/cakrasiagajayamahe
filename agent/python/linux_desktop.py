#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 DESKTOP LINUX: SESI PENGGUNA (CAKRA-87, fase 2 Linux)
==============================================================================

Semua yang butuh sesi grafis pengguna di Ubuntu 22.04 / 24.04 (GNOME, X11 dan
Wayland) ada di sini, supaya modul lain (endpoint_vectors, chat_guard,
cakra_watermark, remote_agent) cukup memanggil satu fungsi dan jalur Windows
tidak berubah. Dijalankan oleh unit systemd --user (lihat install-linux.sh),
bukan oleh service root.

  - session_info()      : x11 | wayland | tty | none, plus DISPLAY/WAYLAND_DISPLAY
  - capabilities()      : apa yang bisa di sesi ini (clipboard, aplikasi chat,
                          watermark, Remote Assist) -> header X-Cakra-Desktop
  - clipboard()         : backend clipboard terbaik:
        X11 / XWayland : python-xlib. Perubahan dari event XFixes (bukan polling
                         isi); isi dibaca lewat ConvertSelection; "kosongkan" =
                         agent menjadi pemilik CLIPBOARD dan menolak setiap
                         permintaan tempel (tempel menghasilkan kosong).
        Wayland        : wl-paste --watch bila compositor punya protokol
                         data-control (KDE, sway). GNOME tidak punya: GNOME
                         menjembatani clipboard Wayland ke XWayland, jadi backend
                         X11 lewat DISPLAY dipakai.
        cadangan       : xclip / xsel (X11), dibaca tiap putaran.
  - foreground()        : (pid, identitas) jendela aktif dari _NET_ACTIVE_WINDOW.
                          Di Wayland hanya aplikasi yang berjalan lewat XWayland
                          yang terlihat (aplikasi Wayland asli: tidak diketahui).
  - XOverlay            : watermark per monitor (override-redirect, tembus klik
                          lewat input shape kosong, ARGB bila ada compositor,
                          bounding shape bila tidak). Wayland: GNOME tidak
                          mengizinkan lapisan global tanpa extension -> status
                          "unsupported", tidak pura-pura "on".
  - prepare_user_config(): salin config bersama (/etc/cakra-dlp/user-config.json)
                          ke ~/.config/cakra-dlp/config-user.json dengan folder
                          state milik pengguna (ExecStartPre unit --user).

Semua fungsi menerima env/runner/display pengganti supaya bisa diuji tanpa
desktop. Tidak ada yang dipanggil di Windows.
==============================================================================
"""

import hashlib
import json
import os
import re
import select
import shutil
import subprocess
import sys
import threading
import time
from urllib.parse import unquote, urlsplit

IS_LINUX = sys.platform.startswith("linux")
MAX_CLIP_BYTES = 4 * 1024 * 1024
TEXT_TARGETS = ("UTF8_STRING", "text/plain;charset=utf-8", "STRING", "TEXT", "text/html")
FILE_TARGETS = ("x-special/gnome-copied-files", "text/uri-list")
SHARED_USER_CONFIG = "/etc/cakra-dlp/user-config.json"


# ==============================================================================
# Sesi
# ==============================================================================
def _run(cmd, timeout=5, input_bytes=None):
    proc = subprocess.run(cmd, input=input_bytes, capture_output=True, timeout=timeout)
    return proc.returncode, proc.stdout or b"", proc.stderr or b""


def _loginctl_type(runner=None, user=None):
    """Tipe sesi grafis pengguna ini dari loginctl (unit --user tidak selalu
    mewarisi XDG_SESSION_TYPE). '' bila tidak diketahui."""
    run = runner or _run
    try:
        user = user or os.environ.get("USER") or str(os.getuid())
        code, out, _e = run(["loginctl", "show-user", user, "-p", "Display", "--value"])
        sid = out.decode("utf-8", "replace").strip() if code == 0 else ""
        if not sid:
            return ""
        code, out, _e = run(["loginctl", "show-session", sid, "-p", "Type", "--value"])
        return out.decode("utf-8", "replace").strip().lower() if code == 0 else ""
    except Exception:  # noqa: BLE001
        return ""


def ensure_x_env(env=None, exists=os.path.exists, uid=None):
    """XAUTHORITY untuk GDM bila unit --user tidak mewarisinya (X11 Ubuntu:
    /run/user/<uid>/gdm/Xauthority). Mengubah env di tempat."""
    env = os.environ if env is None else env
    if env.get("DISPLAY") and not env.get("XAUTHORITY"):
        try:
            uid = os.getuid() if uid is None else uid
        except AttributeError:
            return env
        for cand in ("/run/user/%d/gdm/Xauthority" % uid,
                     os.path.expanduser("~/.Xauthority")):
            if exists(cand):
                env["XAUTHORITY"] = cand
                break
    return env


def session_info(env=None, loginctl=None):
    """{"type": x11|wayland|tty|none, "display", "wayland_display", "desktop",
    "xwayland": bool}. Wayland menang bila WAYLAND_DISPLAY ada dan sesi tidak
    menyebut dirinya x11."""
    env = os.environ if env is None else env
    st = str(env.get("XDG_SESSION_TYPE") or "").strip().lower()
    if not st and loginctl is not False:
        st = (loginctl or _loginctl_type)()
    disp = str(env.get("DISPLAY") or "")
    wl = str(env.get("WAYLAND_DISPLAY") or "")
    if st == "wayland" or (wl and st not in ("x11",)):
        typ = "wayland"
    elif st == "x11" or disp:
        typ = "x11" if disp else "none"
    elif st == "tty":
        typ = "tty"
    else:
        typ = "none"
    return {"type": typ, "display": disp, "wayland_display": wl,
            "desktop": str(env.get("XDG_CURRENT_DESKTOP") or "")[:40],
            "xwayland": typ == "wayland" and bool(disp)}


def have_xlib():
    try:
        import Xlib.display  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


def have_tk():
    try:
        import tkinter  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


def which(name):
    return shutil.which(name) or ""


def capabilities(info=None, clip_kind=None, tk=None, xwayland_watermark=False):
    """Apa yang bisa di sesi ini. Nilai: ok | partial | no, plus alasan singkat.

      clipboard: x11 (ok), xwayland (ok, lewat jembatan GNOME), wayland (ok,
                 data-control), cli (ok, xclip/xsel), none (no)
      chatapp  : X11 ok; Wayland partial (jendela aktif hanya untuk aplikasi
                 XWayland; file kiriman tetap dipantau)
      watermark: X11 ok; Wayland no (GNOME tidak mengizinkan lapisan global)
      remote   : X11 ok bila tkinter ada; Wayland no (tangkapan layar butuh
                 portal ScreenCast yang menanyakan pengguna setiap kali)"""
    info = info or session_info()
    typ = info.get("type")
    tk = have_tk() if tk is None else tk
    caps = {"session": typ}
    caps["clipboard"] = clip_kind or "none"
    if typ == "x11":
        caps["chatapp"] = "ok"
        caps["watermark"] = "ok"
        caps["remote"] = "ok" if tk else "no-tk"
    elif typ == "wayland":
        caps["chatapp"] = "partial"
        caps["watermark"] = "xwayland" if (xwayland_watermark and info.get("display")) \
            else "no"
        caps["remote"] = "no"
    else:
        caps.update(chatapp="no", watermark="no", remote="no")
    return caps


def desktop_header(caps):
    """Nilai header X-Cakra-Desktop, mis.
    'session=wayland clipboard=xwayland chatapp=partial watermark=no remote=no'."""
    keys = ("session", "clipboard", "chatapp", "watermark", "remote")
    out = []
    for k in keys:
        v = re.sub(r"[^a-z0-9-]", "", str(caps.get(k) or "").lower())[:16]
        if v:
            out.append("%s=%s" % (k, v))
    return " ".join(out)


def remote_screen(info=None, tk=None):
    """Header X-Cakra-Remote-Screen: 'ok', atau 'unavailable:<alasan>'
    (wayland, no-display, no-tk). Hanya untuk Linux."""
    info = info or session_info()
    if info.get("type") == "wayland":
        return "unavailable:wayland"
    if info.get("type") != "x11":
        return "unavailable:no-display"
    if not (have_tk() if tk is None else tk):
        return "unavailable:no-tk"
    return "ok"


REMOTE_REASONS = {
    "wayland": "sesi Wayland: layar tidak bisa dilihat agent. Masuk dengan sesi "
               "\"Ubuntu on Xorg\" untuk Remote Assist",
    "no-display": "tidak ada sesi grafis",
    "no-tk": "dialog persetujuan tidak bisa tampil (paket python3-tk belum terpasang)",
}


# ==============================================================================
# Clipboard
# ==============================================================================
def parse_uri_list(raw):
    """text/uri-list atau x-special/gnome-copied-files -> [path lokal]."""
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    out = []
    for line in str(raw or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line in ("copy", "cut"):
            continue
        parts = urlsplit(line)
        if parts.scheme != "file" or parts.netloc not in ("", "localhost"):
            continue
        path = unquote(parts.path)
        if path:
            out.append(path)
    return out


def decode_text(target, data):
    """Isi target clipboard -> teks. STRING = Latin-1; html dibersihkan pemanggil."""
    if data is None:
        return None
    if target == "STRING":
        return data.decode("latin-1", "replace")
    return data.decode("utf-8", "replace")


class XlibClipboard:
    """CLIPBOARD X11 lewat python-xlib (juga XWayland di GNOME Wayland).

    Thread pengawas memakai koneksi sendiri: event XFixes SetSelectionOwner
    menaikkan nomor urut (sequence) dan permintaan tempel saat agent memegang
    clipboard ditolak. Pembacaan memakai koneksi baru per panggilan (thread
    pemanggil), jadi koneksi tidak pernah dipakai dua thread."""

    kind = "x11"

    def __init__(self, display_name=None, timeout=1.0, kind="x11"):
        from Xlib import X, display as xdisplay  # noqa: F401 - gagal = backend lain
        self.X = X
        self._dmod = xdisplay
        self.display_name = display_name
        self.timeout = float(timeout)
        self.kind = kind
        self._seq = 0
        self._seq_lock = threading.Lock()
        self._want_clear = threading.Event()
        self._cleared = threading.Event()
        self._clear_ok = False
        self._stop = threading.Event()
        self._thread = None
        self._watch_ok = False
        self.error = ""

    # -- pengawas ---------------------------------------------------------
    def start(self):
        """Buka koneksi pengawas. Raise bila tidak ada display."""
        from Xlib.ext import xfixes
        d = self._dmod.Display(self.display_name)
        win = d.screen().root.create_window(0, 0, 1, 1, 0, self.X.CopyFromParent)
        win.set_wm_name("cakra-dlp-clipboard")
        sel = d.intern_atom("CLIPBOARD")
        if d.has_extension("XFIXES"):
            d.xfixes_query_version()
            d.xfixes_select_selection_input(
                win, sel, xfixes.XFixesSetSelectionOwnerNotifyMask
                | xfixes.XFixesSelectionWindowDestroyNotifyMask
                | xfixes.XFixesSelectionClientCloseNotifyMask)
            self._watch_ok = True
        d.flush()
        self._thread = threading.Thread(target=self._loop, args=(d, win, sel),
                                        name="cakra-clipboard-x11", daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(2)

    def alive(self):
        return bool(self._thread and self._thread.is_alive())

    def _loop(self, d, win, sel):
        from Xlib.ext import xfixes
        from Xlib.protocol import event as xevent
        X = self.X
        try:
            fd = d.fileno()
            while not self._stop.is_set():
                if self._want_clear.is_set():
                    self._want_clear.clear()
                    try:
                        win.set_selection_owner(sel, X.CurrentTime)
                        d.flush()
                        self._clear_ok = d.get_selection_owner(sel) == win
                    except Exception as e:  # noqa: BLE001
                        self.error = "kosongkan gagal: %s" % e
                        self._clear_ok = False
                    self._cleared.set()
                while d.pending_events():
                    ev = d.next_event()
                    if isinstance(ev, xfixes.SelectionNotify):
                        with self._seq_lock:
                            self._seq += 1
                    elif ev.type == X.SelectionRequest:
                        # agent memegang clipboard yang dikosongkan: tolak semua
                        # target (TARGETS juga), aplikasi menempel "kosong"
                        try:
                            ev.requestor.send_event(xevent.SelectionNotify(
                                time=ev.time, requestor=ev.requestor, selection=ev.selection,
                                target=ev.target, property=X.NONE), event_mask=0)
                            d.flush()
                        except Exception:  # noqa: BLE001
                            pass
                select.select([fd], [], [], 0.2)
        except Exception as e:  # noqa: BLE001 - server X hilang (logout)
            self.error = "koneksi X terputus: %s" % e
        finally:
            try:
                d.close()
            except Exception:  # noqa: BLE001
                pass

    # -- API ClipboardScanner ----------------------------------------------
    def sequence(self):
        """Naik setiap pemilik clipboard berganti (salin baru). None bila tidak
        ada pengawas XFixes (pemanggil membandingkan isi)."""
        if not (self._watch_ok and self.alive()):
            return None
        with self._seq_lock:
            return self._seq

    def _convert(self, targets):
        """(target, bytes) pertama yang diberikan pemilik; ("", b"") bila clipboard
        kosong/ditolak; None bila pemilik tidak menjawab (sibuk)."""
        X = self.X
        d = self._dmod.Display(self.display_name)
        try:
            root = d.screen().root
            win = root.create_window(0, 0, 1, 1, 0, X.CopyFromParent,
                                     event_mask=X.PropertyChangeMask)
            sel = d.intern_atom("CLIPBOARD")
            if d.get_selection_owner(sel) in (X.NONE, 0):
                return "", b""
            prop = d.intern_atom("CAKRA_DLP_CLIP")
            incr = d.intern_atom("INCR")
            for name in targets:
                tgt = d.intern_atom(name)
                win.convert_selection(sel, tgt, prop, X.CurrentTime)
                d.flush()
                ev = self._wait(d, X.SelectionNotify)
                if ev is None:
                    return None
                if ev.property in (X.NONE, 0):
                    continue
                data = win.get_full_property(prop, X.AnyPropertyType, sizehint=1 << 20)
                if data is None:
                    continue
                if data.property_type == incr:
                    raw = self._incr(d, win, prop)
                else:
                    raw = self._bytes(data.value)
                    win.delete_property(prop)
                    d.flush()
                if raw is None:
                    return None
                return name, raw[:MAX_CLIP_BYTES]
            return "", b""
        finally:
            try:
                d.close()
            except Exception:  # noqa: BLE001
                pass

    @staticmethod
    def _bytes(value):
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        if isinstance(value, str):
            return value.encode("utf-8", "replace")
        try:
            return bytes(bytearray(value))
        except Exception:  # noqa: BLE001
            return b""

    def _wait(self, d, etype, timeout=None):
        end = time.monotonic() + (self.timeout if timeout is None else timeout)
        fd = d.fileno()
        while True:
            while d.pending_events():
                ev = d.next_event()
                if ev.type == etype:
                    return ev
            left = end - time.monotonic()
            if left <= 0:
                return None
            select.select([fd], [], [], min(left, 0.1))

    def _incr(self, d, win, prop):
        """Transfer INCR (isi besar dikirim bertahap), dibatasi MAX_CLIP_BYTES."""
        X = self.X
        win.delete_property(prop)
        d.flush()
        out = bytearray()
        while True:
            ev = self._wait(d, X.PropertyNotify)
            if ev is None:
                return None
            if ev.atom != prop or ev.state != X.PropertyNewValue:
                continue
            data = win.get_full_property(prop, X.AnyPropertyType, sizehint=1 << 20)
            chunk = self._bytes(data.value) if data is not None else b""
            win.delete_property(prop)
            d.flush()
            if not chunk:
                return bytes(out)
            out.extend(chunk)
            if len(out) >= MAX_CLIP_BYTES:
                return bytes(out[:MAX_CLIP_BYTES])

    def get_text(self):
        """(teks, target) atau None bila clipboard sedang sibuk."""
        try:
            res = self._convert(TEXT_TARGETS)
        except Exception:  # noqa: BLE001
            return None
        if res is None:
            return None
        target, raw = res
        return decode_text(target, raw) or "", target

    def get_files(self):
        try:
            res = self._convert(FILE_TARGETS)
        except Exception:  # noqa: BLE001
            return []
        if not res or not res[1]:
            return []
        return parse_uri_list(res[1])

    def clear(self, wait=1.0):
        """Agent menjadi pemilik CLIPBOARD dan menolak setiap tempel."""
        if not self.alive():
            return False
        self._cleared.clear()
        self._want_clear.set()
        if not self._cleared.wait(wait):
            return False
        return bool(self._clear_ok)


class CliClipboard:
    """xclip / xsel (X11) atau wl-clipboard (Wayland dengan data-control).
    Isi dibaca ulang tiap putaran; sequence = hash isi."""

    TOOLS = {
        "xclip": {
            "text": [["xclip", "-selection", "clipboard", "-o", "-t", "UTF8_STRING"],
                     ["xclip", "-selection", "clipboard", "-o"]],
            "files": ["xclip", "-selection", "clipboard", "-o", "-t", "text/uri-list"],
            "clear": ["xclip", "-selection", "clipboard", "-i", "/dev/null"]},
        "xsel": {
            "text": [["xsel", "--clipboard", "--output"]],
            "files": None,
            "clear": ["xsel", "--clipboard", "--clear"]},
        "wl-paste": {
            "text": [["wl-paste", "--no-newline", "--type", "text/plain;charset=utf-8"],
                     ["wl-paste", "--no-newline", "--type", "text"]],
            "files": ["wl-paste", "--no-newline", "--type", "text/uri-list"],
            "clear": ["wl-copy", "--clear"]},
    }

    def __init__(self, tool, runner=None, kind=None):
        if tool not in self.TOOLS:
            raise ValueError(tool)
        self.tool = tool
        self.kind = kind or ("wayland" if tool == "wl-paste" else "cli")
        self.run = runner or _run
        self._cache = (0.0, None)
        self.watch = None        # WlWatch bila ada
        self.error = ""

    def start(self):
        return self

    def stop(self):
        if self.watch:
            self.watch.stop()

    def _out(self, cmd):
        try:
            code, out, _e = self.run(cmd, timeout=2)
        except subprocess.TimeoutExpired:
            return None
        except Exception:  # noqa: BLE001
            return b""
        return out[:MAX_CLIP_BYTES] if code == 0 else b""

    def get_text(self):
        for cmd in self.TOOLS[self.tool]["text"]:
            out = self._out(cmd)
            if out is None:
                return None
            if out:
                return out.decode("utf-8", "replace"), "UTF8_STRING"
        return "", ""

    def get_files(self):
        cmd = self.TOOLS[self.tool]["files"]
        if not cmd:
            return []
        out = self._out(cmd)
        return parse_uri_list(out) if out else []

    def clear(self, wait=1.0):
        try:
            code, _o, _e = self.run(self.TOOLS[self.tool]["clear"], timeout=3)
            return code == 0
        except Exception:  # noqa: BLE001
            return False

    def sequence(self):
        if self.watch is not None and self.watch.alive():
            return self.watch.seq
        now = time.monotonic()
        if now - self._cache[0] < 0.3:
            return self._cache[1]
        res = self.get_text()
        if res is None:
            return None
        h = hashlib.sha1((res[0] or "").encode("utf-8", "replace")
                         + b"\0" + "\n".join(self.get_files()).encode("utf-8", "replace"))
        seq = int(h.hexdigest()[:12], 16)
        self._cache = (now, seq)
        return seq


class WlWatch:
    """wl-paste --watch: satu baris per perubahan clipboard. Hanya jalan di
    compositor dengan data-control (KDE, sway); GNOME menolaknya."""

    def __init__(self, popen=None):
        self.popen = popen or subprocess.Popen
        self.seq = 0
        self.proc = None
        self._thread = None

    def start(self, probe=1.0):
        self.proc = self.popen(["wl-paste", "--watch", "echo", "x"], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        time.sleep(probe)
        if self.proc.poll() is not None:        # GNOME: keluar langsung
            return False
        self._thread = threading.Thread(target=self._read, daemon=True,
                                        name="cakra-clipboard-wl")
        self._thread.start()
        return True

    def _read(self):
        for _line in self.proc.stdout:
            self.seq += 1

    def alive(self):
        return bool(self.proc is not None and self.proc.poll() is None)

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()


_CLIP = {"backend": None, "tried": False}


def make_clipboard(info=None, xlib_ok=None, which_fn=None, wl_watch=None):
    """Backend clipboard terbaik untuk sesi ini, atau None. Urutan:
    Wayland: wl-paste --watch (data-control) -> XWayland (python-xlib) -> xclip.
    X11: python-xlib -> xclip -> xsel."""
    info = info or session_info()
    which_fn = which_fn or which
    xlib_ok = have_xlib() if xlib_ok is None else xlib_ok
    typ = info.get("type")
    if typ == "wayland" and which_fn("wl-paste") and which_fn("wl-copy"):
        watch = wl_watch if wl_watch is not None else WlWatch()
        try:
            if watch.start():
                cb = CliClipboard("wl-paste", kind="wayland")
                cb.watch = watch
                return cb
        except Exception:  # noqa: BLE001
            pass
    if typ in ("x11", "wayland") and info.get("display"):
        kind = "xwayland" if typ == "wayland" else "x11"
        if xlib_ok:
            try:
                return XlibClipboard(kind=kind).start()
            except Exception:  # noqa: BLE001 - tidak bisa terhubung ke X
                pass
        for tool in ("xclip", "xsel"):
            if which_fn(tool):
                return CliClipboard(tool, kind="cli")
    return None


def clipboard():
    """Backend bersama untuk proses ini (dibuat sekali)."""
    if not _CLIP["tried"]:
        _CLIP["tried"] = True
        ensure_x_env()
        try:
            _CLIP["backend"] = make_clipboard()
        except Exception:  # noqa: BLE001
            _CLIP["backend"] = None
    return _CLIP["backend"]


def clipboard_kind():
    cb = clipboard()
    return getattr(cb, "kind", "none") if cb is not None else "none"


# ==============================================================================
# Jendela aktif (X11 / XWayland)
# ==============================================================================
class XForeground:
    """(pid, [identitas]) jendela aktif dari _NET_ACTIVE_WINDOW. Koneksi dipakai
    hanya dari satu thread (loop aplikasi chat)."""

    def __init__(self, display_name=None):
        from Xlib import X, display as xdisplay
        self.X, self._dmod, self.display_name = X, xdisplay, display_name
        self.d = None

    def _conn(self):
        if self.d is None:
            self.d = self._dmod.Display(self.display_name)
            self.a_active = self.d.intern_atom("_NET_ACTIVE_WINDOW")
            self.a_pid = self.d.intern_atom("_NET_WM_PID")
        return self.d

    def __call__(self):
        X = self.X
        try:
            d = self._conn()
            root = d.screen().root
            prop = root.get_full_property(self.a_active, X.AnyPropertyType)
            wid = int(prop.value[0]) if prop is not None and len(prop.value) else 0
            if not wid:
                return None, []
            w = d.create_resource_object("window", wid)
            p = w.get_full_property(self.a_pid, X.AnyPropertyType)
            pid = int(p.value[0]) if p is not None and len(p.value) else None
            names = []
            try:
                cls = w.get_wm_class()
                if cls:
                    names.extend(str(c) for c in cls if c)
            except Exception:  # noqa: BLE001
                pass
            return pid, names
        except Exception:  # noqa: BLE001 - BadWindow / koneksi putus: sambung ulang
            try:
                if self.d is not None:
                    self.d.close()
            except Exception:  # noqa: BLE001
                pass
            self.d = None
            return None, []


_FG = {"fn": None, "tried": False}


def foreground():
    """(pid, [wm_class]) jendela aktif; (None, []) bila tidak diketahui
    (Wayland asli, tanpa display, tanpa python-xlib)."""
    if not _FG["tried"]:
        _FG["tried"] = True
        ensure_x_env()
        info = session_info()
        if info.get("display") and have_xlib():
            try:
                _FG["fn"] = XForeground()
            except Exception:  # noqa: BLE001
                _FG["fn"] = None
    fn = _FG["fn"]
    return fn() if fn is not None else (None, [])


# ==============================================================================
# Watermark: overlay X11
# ==============================================================================
FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/ubuntu/Ubuntu-B.ttf",
    "/usr/share/fonts/truetype/ubuntu/Ubuntu[wdth,wght].ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
)
GRAY = 128


def _font(px):
    from PIL import ImageFont
    for path in FONT_CANDIDATES:
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, px)
            except Exception:  # noqa: BLE001
                continue
    try:
        return ImageFont.load_default(px)
    except TypeError:            # Pillow < 10.1
        return ImageFont.load_default()


def render_mask(width, height, text, font_px_value, angle, density, layout_fn):
    """Gambar watermark sebagai mask 8-bit (Pillow 'L'): 255 = teks penuh.
    Posisi sama dengan Windows (cakra_watermark.layout), sudut positif = naik ke
    kanan. Kembali (mask, jumlah teks)."""
    import math
    from PIL import Image, ImageDraw
    font = _font(font_px_value)
    probe = ImageDraw.Draw(Image.new("L", (1, 1)))
    try:
        left, top, right, bottom = probe.textbbox((0, 0), text, font=font)
    except AttributeError:       # Pillow lama
        right, bottom = probe.textsize(text, font=font)
        left = top = 0
    tw, th = max(1, right - left), max(1, bottom - top)
    tile = Image.new("L", (tw + 4, th + 4), 0)
    ImageDraw.Draw(tile).text((2 - left, 2 - top), text, font=font, fill=255)
    rot = tile.rotate(float(angle), resample=Image.BICUBIC, expand=True)
    rad = math.radians(float(angle))
    ux, uy = math.cos(rad), -math.sin(rad)
    vx, vy = math.sin(rad), math.cos(rad)
    mask = Image.new("L", (int(width), int(height)), 0)
    pts = layout_fn(width, height, tw, th, angle, density)
    for ox, oy in pts:
        cx = ox + (tw / 2.0) * ux + (th / 2.0) * vx
        cy = oy + (tw / 2.0) * uy + (th / 2.0) * vy
        x = int(round(cx - rot.width / 2.0))
        y = int(round(cy - rot.height / 2.0))
        mask.paste(rot, (x, y), rot)
    return mask, len(pts)


def argb_bytes(mask, alpha_byte, gray=GRAY):
    """Mask 'L' -> piksel BGRA premultiplied untuk visual ARGB 32-bit."""
    from PIL import Image
    a = mask.point(lambda v: (v * int(alpha_byte) + 127) // 255)
    c = a.point(lambda v: (v * gray + 127) // 255)
    return Image.merge("RGBA", (c, c, c, a)).tobytes("raw", "BGRA")


def bitmap_rows(mask, threshold=96, pad_bits=32, lsb_first=True):
    """Mask -> bitmap 1-bit (XYBitmap) baris per baris, dipadatkan sesuai server."""
    w, h = mask.size
    bw = mask.point(lambda v: 255 if v >= threshold else 0).convert("1")
    raw = bw.tobytes("raw", "1;R" if lsb_first else "1")
    row = (w + 7) // 8
    padded = ((w + pad_bits - 1) // pad_bits) * pad_bits // 8
    if padded == row:
        return raw, padded
    out = bytearray()
    for y in range(h):
        out += raw[y * row:(y + 1) * row] + b"\0" * (padded - row)
    return bytes(out), padded


def compositor_running(d, screen_no=0):
    try:
        return d.get_selection_owner(d.intern_atom("_NET_WM_CM_S%d" % screen_no)) not in (0,)
    except Exception:  # noqa: BLE001
        return False


def x_dpi(d):
    """Xft.dpi dari RESOURCE_MANAGER (GNOME mengisinya sesuai skala), cadangan 96."""
    try:
        from Xlib import Xatom
        prop = d.screen().root.get_full_property(d.intern_atom("RESOURCE_MANAGER"),
                                                 Xatom.STRING)
        text = prop.value.decode("utf-8", "replace") if prop is not None and \
            isinstance(prop.value, bytes) else str(getattr(prop, "value", "") or "")
        m = re.search(r"^Xft\.dpi:\s*([0-9.]+)", text, re.M)
        if m:
            return max(48, min(480, int(float(m.group(1)))))
    except Exception:  # noqa: BLE001
        pass
    return 96


def x_monitors(d):
    """[(x, y, w, h)] per monitor: RandR 1.5 monitors, lalu CRTC, lalu layar penuh."""
    root = d.screen().root
    out = []
    try:
        if d.has_extension("RANDR"):
            try:
                mons = root.xrandr_get_monitors(is_active=True).monitors
                out = [(m.x, m.y, m.width_in_pixels, m.height_in_pixels) for m in mons]
            except Exception:  # noqa: BLE001
                res = root.xrandr_get_screen_resources_current()
                for crtc in res.crtcs:
                    ci = d.xrandr_get_crtc_info(crtc, res.config_timestamp)
                    if ci.width and ci.height and ci.mode:
                        out.append((ci.x, ci.y, ci.width, ci.height))
    except Exception:  # noqa: BLE001
        out = []
    out = sorted(set((int(a), int(b), int(c), int(e)) for a, b, c, e in out if c > 0 and e > 0))
    if not out:
        g = root.get_geometry()
        out = [(0, 0, int(g.width), int(g.height))]
    return out


class XOverlay:
    """Watermark per monitor di X11, antarmuka sama dengan cakra_watermark.Overlay
    (set_plan, status, run). Satu thread (run) memegang koneksi X."""

    TICK = 2.0

    def __init__(self, log, layout_fn, font_px_fn, alpha_fn, info=None,
                 allow_xwayland=False, display_name=None):
        self.log = log
        self.layout_fn, self.font_px_fn, self.alpha_fn = layout_fn, font_px_fn, alpha_fn
        self.display_name = display_name
        self._lock = threading.Lock()
        self._plan = {"show": False}
        self._dirty = True
        self.windows = {}        # rect -> {"win", "pixmap", "gc", "key", "size"}
        self.error = ""
        self.mode = ""           # argb | shape
        self.info = info or session_info()
        self.unsupported = ""
        if self.info.get("type") == "wayland" and not (allow_xwayland and
                                                       self.info.get("display")):
            self.unsupported = ("Wayland: GNOME tidak mengizinkan lapisan di atas semua "
                                "jendela; masuk dengan sesi Ubuntu on Xorg")
        elif self.info.get("type") not in ("x11", "wayland"):
            self.unsupported = "tidak ada sesi grafis"
        elif not have_xlib():
            self.unsupported = "python-xlib belum terpasang"

    def set_plan(self, p):
        with self._lock:
            same = {k: v for k, v in p.items() if k != "text"} == \
                {k: v for k, v in self._plan.items() if k != "text"}
            if p != self._plan:
                self._plan = dict(p)
                if not same:        # hanya teks (jam) berubah: _paint menggambar ulang
                    self._dirty = True

    def status(self):
        with self._lock:
            if self.unsupported and self._plan.get("show"):
                return {"state": "unsupported", "detail": self.unsupported}
            if self.error:
                return {"state": "error", "detail": self.error}
            if not self._plan.get("show"):
                return {"state": "off", "detail": self._plan.get("reason", "")}
            return {"state": "on", "detail": "screens=%d%s" % (
                len(self.windows), " tanpa-compositor" if self.mode == "shape" else "")}

    # -- X11 ----------------------------------------------------------------
    def _setup(self):
        from Xlib import X, display as xdisplay
        self.X = X
        self.d = xdisplay.Display(self.display_name)
        self.screen = self.d.screen()
        self.root = self.screen.root
        if not self.d.has_extension("SHAPE"):
            raise RuntimeError("server X tanpa ekstensi SHAPE (tembus klik tidak bisa)")
        self.visual = None
        if compositor_running(self.d, self.d.get_default_screen()):
            for dep in self.screen.allowed_depths:
                if dep.depth == 32:
                    for v in dep.visuals:
                        if v.visual_class == X.TrueColor:
                            self.visual = v.visual_id
                            break
                if self.visual:
                    break
        self.mode = "argb" if self.visual else "shape"
        self.cmap = self.root.create_colormap(self.visual, X.AllocNone) if self.visual else 0
        self.dpi = x_dpi(self.d)
        self._monitors = None

    def _destroy_all(self):
        for info in list(self.windows.values()):
            for obj, fn in ((info.get("pixmap"), "free"), (info.get("win"), "destroy")):
                try:
                    if obj is not None:
                        getattr(obj, fn)()
                except Exception:  # noqa: BLE001
                    pass
        self.windows = {}
        try:
            self.d.flush()
        except Exception:  # noqa: BLE001
            pass

    def _create(self, rect):
        from Xlib.ext import shape
        X = self.X
        x, y, w, h = rect
        mask = X.ExposureMask | X.VisibilityChangeMask | X.StructureNotifyMask
        if self.visual:
            win = self.root.create_window(x, y, w, h, 0, 32, X.InputOutput, self.visual,
                                          colormap=self.cmap, border_pixel=0,
                                          background_pixel=0, override_redirect=True,
                                          event_mask=mask)
        else:
            win = self.root.create_window(x, y, w, h, 0, self.screen.root_depth,
                                          X.InputOutput, X.CopyFromParent,
                                          background_pixel=self._gray_pixel(),
                                          override_redirect=True, event_mask=mask)
        win.set_wm_name("Cakra Siaga watermark")
        win.set_wm_class("cakra-watermark", "CakraWatermark")
        try:
            win.change_property(self.d.intern_atom("_NET_WM_WINDOW_TYPE"),
                                self.d.intern_atom("ATOM"), 32,
                                [self.d.intern_atom("_NET_WM_WINDOW_TYPE_NOTIFICATION")])
        except Exception:  # noqa: BLE001
            pass
        # tembus klik: area input kosong, klik dan ketikan ke jendela di bawahnya
        win.shape_rectangles(shape.SO.Set, shape.SK.Input, X.Unsorted, 0, 0, [])
        if not self.visual:     # belum digambar: belum terlihat sama sekali
            win.shape_rectangles(shape.SO.Set, shape.SK.Bounding, X.Unsorted, 0, 0, [])
        win.map()
        win.configure(stack_mode=X.Above)
        self.windows[rect] = {"win": win, "pixmap": None, "gc": None, "key": None,
                              "size": (w, h)}

    def _gray_pixel(self):
        try:
            return self.screen.default_colormap.alloc_color(
                GRAY * 257, GRAY * 257, GRAY * 257).pixel
        except Exception:  # noqa: BLE001
            return self.screen.white_pixel

    def _paint(self, rect, p):
        """Gambar ulang satu jendela bila teks/ukuran berubah."""
        from Xlib.ext import shape
        X = self.X
        info = self.windows[rect]
        w, h = info["size"]
        fpx = self.font_px_fn(p["font_size"], self.dpi)
        key = (p.get("text"), fpx, p["angle"], p["density"], p["opacity"], w, h)
        if info["key"] == key:
            return
        mask, n = render_mask(w, h, p["text"], fpx, p["angle"], p["density"], self.layout_fn)
        win = info["win"]
        if self.visual:
            data = argb_bytes(mask, self.alpha_fn(p["opacity"]))
            if info["pixmap"] is None:
                info["pixmap"] = win.create_pixmap(w, h, 32)
                info["gc"] = info["pixmap"].create_gc(foreground=0, background=0)
            self._put(info["pixmap"], info["gc"], w, h, data, 4, X.ZPixmap, 32)
            win.change_attributes(background_pixmap=info["pixmap"])
            win.clear_area(0, 0, w, h)
        else:
            xi = self.d.display.info
            bits, stride = bitmap_rows(mask, pad_bits=xi.bitmap_format_scanline_pad,
                                       lsb_first=xi.bitmap_format_bit_order == X.LSBFirst)
            pm = win.create_pixmap(w, h, 1)
            gc = pm.create_gc(foreground=1, background=0)
            self._put(pm, gc, w, h, bits, None, X.XYPixmap, 1, stride=stride)
            win.shape_mask(shape.SO.Set, shape.SK.Bounding, 0, 0, pm)
            gc.free()
            pm.free()
        info["key"] = key
        self.d.flush()
        self.log("[watermark] digambar %dx%d (%s, %d teks)" % (w, h, self.mode, n))

    def _put(self, drawable, gc, w, h, data, bpp, fmt, depth, stride=None):
        """put_image dalam potongan baris (batas ukuran request X 256 KB)."""
        stride = stride or w * bpp
        rows = max(1, (200 * 1024) // max(1, stride))
        y = 0
        while y < h:
            n = min(rows, h - y)
            drawable.put_image(gc, 0, y, w, n, fmt, depth, 0, data[y * stride:(y + n) * stride])
            y += n

    def _healthy(self):
        """Jendela masih ada dan terpetakan; False -> buat ulang."""
        X = self.X
        for info in self.windows.values():
            try:
                if info["win"].get_attributes().map_state != X.IsViewable:
                    return False
            except Exception:  # noqa: BLE001
                return False
        return True

    def _tick(self):
        with self._lock:
            p = dict(self._plan)
            dirty, self._dirty = self._dirty, False
        while self.d.pending_events():
            self.d.next_event()        # Expose: X server memakai background pixmap
        if not p.get("show"):
            if self.windows:
                self._destroy_all()
            return
        mons = x_monitors(self.d)
        if dirty or mons != self._monitors or not self._healthy() \
                or set(self.windows) != set(mons):
            self._destroy_all()
            self._monitors = mons
            for rect in mons:
                self._create(rect)
        for rect in list(self.windows):
            self._paint(rect, p)
            self.windows[rect]["win"].configure(stack_mode=self.X.Above)
        self.d.flush()

    def run(self, stop_after=0.0):
        """Loop sampai stop_after detik (0 = selamanya). Server X hilang (logout)
        -> keluar; unit systemd --user menjalankannya lagi di sesi berikutnya."""
        end = time.time() + stop_after if stop_after else 0
        if self.unsupported:
            while not end or time.time() < end:
                time.sleep(min(self.TICK, max(0.05, end - time.time())) if end else self.TICK)
            return
        failures = 0
        while not end or time.time() < end:
            try:
                if getattr(self, "d", None) is None:
                    self._setup()
                self._tick()
                with self._lock:
                    self.error = ""
                failures = 0
            except Exception as e:  # noqa: BLE001
                failures += 1
                with self._lock:
                    self.error = str(e)[:160]
                self.log("[watermark] galat X11: %s" % e)
                try:
                    if getattr(self, "d", None) is not None:
                        self.d.close()
                except Exception:  # noqa: BLE001
                    pass
                self.d = None
                self.windows = {}
                if failures >= 30:
                    return
            time.sleep(self.TICK)
        try:
            if getattr(self, "d", None) is not None:
                self._destroy_all()
                self.d.close()
        except Exception:  # noqa: BLE001
            pass


# ==============================================================================
# Config per pengguna (ExecStartPre unit --user)
# ==============================================================================
def user_paths(home=None):
    home = home or os.path.expanduser("~")
    cfg_dir = os.path.join(home, ".config", "cakra-dlp")
    state = os.path.join(os.environ.get("XDG_STATE_HOME") or
                         os.path.join(home, ".local", "state"), "cakra-dlp")
    return cfg_dir, state


def prepare_user_config(shared=SHARED_USER_CONFIG, home=None):
    """Tulis ~/.config/cakra-dlp/config-user.json dari config bersama, dengan
    folder state/log/karantina milik pengguna ini. Kembali path config."""
    with open(shared, "r", encoding="utf-8-sig") as f:
        cfg = json.load(f)
    cfg_dir, state = user_paths(home)
    os.makedirs(cfg_dir, mode=0o700, exist_ok=True)
    os.makedirs(state, mode=0o700, exist_ok=True)
    cfg["agent_state_dir"] = os.path.join(state, "state")
    acts = cfg.setdefault("actions_config", {})
    acts.update(log_db_path=os.path.join(state, "activity.db"),
                quarantine_dir=os.path.join(state, "quarantine"),
                encrypted_dir=os.path.join(state, "encrypted"),
                report_dir=os.path.join(state, "reports"))
    vis = cfg.setdefault("visibility", {})
    vis.update(enabled=False, ship_to_server=False)
    dst = os.path.join(cfg_dir, "config-user.json")
    tmp = dst + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
    os.replace(tmp, dst)
    return dst


def status_report():
    """Untuk uji di PC: apa yang terdeteksi di sesi ini."""
    ensure_x_env()
    info = session_info()
    cb = clipboard()
    caps = capabilities(info, clip_kind=getattr(cb, "kind", "none") if cb else "none")
    pid, names = foreground()
    return {"session": info, "capabilities": caps, "header": desktop_header(caps),
            "remote_screen": remote_screen(info), "xlib": have_xlib(), "tk": have_tk(),
            "tools": {t: bool(which(t)) for t in ("xclip", "xsel", "wl-paste", "notify-send",
                                                  "zenity")},
            "foreground": {"pid": pid, "wm_class": names}}


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Cakra Siaga: sesi desktop Linux (CAKRA-87)")
    ap.add_argument("--prepare-config", metavar="SHARED", nargs="?", const=SHARED_USER_CONFIG,
                    help="tulis ~/.config/cakra-dlp/config-user.json dari config bersama")
    ap.add_argument("--status", action="store_true", help="cetak deteksi sesi (uji)")
    args = ap.parse_args(argv)
    if args.prepare_config:
        print(prepare_user_config(args.prepare_config))
        return 0
    print(json.dumps(status_report(), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
