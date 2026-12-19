#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 WATERMARK LAYAR DENGAN IDENTITAS PENGGUNA (CAKRA-68)
==============================================================================

Nama pengguna, nama PC, tanggal dan jam tampil samar dan miring di seluruh
layar, supaya foto layar bisa dilacak ke orang dan PC-nya.

Pengaturan datang dari kebijakan panel yang ditandatangani (kunci `watermark`,
Pengaturan > Kebijakan > Watermark layar), diperiksa dengan PolicyStore yang
sama dengan kebijakan agent: tanpa tanda tangan, versi lama, atau isi salah ->
ditolak dan pengaturan terakhir yang valid tetap dipakai. Bawaan: mati.

Proses ini berjalan di sesi pengguna (task CakraDlpWatermark, pythonw) karena
service SYSTEM di sesi 0 tidak bisa menggambar di layar pengguna. Per monitor
satu jendela layered yang:
  - tembus klik (WS_EX_TRANSPARENT), selalu di atas (WS_EX_TOPMOST),
    tidak di taskbar / Alt-Tab (WS_EX_TOOLWINDOW), tidak mengambil fokus
    (WS_EX_NOACTIVATE); pengguna tetap bekerja seperti biasa
  - latar transparan (color key), teks abu-abu dengan kepekatan dari panel
  - per-monitor DPI aware: ukuran huruf ikut skala tiap monitor
  - jam diperbarui tiap menit; monitor ditambah/dicabut -> jendela dibuat ulang
  - jendela yang ditutup/disembunyikan proses lain dibuat ulang (cek tiap 2 detik);
    proses yang dimatikan dijalankan lagi oleh task (pengulangan tiap 1 menit)

Remote Assist: watermark ikut terlihat di tampilan operator dan di rekaman
(mss memotret layar termasuk jendela layered). Klik dan ketikan operator tetap
sampai ke aplikasi di bawahnya karena jendela tembus klik.

Status dilaporkan ke panel di config pull proses ini sendiri:
  X-Cakra-Watermark: on | off | error
  X-Cakra-Watermark-Detail: mis. "screens=2" atau alasan mati / galat

Batas (CAKRA-85, temuan CAKRA-82 N25): overlay dan laporannya berjalan sebagai
pengguna, jadi pengguna bisa mematikannya. Service agent (SYSTEM) memeriksa
sendiri proses overlay di sesi pengguna aktif (OverlayGuard) dan mengirim event
"Watermark layar tidak berjalan" bila hilang lebih dari 3 menit. Service tidak
bisa memastikan jendelanya benar-benar terlihat (proses palsu bernama sama,
jendela ditutupi): watermark adalah pencegah, bukan kontrol yang tidak bisa
dilewati.

Linux (CAKRA-87): unit systemd --user cakra-dlp-watermark, overlay X11 dari
linux_desktop.XOverlay (tembus klik lewat input shape). Wayland: status
"unsupported" ke panel, tidak ada yang digambar.

Pemakaian:
  pythonw cakra_watermark.py --config config-user.json        (task)
  python  cakra_watermark.py --config ... --preview "{nama} {pc}" --seconds 20
  python  cakra_watermark.py --config ... --status             (cetak status, keluar)
==============================================================================
"""

import argparse
import getpass
import json
import math
import os
import re
import socket
import sys
import threading
import time

PLACEHOLDERS = ("nama", "user", "pc", "domain", "tanggal", "jam", "unit")
SCOPES = ("all", "units", "hosts")
LIMITS = {"template_len": (3, 120), "opacity": (3, 40), "font_size": (10, 48),
          "angle": (-90, 90), "density": (1, 5)}
MAX_TARGETS = 5000
MAX_TILES = 800           # per monitor; lebih dari ini kerapatan diturunkan
# jarak antar teks per kerapatan (1 = jarang, 5 = rapat), relatif ke ukuran teks
GAP_X = {1: 1.5, 2: 1.0, 3: 0.6, 4: 0.35, 5: 0.15}
GAP_Y = {1: 8.0, 2: 6.0, 3: 4.5, 4: 3.0, 5: 1.8}
PULL_SECONDS = 120
_TOKEN = re.compile(r"\{([a-z]+)\}")
_HOST_CHARS = re.compile(r"[^A-Za-z0-9._-]")


class WatermarkInvalid(ValueError):
    """Isi `watermark` di kebijakan tidak valid (kebijakan ditolak)."""


# ── aturan (sama dengan server/core/dlp_watermark.py) ──────────────────────
def canon(host):
    """Nama PC untuk dibandingkan: huruf besar, label pertama (sama dengan server)."""
    return _HOST_CHARS.sub("", str(host or "").strip())[:64].split(".")[0].upper()


def _int_in(wm, key):
    v = wm.get(key)
    low, high = LIMITS[key]
    if isinstance(v, bool) or not isinstance(v, int) or not low <= v <= high:
        raise WatermarkInvalid("watermark.%s di luar batas" % key)


def check_policy(wm):
    """Validasi `watermark` dari kebijakan bertanda tangan. Raise WatermarkInvalid."""
    if not isinstance(wm, dict):
        raise WatermarkInvalid("watermark bukan objek")
    if not isinstance(wm.get("enabled"), bool):
        raise WatermarkInvalid("watermark.enabled tidak valid")
    if wm.get("scope") not in SCOPES:
        raise WatermarkInvalid("watermark.scope tidak valid")
    tpl = wm.get("template")
    low, high = LIMITS["template_len"]
    if not isinstance(tpl, str) or not low <= len(tpl) <= high or \
            any(ord(c) < 32 for c in tpl):
        raise WatermarkInvalid("watermark.template tidak valid")
    if any(name not in PLACEHOLDERS for name in _TOKEN.findall(tpl)):
        raise WatermarkInvalid("watermark.template memakai isian yang tidak dikenal")
    for key in ("opacity", "font_size", "angle", "density"):
        _int_in(wm, key)
    targets = wm.get("targets", [])
    if not isinstance(targets, list) or len(targets) > MAX_TARGETS or \
            not all(isinstance(t, str) and len(t) <= 64 for t in targets):
        raise WatermarkInvalid("watermark.targets tidak valid")
    names = wm.get("unit_names", {})
    if not isinstance(names, dict) or len(names) > MAX_TARGETS or not all(
            isinstance(k, str) and isinstance(v, str) and len(v) <= 80
            for k, v in names.items()):
        raise WatermarkInvalid("watermark.unit_names tidak valid")
    return wm


def applies(wm, host):
    """True bila watermark harus tampil di PC ini."""
    if not wm or not wm.get("enabled"):
        return False
    if wm.get("scope", "all") == "all":
        return True
    return canon(host) in set(wm.get("targets") or [])


def context(host, user, display="", domain="", unit="", now=None):
    t = time.localtime(now if now is not None else time.time())
    return {"nama": display or user, "user": user, "pc": host, "domain": domain,
            "tanggal": time.strftime("%d-%m-%Y", t), "jam": time.strftime("%H:%M", t),
            "unit": unit}


def render(template, ctx):
    """Isi placeholder; teks bersih tanpa karakter kontrol, maks 160 huruf."""
    def sub(m):
        return str(ctx.get(m.group(1), "") or "")
    text = _TOKEN.sub(sub, str(template or ""))
    text = "".join(c for c in text if ord(c) >= 32)
    text = " ".join(text.split())
    # isian kosong (mis. {unit} tanpa departemen) tidak meninggalkan pemisah ganda
    text = re.sub(r"(\s*[·|/-]\s*)(?=[·|/-])", " ", text)
    text = re.sub(r"^[\s·|/-]+|[\s·|/-]+$", "", text)
    text = " ".join(text.split())
    return text[:160]


def alpha(opacity):
    """Persen kepekatan -> byte alpha (SetLayeredWindowAttributes)."""
    return max(1, min(255, int(round(255 * int(opacity) / 100.0))))


def font_px(points, dpi):
    """Ukuran huruf (pt) -> piksel pada DPI monitor itu."""
    return max(8, int(round(float(points) * float(dpi or 96) / 72.0)))


def layout(width, height, text_w, text_h, angle, density):
    """Titik awal TextOut (kiri atas teks yang diputar) untuk teks miring berulang.

    Sudut positif = teks naik ke kanan (berlawanan jarum jam, seperti
    lfEscapement GDI). Baris berselang digeser setengah langkah (pola bata).
    Hanya titik yang teksnya mengenai layar yang dikembalikan, paling banyak
    MAX_TILES (kerapatan diturunkan bila lebih)."""
    width, height = max(1, int(width)), max(1, int(height))
    text_w, text_h = max(1.0, float(text_w)), max(1.0, float(text_h))
    density = min(5, max(1, int(density)))
    while True:
        out = _grid(width, height, text_w, text_h, float(angle), density)
        if len(out) <= MAX_TILES or density == 1:
            return out[:MAX_TILES]
        density -= 1


def _grid(width, height, text_w, text_h, angle, density):
    th = math.radians(angle)
    ux, uy = math.cos(th), -math.sin(th)      # arah baris teks
    vx, vy = math.sin(th), math.cos(th)       # arah "ke bawah" teks
    step_u = text_w * (1.0 + GAP_X[density]) + text_h
    step_v = text_h * (1.0 + GAP_Y[density])
    cx, cy = width / 2.0, height / 2.0
    reach = math.hypot(width, height) / 2.0 + math.hypot(text_w, text_h)
    nj = int(math.ceil(reach / step_v)) + 1
    ni = int(math.ceil(reach / step_u)) + 2
    r = math.hypot(text_w, text_h) / 2.0
    out = []
    for j in range(-nj, nj + 1):
        shift = (step_u / 2.0) if j % 2 else 0.0
        for i in range(-ni, ni + 1):
            a = i * step_u + shift
            b = j * step_v
            px, py = cx + a * ux + b * vx, cy + a * uy + b * vy    # tengah teks
            if px < -r or px > width + r or py < -r or py > height + r:
                continue
            ox = px - (text_w / 2.0) * ux - (text_h / 2.0) * vx
            oy = py - (text_w / 2.0) * uy - (text_h / 2.0) * vy
            out.append((int(round(ox)), int(round(oy))))
    return out


def plan(wm, host, ctx_kwargs=None, now=None):
    """Apa yang harus tampil: {"show": bool, "reason", "text", ...}."""
    if not wm:
        return {"show": False, "reason": "panel belum mengirim pengaturan watermark"}
    if not wm.get("enabled"):
        return {"show": False, "reason": "watermark dimatikan di panel"}
    if not applies(wm, host):
        return {"show": False, "reason": "bukan untuk PC ini"}
    kw = dict(ctx_kwargs or {})
    kw.setdefault("unit", (wm.get("unit_names") or {}).get(canon(host), ""))
    text = render(wm["template"], context(host, now=now, **kw))
    if not text:
        return {"show": False, "reason": "teks watermark kosong"}
    return {"show": True, "reason": "", "text": text, "template": wm["template"],
            "opacity": wm["opacity"], "font_size": wm["font_size"], "angle": wm["angle"],
            "density": wm["density"], "unit": kw["unit"]}


def header_value(text, limit=200):
    return re.sub(r"[^\x20-\x7e]", "?", str(text or ""))[:limit]


# ── identitas pengguna ─────────────────────────────────────────────────────
def user_identity():
    """(user, nama tampilan, domain). Nama tampilan dari Windows bila ada."""
    try:
        user = getpass.getuser()
    except Exception:
        user = os.environ.get("USERNAME") or os.environ.get("USER") or "pengguna"
    domain = os.environ.get("USERDOMAIN", "")
    display = ""
    if sys.platform == "win32":
        display = _windows_display_name()
    return user, display, domain


def _windows_display_name():
    try:
        import ctypes
        from ctypes import wintypes
        secur32 = ctypes.WinDLL("secur32")
        fn = secur32.GetUserNameExW
        fn.argtypes = [ctypes.c_int, wintypes.LPWSTR, ctypes.POINTER(wintypes.ULONG)]
        fn.restype = wintypes.BOOLEAN
        size = wintypes.ULONG(256)
        buf = ctypes.create_unicode_buffer(size.value)
        if fn(3, buf, ctypes.byref(size)):   # NameDisplay (akun domain)
            return buf.value.strip()
    except Exception:
        pass
    try:   # akun lokal: nama lengkap dari NetUserGetInfo level 2 lewat net user
        import ctypes
        from ctypes import wintypes
        netapi = ctypes.WinDLL("netapi32")

        class USER_INFO_10(ctypes.Structure):
            _fields_ = [("name", wintypes.LPWSTR), ("comment", wintypes.LPWSTR),
                        ("usr_comment", wintypes.LPWSTR), ("full_name", wintypes.LPWSTR)]
        ptr = ctypes.c_void_p()
        user = os.environ.get("USERNAME", "")
        if user and netapi.NetUserGetInfo(None, user, 10, ctypes.byref(ptr)) == 0 and ptr:
            try:
                info = ctypes.cast(ptr, ctypes.POINTER(USER_INFO_10)).contents
                return (info.full_name or "").strip()
            finally:
                netapi.NetApiBufferFree(ptr)
    except Exception:
        pass
    return ""


# ── kebijakan dari panel ───────────────────────────────────────────────────
class PolicySource:
    """Tarik kebijakan bertanda tangan sendiri (folder state/watermark, terpisah
    dari task lain supaya tidak berebut file). Panel tidak terjangkau: pengaturan
    terakhir yang valid tetap dipakai."""

    def __init__(self, cfg, state_dir, log):
        import agent_policy
        from cakra_shipper import CakraShipper
        self.log = log
        os.makedirs(state_dir, exist_ok=True)
        # Tanda versi sendiri: task ini berjalan sebagai pengguna biasa dan tidak bisa
        # menulis tanda versi HKLM milik daemon; memakai tanda daemon akan menolak
        # versi yang sedang berlaku sebagai "tidak lebih baru".
        self.store = agent_policy.PolicyStore(state_dir, cfg, log_fn=log,
                                              reg_value="WatermarkPolicyHighWater")
        self.shipper = CakraShipper(cfg, state_dir, log_fn=log) if cfg.get("panel_url") else None

    def watermark(self):
        return (self.store.policy or {}).get("watermark")

    def pull(self, status):
        if not self.shipper:
            return False
        headers = dict(self.store.headers())
        headers["X-Cakra-Watermark"] = status.get("state", "off")
        headers["X-Cakra-Watermark-Detail"] = header_value(status.get("detail", ""))
        scfg = self.shipper.fetch_agent_config(headers)
        if not scfg:
            return False
        self.store.offer(scfg)
        return True


# ── CAKRA-85: service memantau overlay ────────────────────────────────────
# Overlay berjalan sebagai pengguna (harus, untuk menggambar di layarnya), jadi
# pengguna bisa mematikannya dan status yang dilaporkan proses itu sendiri tidak
# bisa dipercaya penuh. Service (SYSTEM) memeriksa sendiri apakah proses overlay
# ada di sesi pengguna aktif; hilang lebih lama dari GUARD_GRACE detik (task
# menyalakannya lagi tiap menit) -> event "watermark_missing" ke panel.
# Batas: service hanya melihat PROSES-nya, bukan apakah jendelanya benar-benar
# tampil; proses palsu bernama sama atau jendela yang ditutupi tidak terdeteksi.
GUARD_GRACE = 180
# CAKRA-87: overlay juga ada di Linux (unit systemd --user cakra-dlp-watermark)
_OVERLAY_OS = sys.platform == "win32" or sys.platform.startswith("linux")
_NO_SESSION = ("", "system", "local", "unknown_user", "local service", "network service")


def overlay_users(proc_iter=None):
    """Nama pengguna (huruf kecil, tanpa domain) yang menjalankan overlay."""
    out = set()
    try:
        if proc_iter is None:
            import psutil
            proc_iter = psutil.process_iter(["cmdline", "username"])
        for p in proc_iter:
            info = getattr(p, "info", p) or {}
            cmd = [str(c) for c in (info.get("cmdline") or [])]
            if not any(re.split(r"[\\/]", c)[-1].lower() == "cakra_watermark.py" for c in cmd):
                continue
            if any(c in ("--status", "--preview") for c in cmd):
                continue
            user = str(info.get("username") or "").split("\\")[-1].strip().lower()
            if user:
                out.add(user)
    except Exception:  # noqa: BLE001 - psutil tidak ada / akses ditolak
        return None
    return out


class OverlayGuard:
    """Dipanggil berkala oleh service. check() -> event baru atau None."""

    def __init__(self, grace=GUARD_GRACE, users_fn=overlay_users, windows_only=True):
        self.grace = grace
        self.windows_only = windows_only      # overlay exists on Windows and Linux only
        self.users_fn = users_fn
        self.missing_since = None
        self.reported = False
        self.state = "n/a"

    def check(self, wm, host, session_user, now=None):
        """{"state": running|missing|n/a, "report": bool, "detail": str}"""
        now = time.time() if now is None else now
        user = str(session_user or "").split("\\")[-1].strip().lower()
        if (self.windows_only and not _OVERLAY_OS) or not applies(wm, host) \
                or user in _NO_SESSION:
            self.missing_since, self.reported, self.state = None, False, "n/a"
            return {"state": "n/a", "report": False, "detail": ""}
        users = self.users_fn()
        if users is None:
            self.state = "n/a"
            return {"state": "n/a", "report": False, "detail": "daftar proses tidak terbaca"}
        if user in users:
            self.missing_since, self.reported, self.state = None, False, "running"
            return {"state": "running", "report": False, "detail": ""}
        if self.missing_since is None:
            self.missing_since = now
        self.state = "missing"
        gone = now - self.missing_since
        report = gone >= self.grace and not self.reported
        if report:
            self.reported = True
        return {"state": "missing", "report": report,
                "detail": "overlay watermark tidak berjalan di sesi %s selama %d detik"
                          % (session_user, gone)}


# ── Windows: jendela layered per monitor ──────────────────────────────────
class Overlay:
    """Jendela tembus klik per monitor (Win32 lewat ctypes). Dipakai dari satu
    thread (thread utama); `set_plan()` aman dipanggil dari thread lain."""

    CLASS = "CakraDlpWatermark"
    KEY = 0x00FF00FF          # magenta: piksel ini transparan
    GRAY = 0x00808080
    TIMER_TICK = 1
    TICK_MS = 2000

    def __init__(self, log):
        import ctypes
        from ctypes import wintypes
        self.ct, self.wt, self.log = ctypes, wintypes, log
        self._lock = threading.Lock()
        self._plan = {"show": False}
        self._dirty = True
        self.windows = {}       # hwnd -> {"rect", "dpi"}
        self.monitors = []
        self.text = ""
        self.error = ""
        self._bind()

    # -- Win32 binding ---------------------------------------------------
    def _bind(self):
        ct, wt = self.ct, self.wt
        self.user32 = ct.WinDLL("user32", use_last_error=True)
        self.gdi32 = ct.WinDLL("gdi32", use_last_error=True)
        self.kernel32 = ct.WinDLL("kernel32", use_last_error=True)
        LRESULT = ct.c_ssize_t
        self.WNDPROC = ct.WINFUNCTYPE(LRESULT, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)
        self.MONITORENUMPROC = ct.WINFUNCTYPE(wt.BOOL, wt.HMONITOR, wt.HDC,
                                              ct.POINTER(wt.RECT), wt.LPARAM)

        class WNDCLASSEXW(ct.Structure):
            _fields_ = [("cbSize", wt.UINT), ("style", wt.UINT), ("lpfnWndProc", self.WNDPROC),
                        ("cbClsExtra", ct.c_int), ("cbWndExtra", ct.c_int),
                        ("hInstance", wt.HINSTANCE), ("hIcon", wt.HICON),
                        ("hCursor", wt.HANDLE), ("hbrBackground", wt.HBRUSH),
                        ("lpszMenuName", wt.LPCWSTR), ("lpszClassName", wt.LPCWSTR),
                        ("hIconSm", wt.HICON)]

        class PAINTSTRUCT(ct.Structure):
            _fields_ = [("hdc", wt.HDC), ("fErase", wt.BOOL), ("rcPaint", wt.RECT),
                        ("fRestore", wt.BOOL), ("fIncUpdate", wt.BOOL),
                        ("rgbReserved", ct.c_byte * 32)]

        class MONITORINFO(ct.Structure):
            _fields_ = [("cbSize", wt.DWORD), ("rcMonitor", wt.RECT), ("rcWork", wt.RECT),
                        ("dwFlags", wt.DWORD)]

        class MSG(ct.Structure):
            _fields_ = [("hwnd", wt.HWND), ("message", wt.UINT), ("wParam", wt.WPARAM),
                        ("lParam", wt.LPARAM), ("time", wt.DWORD), ("pt", wt.POINT),
                        ("lPrivate", wt.DWORD)]
        self.WNDCLASSEXW, self.PAINTSTRUCT = WNDCLASSEXW, PAINTSTRUCT
        self.MONITORINFO, self.MSG = MONITORINFO, MSG
        u, g, k = self.user32, self.gdi32, self.kernel32
        sig = {
            (u, "RegisterClassExW"): ([ct.POINTER(WNDCLASSEXW)], wt.ATOM),
            (u, "CreateWindowExW"): ([wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD, ct.c_int,
                                      ct.c_int, ct.c_int, ct.c_int, wt.HWND, wt.HMENU,
                                      wt.HINSTANCE, wt.LPVOID], wt.HWND),
            (u, "DestroyWindow"): ([wt.HWND], wt.BOOL),
            (u, "ShowWindow"): ([wt.HWND, ct.c_int], wt.BOOL),
            (u, "SetWindowPos"): ([wt.HWND, wt.HWND, ct.c_int, ct.c_int, ct.c_int, ct.c_int,
                                   wt.UINT], wt.BOOL),
            (u, "DefWindowProcW"): ([wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM], LRESULT),
            (u, "GetMessageW"): ([ct.POINTER(MSG), wt.HWND, wt.UINT, wt.UINT], wt.BOOL),
            (u, "TranslateMessage"): ([ct.POINTER(MSG)], wt.BOOL),
            (u, "DispatchMessageW"): ([ct.POINTER(MSG)], LRESULT),
            (u, "PostQuitMessage"): ([ct.c_int], None),
            (u, "SetTimer"): ([wt.HWND, ct.c_size_t, wt.UINT, wt.LPVOID], ct.c_size_t),
            (u, "InvalidateRect"): ([wt.HWND, wt.LPVOID, wt.BOOL], wt.BOOL),
            (u, "BeginPaint"): ([wt.HWND, ct.POINTER(PAINTSTRUCT)], wt.HDC),
            (u, "EndPaint"): ([wt.HWND, ct.POINTER(PAINTSTRUCT)], wt.BOOL),
            (u, "FillRect"): ([wt.HDC, ct.POINTER(wt.RECT), wt.HBRUSH], ct.c_int),
            (u, "SetLayeredWindowAttributes"): ([wt.HWND, wt.DWORD, wt.BYTE, wt.DWORD], wt.BOOL),
            (u, "EnumDisplayMonitors"): ([wt.HDC, wt.LPVOID, self.MONITORENUMPROC, wt.LPARAM],
                                         wt.BOOL),
            (u, "GetMonitorInfoW"): ([wt.HMONITOR, ct.POINTER(MONITORINFO)], wt.BOOL),
            (u, "IsWindow"): ([wt.HWND], wt.BOOL),
            (u, "IsWindowVisible"): ([wt.HWND], wt.BOOL),
            (g, "CreateFontW"): ([ct.c_int, ct.c_int, ct.c_int, ct.c_int, ct.c_int, wt.DWORD,
                                  wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD,
                                  wt.DWORD, wt.LPCWSTR], wt.HFONT),
            (g, "SelectObject"): ([wt.HDC, wt.HGDIOBJ], wt.HGDIOBJ),
            (g, "DeleteObject"): ([wt.HGDIOBJ], wt.BOOL),
            (g, "SetBkMode"): ([wt.HDC, ct.c_int], ct.c_int),
            (g, "SetTextColor"): ([wt.HDC, wt.DWORD], wt.DWORD),
            (g, "TextOutW"): ([wt.HDC, ct.c_int, ct.c_int, wt.LPCWSTR, ct.c_int], wt.BOOL),
            (g, "GetTextExtentPoint32W"): ([wt.HDC, wt.LPCWSTR, ct.c_int, ct.POINTER(wt.SIZE)],
                                           wt.BOOL),
            (g, "CreateSolidBrush"): ([wt.DWORD], wt.HBRUSH),
            (k, "GetModuleHandleW"): ([wt.LPCWSTR], wt.HMODULE),
        }
        for (dll, name), (args, res) in sig.items():
            fn = getattr(dll, name)
            fn.argtypes, fn.restype = args, res
        self.hinst = k.GetModuleHandleW(None)
        self.brush = g.CreateSolidBrush(self.KEY)
        self._proc = self.WNDPROC(self._wndproc)   # referensi harus tetap hidup
        wc = WNDCLASSEXW()
        wc.cbSize = ct.sizeof(WNDCLASSEXW)
        wc.lpfnWndProc = self._proc
        wc.hInstance = self.hinst
        wc.lpszClassName = self.CLASS
        if not u.RegisterClassExW(ct.byref(wc)):
            raise OSError("RegisterClassExW gagal (%d)" % ct.get_last_error())

    @staticmethod
    def dpi_aware():
        """Per-monitor DPI aware v2, cadangan: system aware."""
        import ctypes
        try:
            if ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
                return "per-monitor-v2"
        except Exception:
            pass
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
            return "per-monitor"
        except Exception:
            pass
        try:
            ctypes.windll.user32.SetProcessDPIAware()
            return "system"
        except Exception:
            return "none"

    # -- state from the policy thread -------------------------------------
    def set_plan(self, p):
        """Hanya teks (jam) berubah: digambar ulang tanpa membuat jendela baru."""
        with self._lock:
            same = {k: v for k, v in p.items() if k != "text"} == \
                {k: v for k, v in self._plan.items() if k != "text"}
            if p != self._plan:
                self._plan = dict(p)
                if not same:
                    self._dirty = True

    def status(self):
        with self._lock:
            if self.error:
                return {"state": "error", "detail": self.error}
            if not self._plan.get("show"):
                return {"state": "off", "detail": self._plan.get("reason", "")}
            return {"state": "on", "detail": "screens=%d" % len(self.windows)}

    # -- monitors and windows --------------------------------------------
    def _monitors(self):
        ct, wt = self.ct, self.wt
        found = []

        def cb(hmon, _hdc, _rect, _data):
            mi = self.MONITORINFO()
            mi.cbSize = ct.sizeof(self.MONITORINFO)
            if self.user32.GetMonitorInfoW(hmon, ct.byref(mi)):
                r = mi.rcMonitor
                found.append(((r.left, r.top, r.right - r.left, r.bottom - r.top),
                              self._dpi(hmon)))
            return True
        self.user32.EnumDisplayMonitors(None, None, self.MONITORENUMPROC(cb), 0)
        return sorted(found)

    def _dpi(self, hmon):
        ct = self.ct
        try:
            x, y = ct.c_uint(), ct.c_uint()
            if ct.windll.shcore.GetDpiForMonitor(ct.c_void_p(hmon), 0, ct.byref(x),
                                                 ct.byref(y)) == 0:
                return int(x.value) or 96
        except Exception:
            pass
        return 96

    def _destroy_all(self):
        for hwnd in list(self.windows):
            try:
                self.user32.DestroyWindow(hwnd)
            except Exception:
                pass
        self.windows.clear()

    def _create(self, rect, dpi, opacity):
        x, y, w, h = rect
        ex = 0x00080000 | 0x00000020 | 0x00000008 | 0x00000080 | 0x08000000
        #    LAYERED      TRANSPARENT  TOPMOST      TOOLWINDOW   NOACTIVATE
        hwnd = self.user32.CreateWindowExW(ex, self.CLASS, "Cakra Siaga watermark",
                                           0x80000000, x, y, w, h, None, None,
                                           self.hinst, None)      # WS_POPUP
        if not hwnd:
            raise OSError("CreateWindowExW gagal (%d)" % self.ct.get_last_error())
        self.user32.SetLayeredWindowAttributes(hwnd, self.KEY, alpha(opacity), 0x1 | 0x2)
        self.windows[hwnd] = {"rect": rect, "dpi": dpi}
        self.user32.ShowWindow(hwnd, 4)                            # SW_SHOWNOACTIVATE
        self._topmost(hwnd)
        return hwnd

    def _topmost(self, hwnd):
        # HWND_TOPMOST; NOSIZE|NOMOVE|NOACTIVATE|SHOWWINDOW
        self.user32.SetWindowPos(hwnd, self.wt.HWND(-1), 0, 0, 0, 0,
                                 0x0001 | 0x0002 | 0x0010 | 0x0040)

    def _rebuild(self):
        with self._lock:
            p, self._dirty = dict(self._plan), False
        self._destroy_all()
        self.monitors = self._monitors()
        self.text = p.get("text", "") if p.get("show") else ""
        if not self.text:
            return
        for rect, dpi in self.monitors:
            self._create(rect, dpi, p["opacity"])

    def _watch(self):
        """Tiap 2 detik: pengaturan berubah, monitor berubah, jendela hilang."""
        try:
            with self._lock:
                p, dirty = dict(self._plan), self._dirty
            text = p.get("text", "") if p.get("show") else ""
            if dirty or self._monitors() != self.monitors:
                self._rebuild()
            else:
                for hwnd in list(self.windows):
                    if not self.user32.IsWindow(hwnd):
                        info = self.windows.pop(hwnd)
                        self._create(info["rect"], info["dpi"], p.get("opacity", 15))
                        self.log("[watermark] jendela hilang, dibuat ulang")
                    else:
                        if not self.user32.IsWindowVisible(hwnd):
                            self.user32.ShowWindow(hwnd, 4)
                        self._topmost(hwnd)
                if text != self.text:          # jam berganti
                    self.text = text
                    for hwnd in self.windows:
                        self.user32.InvalidateRect(hwnd, None, True)
            with self._lock:
                self.error = ""
        except Exception as e:
            with self._lock:
                self.error = header_value("overlay: %s" % e, 120)
            self.log("[watermark] galat: %s" % e)

    # -- window procedure --------------------------------------------------
    def _wndproc(self, hwnd, msg, wparam, lparam):
        try:
            if msg == 0x000F:                    # WM_PAINT
                self._paint(hwnd)
                return 0
            if msg == 0x0014:                    # WM_ERASEBKGND: digambar di WM_PAINT
                return 1
            if msg == 0x0010:                    # WM_CLOSE dari proses lain: abaikan
                return 0
            if msg == 0x0084:                    # WM_NCHITTEST: tembus klik
                return -1                        # HTTRANSPARENT
            if msg == 0x0021:                    # WM_MOUSEACTIVATE
                return 3                         # MA_NOACTIVATE
            if msg in (0x007E, 0x02E0):          # WM_DISPLAYCHANGE, WM_DPICHANGED
                with self._lock:
                    self._dirty = True
            if msg == 0x0016 and wparam:         # WM_ENDSESSION
                self.user32.PostQuitMessage(0)
        except Exception as e:
            self.log("[watermark] wndproc: %s" % e)
        return self.user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _paint(self, hwnd):
        ct, wt, g = self.ct, self.wt, self.gdi32
        ps = self.PAINTSTRUCT()
        hdc = self.user32.BeginPaint(hwnd, ct.byref(ps))
        try:
            info = self.windows.get(hwnd)
            with self._lock:
                p = dict(self._plan)
            if not info:
                return
            _x, _y, w, h = info["rect"]
            rc = wt.RECT(0, 0, w, h)
            self.user32.FillRect(hdc, ct.byref(rc), self.brush)
            text = self.text
            if not text or not p.get("show"):
                return
            esc = int(p["angle"]) * 10
            # NONANTIALIASED_QUALITY: tanpa tepi magenta di sekitar huruf;
            # OUT_TT_ONLY_PRECIS + CLIP_LH_ANGLES: rotasi TrueType yang konsisten
            font = g.CreateFontW(-font_px(p["font_size"], info["dpi"]), 0, esc, esc, 600,
                                 0, 0, 0, 1, 7, 0x10, 3, 0, "Segoe UI")
            old = g.SelectObject(hdc, font)
            try:
                g.SetBkMode(hdc, 1)                  # TRANSPARENT
                g.SetTextColor(hdc, self.GRAY)
                n = len(text.encode("utf-16-le")) // 2
                size = wt.SIZE()
                g.GetTextExtentPoint32W(hdc, text, n, ct.byref(size))
                for x, y in layout(w, h, size.cx, size.cy, p["angle"], p["density"]):
                    g.TextOutW(hdc, x, y, text, n)
            finally:
                g.SelectObject(hdc, old)
                g.DeleteObject(font)
        finally:
            self.user32.EndPaint(hwnd, ct.byref(ps))

    # -- loop -----------------------------------------------------------------
    def run(self, stop_after=0.0):
        """Loop pesan Windows; keluar saat sesi berakhir (atau setelah stop_after detik)."""
        ct = self.ct
        self._rebuild()
        # timer tanpa jendela: WM_TIMER datang ke antrean thread ini
        self.user32.SetTimer(None, 0, self.TICK_MS, None)
        end = time.time() + stop_after if stop_after else 0
        msg = self.MSG()
        while True:
            r = self.user32.GetMessageW(ct.byref(msg), None, 0, 0)
            if r == 0 or r == -1:
                break
            if msg.message == 0x0113 and not msg.hwnd:     # WM_TIMER thread
                self._watch()
                if end and time.time() >= end:
                    break
                continue
            self.user32.TranslateMessage(ct.byref(msg))
            self.user32.DispatchMessageW(ct.byref(msg))
        self._destroy_all()


# ── Linux (CAKRA-87): overlay X11 dari linux_desktop ──────────────────────
_LINUX_LOCK = None


def _linux_single_instance(state_dir):
    """Satu proses watermark per pengguna (flock di folder state)."""
    global _LINUX_LOCK
    import fcntl
    fh = open(os.path.join(state_dir, ".watermark.lock"), "w")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        return False
    _LINUX_LOCK = fh
    return True


def _linux_overlay(cfg, state_dir, log, first_plan=None):
    """XOverlay untuk sesi ini (X11). Wayland: overlay melapor 'unsupported'
    dan tidak menggambar apa pun, kecuali linux_watermark_xwayland=true di config
    lokal (eksperimen lewat XWayland, belum diuji di GNOME). Tanpa sesi grafis
    (SSH, server): rencana dicatat lalu keluar, seperti sebelum CAKRA-87."""
    import linux_desktop
    linux_desktop.ensure_x_env()
    info = linux_desktop.session_info()
    if info.get("type") not in ("x11", "wayland"):
        log("[watermark] tidak ada sesi grafis; rencana:",
            json.dumps(first_plan or {}, ensure_ascii=False))
        return None
    if not _linux_single_instance(state_dir):
        log("[watermark] proses lain sudah berjalan untuk pengguna ini")
        return None
    overlay = linux_desktop.XOverlay(
        log, layout, font_px, alpha, info=info,
        allow_xwayland=bool(cfg.get("linux_watermark_xwayland", False)))
    log("[watermark] mulai; sesi %s%s" % (info.get("type"), (": " + overlay.unsupported)
                                          if overlay.unsupported else ""))
    return overlay


# ── proses task ────────────────────────────────────────────────────────────
def _logger(state_dir):
    path = os.path.join(state_dir, "watermark.log")

    def log(*parts):
        line = "%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), " ".join(str(p) for p in parts))
        try:
            if os.path.exists(path) and os.path.getsize(path) > 512 * 1024:
                os.replace(path, path + ".1")
            with open(path, "a", encoding="utf-8") as f:
                f.write(line)
        except Exception:
            pass
        if sys.stdout is not None:
            try:
                sys.stdout.write(line)
            except Exception:
                pass
    return log


def _single_instance():
    """Satu proses watermark per sesi (mutex Local\\). False bila sudah ada."""
    if sys.platform != "win32":
        return True
    import ctypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateMutexW.restype = ctypes.c_void_p
    handle = k.CreateMutexW(None, False, "Local\\CakraDlpWatermark")
    _single_instance.handle = handle          # tetap terbuka selama proses hidup
    return ctypes.get_last_error() != 183     # ERROR_ALREADY_EXISTS


def _write_status(state_dir, status, p):
    try:
        tmp = os.path.join(state_dir, "watermark_status.json.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"ts": time.time(), "pid": os.getpid(), **status,
                       "text": p.get("text", "") if p.get("show") else ""}, f)
        os.replace(tmp, os.path.join(state_dir, "watermark_status.json"))
    except Exception:
        pass


def _load_config(path):
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def _state_dir(cfg, config_path):
    base = cfg.get("agent_state_dir") or "state"
    if not os.path.isabs(base):
        base = os.path.join(os.path.dirname(os.path.abspath(config_path)), base)
    return os.path.join(base, "watermark")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Cakra Siaga: watermark layar (CAKRA-68)")
    ap.add_argument("--config", default="dlp_config.json")
    ap.add_argument("--pull", type=int, default=PULL_SECONDS,
                    help="detik antar tarikan kebijakan (bawaan 120)")
    ap.add_argument("--status", action="store_true",
                    help="tarik kebijakan sekali, cetak apa yang akan tampil, keluar")
    ap.add_argument("--preview", default="",
                    help="uji tampilan tanpa panel: template, mis. \"{nama} {pc} {jam}\"")
    ap.add_argument("--seconds", type=int, default=0,
                    help="berhenti setelah N detik (untuk uji)")
    args = ap.parse_args(argv)

    cfg = _load_config(args.config)
    state_dir = _state_dir(cfg, args.config)
    os.makedirs(state_dir, exist_ok=True)
    log = _logger(state_dir)
    host = socket.gethostname()
    user, display, domain = user_identity()
    who = {"user": user, "display": display, "domain": domain}

    if args.preview:
        wm = {"enabled": True, "scope": "all", "template": args.preview, "opacity": 25,
              "font_size": 16, "angle": 30, "density": 3}
        check_policy(wm)
        source = None
    else:
        source = PolicySource(cfg, state_dir, log)
        if args.status:
            source.pull({"state": "off", "detail": "cek status"})
            p = plan(source.watermark(), host, who)
            print(json.dumps({"host": host, "policy_version": source.store.version,
                              "policy_state": source.store.state, **p}, ensure_ascii=False))
            return 0
        wm = source.watermark()

    if sys.platform.startswith("linux"):           # CAKRA-87
        overlay = _linux_overlay(cfg, state_dir, log, plan(wm, host, who))
        if overlay is None:
            return 0
    elif sys.platform != "win32":
        log("[watermark] belum didukung di OS ini; rencana:",
            json.dumps(plan(wm, host, who), ensure_ascii=False))
        return 0
    else:
        if not _single_instance():
            log("[watermark] proses lain sudah berjalan di sesi ini")
            return 0
        log("[watermark] mulai; DPI:", Overlay.dpi_aware())
        overlay = Overlay(log)
    overlay.set_plan(plan(wm, host, who))
    stop = threading.Event()

    def worker():
        last_pull = 0.0
        while not stop.is_set():
            current = source.watermark() if source else wm
            p = plan(current, host, who)
            overlay.set_plan(p)                # tiap 15 detik: jam ikut berganti
            st = overlay.status()
            _write_status(state_dir, st, p)
            if source and time.time() - last_pull >= max(30, args.pull):
                last_pull = time.time()
                try:
                    source.pull(st)
                except Exception as e:
                    log("[watermark] tarik kebijakan gagal: %s" % e)
            stop.wait(15)
    t = threading.Thread(target=worker, name="watermark-policy", daemon=True)
    t.start()
    try:
        overlay.run(stop_after=args.seconds)
    finally:
        stop.set()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
