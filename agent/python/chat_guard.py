#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 CAKRA-67: APLIKASI CHAT DESKTOP (WhatsApp Desktop, Zoom)
==============================================================================

Vektor "chatapp": data sensitif yang menuju aplikasi chat desktop. Berjalan di
task sesi pengguna (CakraDlpAgentClipboardWatch), karena jendela aktif dan
clipboard hanya terlihat dari sesi itu.

Tiga sumber kandidat:
  1. clipboard : clipboard berisi teks/file sensitif dan jendela aktif adalah
                 aplikasi chat -> diperiksa sebelum Ctrl+V (polling 0,25 detik).
                 Kebijakan Blokir mengosongkan clipboard + popup.
  2. open      : file dokumen yang sedang dibuka proses aplikasi chat (psutil
                 open_files), mis. saat file dilampirkan atau di-drag ke jendela
                 chat. File asli milik pengguna TIDAK diubah: unggahan yang
                 sedang berjalan tidak bisa dihentikan dari sini, jadi hanya
                 dilaporkan + popup peringatan.
  3. cache     : folder kiriman/unduhan aplikasi (transfers WhatsApp, folder
                 Zoom). Salinan di sana boleh dipindah ke karantina saat Blokir.

Batas yang jujur (lihat README):
  - Blokir per pesan di dalam aplikasi (teks yang diketik) tidak mungkin dari
    agent mode pengguna; aplikasi chat mengenkripsi pesan sendiri.
  - Drag-drop file ke jendela chat tidak bisa dicegat tanpa DLL yang
    disuntikkan ke proses aplikasi atau driver filter; agent hanya melihatnya
    setelah aplikasi membuka file (sumber "open"/"cache").

Daftar proses bisa diatur dari panel (chat_apps.processes), jadi Telegram atau
Teams bisa ditambah nanti tanpa mengubah kode.

Linux (CAKRA-87): unit systemd --user cakra-dlp-clipboard. Jendela aktif dari
linux_desktop.foreground() (X11/XWayland), nama program Linux dipetakan lewat
LINUX_APPS ke nama aplikasi yang sama dengan Windows, folder kiriman dari
LINUX_CACHE_FOLDERS.
==============================================================================
"""

import glob
import os
import platform
import time

CURRENT_OS = platform.system().lower()

# nama proses (huruf kecil) -> nama aplikasi yang tampil di panel dan popup
KNOWN_APPS = {
    "whatsapp.exe": "WhatsApp Desktop",
    "whatsapp.root.exe": "WhatsApp Desktop",     # paket Microsoft Store (2024+)
    "zoom.exe": "Zoom",
    "telegram.exe": "Telegram",
    "ms-teams.exe": "Microsoft Teams",
    "teams.exe": "Microsoft Teams",
    "slack.exe": "Slack",
    "signal.exe": "Signal",
}
DEFAULT_PROCESSES = ["WhatsApp.exe", "WhatsApp.Root.exe", "Zoom.exe"]
ACTIONS = ("block", "report", "local", "off")

# Folder kiriman/unduhan yang diketahui. Glob, variabel lingkungan diekspansi;
# yang tidak ada dilewati. Perlu dicek di PC uji (versi aplikasi berubah-ubah).
CACHE_FOLDERS = {
    "WhatsApp Desktop": [
        r"%LOCALAPPDATA%\Packages\*WhatsAppDesktop*\LocalState\shared\transfers",
        r"%LOCALAPPDATA%\Packages\*WhatsAppDesktop*\LocalState\sessions\*\transfers",
        r"%USERPROFILE%\Downloads\WhatsApp",
    ],
    "Zoom": [
        r"%USERPROFILE%\Documents\Zoom",
        r"%APPDATA%\Zoom\data\*\*\FileTransfer",
    ],
}
# CAKRA-87: Linux. Nama proses / WM_CLASS (huruf kecil) -> nama aplikasi yang
# sama dengan Windows, supaya daftar panel (WhatsApp.exe, Zoom.exe, Telegram.exe)
# juga berlaku di Ubuntu. Aplikasi Linux hanya dipantau bila nama aplikasinya
# aktif di daftar panel; nama Linux lain bisa ditambah di daftar itu (mis. "zapzap").
LINUX_APPS = {
    "whatsapp-for-linux": "WhatsApp Desktop",      # GTK, apt/flatpak
    "wasistlos": "WhatsApp Desktop",               # nama baru whatsapp-for-linux
    "com.github.eneshecan.whatsappforlinux": "WhatsApp Desktop",
    "zapzap": "WhatsApp Desktop",                  # Qt, flatpak
    "whatsdesk": "WhatsApp Desktop",               # snap
    "whatsapp-desktop-linux": "WhatsApp Desktop",  # Electron
    "whatsie": "WhatsApp Desktop",
    "zoom": "Zoom",
    "zoom.real": "Zoom",
    "zoom-client": "Zoom",
    "telegram-desktop": "Telegram",
    "telegramdesktop": "Telegram",
    "telegram": "Telegram",
    "org.telegram.desktop": "Telegram",
    "teams-for-linux": "Microsoft Teams",
    "slack": "Slack",
    "signal-desktop": "Signal",
}
LINUX_CACHE_FOLDERS = {
    "WhatsApp Desktop": ["~/Downloads/WhatsApp", "~/Unduhan/WhatsApp"],
    "Zoom": ["~/Documents/Zoom", "~/Dokumen/Zoom", "~/.zoom/data/*/*/FileTransfer"],
    "Telegram": ["~/Downloads/Telegram Desktop", "~/Unduhan/Telegram Desktop",
                 "~/snap/telegram-desktop/*/Downloads/Telegram Desktop"],
}
# folder internal aplikasi di Linux (konfigurasi, cache): file di sana bukan kiriman
LINUX_INTERNAL_DIRS = ("~/.config", "~/.local/share", "~/.cache", "~/.var/app", "~/snap",
                       "~/.zoom", "~/.mozilla", "~/.pki")


def default_cache_folders():
    """Folder kiriman bawaan untuk OS ini."""
    return LINUX_CACHE_FOLDERS if CURRENT_OS == "linux" else CACHE_FOLDERS


# file internal aplikasi (database, log) tidak pernah dianggap kiriman
_INTERNAL_EXTS = {".db", ".db-wal", ".db-shm", ".sqlite", ".log", ".ldb", ".dat",
                  ".tmp", ".lock", ".json", ".etl"}

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:  # pragma: no cover - psutil ada di requirements
    psutil = None
    HAS_PSUTIL = False


def normalize(cfg):
    """chat_apps dari config/kebijakan -> {"action", "processes", "apps"}."""
    cfg = cfg if isinstance(cfg, dict) else {}
    action = str(cfg.get("action") or "report").strip().lower()
    if action not in ACTIONS:
        action = "report"
    procs = cfg.get("processes")
    if not isinstance(procs, list) or not procs:
        procs = list(DEFAULT_PROCESSES)
    apps = {}
    for p in procs:
        raw = os.path.basename(str(p or "").strip())
        if not raw:
            continue
        stem = raw[:-4] if raw.lower().endswith(".exe") else raw
        name = stem.lower() + ".exe"
        apps[name] = KNOWN_APPS.get(name) or stem
    return {"action": action, "processes": list(procs), "apps": apps}


# ----------------------------------------------------------------------
# Jendela aktif (Windows)
# ----------------------------------------------------------------------
def _proc_name(pid):
    if not pid or not HAS_PSUTIL:
        return ""
    try:
        return str(psutil.Process(int(pid)).name() or "")
    except Exception:
        return ""


def foreground_process():
    """(pid, nama exe) jendela aktif; (None, "") bila tidak diketahui.
    Jendela ApplicationFrameHost (aplikasi Store) -> proses jendela anaknya."""
    if CURRENT_OS == "linux":
        return _linux_foreground()
    if CURRENT_OS != "windows":
        return None, ""
    try:
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return None, ""
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        name = _proc_name(pid.value)
        if name.lower() != "applicationframehost.exe":
            return int(pid.value) or None, name
        found = []
        proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        def _child(ch, _lp):
            cpid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(ch, ctypes.byref(cpid))
            if cpid.value and cpid.value != pid.value:
                found.append(cpid.value)
                return False
            return True
        user32.EnumChildWindows(hwnd, proc(_child), 0)
        if found:
            return int(found[0]), _proc_name(found[0])
        return int(pid.value) or None, name
    except Exception:
        return None, ""


# ----------------------------------------------------------------------
# Jendela aktif (Linux, CAKRA-87)
# ----------------------------------------------------------------------
def linux_identity(pid, wm_class=(), proc=None):
    """Nama yang dicocokkan dengan LINUX_APPS: nama proses, nama program di
    cmdline (Python/Electron membungkus aplikasinya), lalu WM_CLASS. Kembali
    nama pertama yang dikenal, atau nama proses."""
    names = []
    if pid and HAS_PSUTIL:
        try:
            p = proc or psutil.Process(int(pid))
            names.append(str(p.name() or ""))
            for arg in (p.cmdline() or [])[:3]:
                names.append(os.path.basename(str(arg)))
        except Exception:
            pass
    names.extend(str(c) for c in (wm_class or ()) if c)
    low = [n.strip().lower() for n in names if n and n.strip()]
    for n in low:
        if n in LINUX_APPS:
            return n
    return low[0] if low else ""


def _linux_foreground():
    try:
        import linux_desktop
        pid, wm_class = linux_desktop.foreground()
    except Exception:
        return None, ""
    if not pid and not wm_class:
        return None, ""
    return pid, linux_identity(pid, wm_class)


def _expand(pattern):
    return os.path.expandvars(os.path.expanduser(pattern))


class ChatAppScanner:
    """Vektor endpoint "chatapp" (lihat docstring modul)."""

    CHANNEL = "chatapp"

    def __init__(self, clipboard=None, exts=None, cfg=None, files_interval=10.0,
                 lookback_seconds=3600, max_files=300, cache_folders=None,
                 foreground=None, processes=None, now=None):
        self.clipboard = clipboard
        self.exts = {e.lower() for e in exts} if exts else None
        self.cfg = normalize(cfg)
        self.files_interval = float(files_interval)
        self.max_files = int(max_files)
        self.cache_folders = cache_folders if cache_folders is not None \
            else default_cache_folders()
        self.foreground = foreground or foreground_process   # tes menggantinya
        self.processes = processes or self._processes         # tes menggantinya
        self._now = now or time.time
        self._since = self._now() - float(lookback_seconds)
        self._last_files = 0.0
        self._handled_clip = None   # (sequence, app) yang sudah diperiksa
        self._seen = {}             # path -> (mtime, size) yang sudah dikirim ke pipeline

    # -- konfigurasi ------------------------------------------------------
    @property
    def action(self):
        return self.cfg["action"]

    @property
    def apps(self):
        return self.cfg["apps"]

    def available(self):
        return CURRENT_OS in ("windows", "linux")

    def app_of(self, exe):
        name = str(exe or "").strip().lower()
        app = self.apps.get(name, "")
        if app or CURRENT_OS != "linux" or not name:
            return app
        # CAKRA-87: nama Linux tanpa .exe (daftar panel "zapzap" -> "zapzap.exe")
        app = self.apps.get(name + ".exe", "")
        if app:
            return app
        mapped = LINUX_APPS.get(name, "")
        return mapped if mapped and mapped in set(self.apps.values()) else ""

    # -- clipboard + jendela aktif ---------------------------------------
    def foreground_app(self):
        try:
            _pid, exe = self.foreground()
        except Exception:
            return ""
        return self.app_of(exe)

    def _clip_seq(self):
        try:
            return self.clipboard.sequence() if self.clipboard is not None else None
        except Exception:
            return None

    def clipboard_due(self):
        """True bila jendela aktif aplikasi chat dan clipboard ini belum diperiksa."""
        if self.action == "off" or self.clipboard is None:
            return False
        app = self.foreground_app()
        if not app:
            return False
        seq = self._clip_seq()
        return seq is None or (seq, app) != self._handled_clip

    def files_due(self):
        return self.action != "off" and self._now() - self._last_files >= self.files_interval

    def pending(self):
        """Pemeriksaan murah untuk loop 0,25 detik: perlu menjalankan pipeline?"""
        return self.clipboard_due() or self.files_due()

    def clipboard_candidates(self):
        if not self.clipboard_due():
            return []
        app = self.foreground_app()
        self._handled_clip = (self._clip_seq(), app)
        out = []
        try:
            text = self.clipboard.get_text()
        except Exception:
            text = None
        if text is None:   # clipboard sedang dipegang aplikasi lain: coba lagi nanti
            self._handled_clip = None
        if text and text.strip():
            out.append({"path": "clipboard://text", "text": text, "dest_type": "chatapp",
                        "destination": app, "policy": "endpoint-chatapp-clipboard",
                        "chat_source": "clipboard", "chat_app": app})
        try:
            files = self.clipboard.get_files() or []
        except Exception:
            files = []
        for path in files:
            out.append({"path": path, "text": None, "dest_type": "chatapp",
                        "destination": app, "policy": "endpoint-chatapp-clipboard-file",
                        "chat_source": "clipboard", "chat_app": app})
        return out

    # -- file yang dibuka / folder kiriman --------------------------------
    def _processes(self):
        """[(pid, exe)] proses aplikasi chat yang sedang jalan."""
        if not HAS_PSUTIL:
            return []
        out = []
        linux = CURRENT_OS == "linux"
        me = os.getuid() if linux else None
        for p in psutil.process_iter(["pid", "name"] + (["uids"] if linux else [])):
            try:
                name = str(p.info.get("name") or "")
                if linux:
                    # CAKRA-87: hanya proses pengguna ini; nama dari cmdline/WM juga
                    uids = p.info.get("uids")
                    if uids is not None and uids.real != me:
                        continue
                    if not self.app_of(name):
                        name = linux_identity(p.info["pid"], proc=p)
                if self.app_of(name):
                    out.append((int(p.info["pid"]), name))
            except Exception:
                continue
        return out

    def _open_files(self, pid):
        try:
            return [f.path for f in psutil.Process(pid).open_files()]
        except Exception:
            return []

    def _wanted(self, path):
        ext = os.path.splitext(path)[1].lower()
        if ext in _INTERNAL_EXTS:
            return False
        return not self.exts or ext in self.exts

    def _new(self, path, old_ok=False):
        """True bila file baru/berubah sejak terakhir dikirim ke pipeline.
        old_ok: file lama juga dihitung (file pengguna yang baru dilampirkan)."""
        try:
            st = os.stat(path)
        except OSError:
            return False
        sig = (st.st_mtime, st.st_size)
        if self._seen.get(path) == sig:
            return False
        if path not in self._seen and st.st_mtime < self._since and not old_ok:
            self._seen[path] = sig     # file lama di cache: tidak dilaporkan
            return False
        self._seen[path] = sig
        if len(self._seen) > 5000:
            for k in list(self._seen)[:2500]:
                self._seen.pop(k, None)
        return True

    def cache_roots(self):
        """[(app, folder)] folder kiriman yang ada di PC ini."""
        wanted = set(self.apps.values())
        out = []
        for app, patterns in self.cache_folders.items():
            if app not in wanted:
                continue
            for pat in patterns:
                for root in sorted(glob.glob(_expand(pat))):
                    if os.path.isdir(root):
                        out.append((app, root))
        return out

    def _under(self, path, roots):
        p = os.path.normcase(os.path.abspath(path))
        return any(p.startswith(os.path.normcase(os.path.abspath(r)) + os.sep)
                   for _a, r in roots)

    def file_candidates(self, force=False):
        if self.action == "off" or not (force or self.files_due()):
            return []
        self._last_files = self._now()
        roots = self.cache_roots()
        out = []
        appdata = [r for r in (os.environ.get("LOCALAPPDATA"), os.environ.get("APPDATA")) if r]
        if CURRENT_OS == "linux":       # CAKRA-87
            appdata += [_expand(d) for d in LINUX_INTERNAL_DIRS] + ["/proc", "/dev", "/sys",
                                                                   "/usr", "/opt", "/snap"]
        for pid, exe in self.processes():
            app = self.app_of(exe)
            for path in self._open_files(pid):
                if not self._wanted(path) or self._under(path, roots):
                    continue   # folder kiriman diperiksa di bawah
                if any(os.path.normcase(path).startswith(os.path.normcase(a) + os.sep)
                       for a in appdata):
                    continue   # file internal aplikasi
                if not self._new(path, old_ok=True):
                    continue
                out.append({"path": path, "text": None, "dest_type": "chatapp",
                            "destination": app, "policy": "endpoint-chatapp-open",
                            "chat_source": "open", "chat_app": app, "chat_pid": pid})
        for app, root in roots:
            count = 0
            for dirpath, dirnames, filenames in os.walk(root):
                if dirpath[len(root):].count(os.sep) >= 4:
                    dirnames[:] = []
                for name in filenames:
                    if count >= self.max_files:
                        break
                    path = os.path.join(dirpath, name)
                    if not self._wanted(path) or not self._new(path):
                        continue
                    count += 1
                    out.append({"path": path, "text": None, "dest_type": "chatapp",
                                "destination": app, "policy": "endpoint-chatapp-cache",
                                "chat_source": "cache", "chat_app": app})
        return out

    def candidates(self):
        if self.action == "off":
            return []
        return self.clipboard_candidates() + self.file_candidates()
