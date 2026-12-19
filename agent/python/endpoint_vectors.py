#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 ENDPOINT VECTORS — pemindaian 6 vektor DLP di endpoint (port dari agen lama)
==============================================================================

Menyediakan pemindai untuk vektor endpoint yang sama dengan agent PowerShell
lama (CakraDlpAgent.ps1), dalam Python murni:

  - clipboard : teks/file yang baru disalin
  - removable : media USB yang baru ditancap / file baru di dalamnya
  - print     : dokumen di antrean print spooler
  - cloud     : folder sync (OneDrive, Google Drive, Dropbox, dsb.)
  - network   : share jaringan ter-map
  - local     : watch paths (folder yang dipantau)

Setiap scanner mengembalikan daftar "kandidat" berupa dict {path, text, dest_type,
destination, policy} yang kemudian diinspeksi ContentInspector dan, bila positif,
dibentuk jadi event oleh CakraShipper.build_event.

Dirancang lintas platform dengan degradasi halus: fitur yang butuh OS tertentu
(clipboard, print spooler) hanya aktif di Windows; di OS lain scanner mengembalikan
daftar kosong tanpa error. Tidak ada dependency wajib di luar stdlib; fitur yang
butuh library opsional (clipboard via pywin32/pyperclip) dinonaktifkan bila lib
tidak ada.

CATATAN: jalankan hanya pada sistem yang berwenang Anda kelola.
==============================================================================
"""

import os
import re
import glob
import time
import platform
import subprocess

CURRENT_OS = platform.system().lower()  # "windows" | "linux" | "darwin"

# Library opsional untuk clipboard Windows
try:
    if CURRENT_OS == "windows":
        import win32clipboard  # pywin32
        HAS_WIN32_CLIP = True
    else:
        HAS_WIN32_CLIP = False
except ImportError:
    HAS_WIN32_CLIP = False

try:
    import pyperclip  # fallback lintas platform
    HAS_PYPERCLIP = True
except ImportError:
    HAS_PYPERCLIP = False

try:
    if CURRENT_OS == "windows":
        import win32gui  # foreground window untuk konteks clipboard
        import win32process  # hwnd -> pid
        HAS_WIN32_CTX = True
    else:
        HAS_WIN32_CTX = False
except ImportError:
    HAS_WIN32_CTX = False

try:
    import ctypes  # GetClipboardSequenceNumber untuk mendeteksi perubahan
    HAS_CTYPES = True
except ImportError:
    HAS_CTYPES = False

try:
    import psutil  # daftar proses + file yang sedang dibuka Office/PDF reader
    HAS_PSUTIL = True
except ImportError:    HAS_PSUTIL = False

# CAKRA-87: clipboard Linux (X11 / XWayland / wl-clipboard) di sesi pengguna,
# lewat linux_desktop. Jalur Windows tidak berubah.
IS_LINUX = CURRENT_OS == "linux"


def _linux_clip():
    """Backend clipboard sesi Linux (linux_desktop.clipboard()) atau None."""
    if not IS_LINUX:
        return None
    try:
        import linux_desktop
        return linux_desktop.clipboard()
    except Exception:
        return None


# ======================================================================
# Util umum
# ======================================================================

DOTFILE_NAMES = {
    ".env", ".npmrc", ".pypirc", ".netrc", ".git-credentials", ".htpasswd",
    ".pgpass", ".my.cnf", ".bash_history", ".zsh_history", ".aws", ".azure",
}


def _list_files(root, exts=None, max_files=800, max_depth=6, skip_dirs=None,
                include_unknown=False):
    """Iterasi file di bawah root dengan batas kedalaman & jumlah (anti-hang)."""
    skip = {".git", "node_modules", "__pycache__", ".venv", "venv",
            "$recycle.bin", "system volume information"}
    if skip_dirs:
        skip |= {s.lower() for s in skip_dirs}
    out = []
    root = os.path.abspath(root)
    base_depth = root.rstrip(os.sep).count(os.sep)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d.lower() not in skip
                       and not d.startswith(".")]
        depth = dirpath.count(os.sep) - base_depth
        if depth > max_depth:
            dirnames[:] = []
            continue
        for name in filenames:
            if len(out) >= max_files:
                return out
            if exts and not include_unknown:
                ext = os.path.splitext(name)[1].lower()
                if ext not in exts and name.lower() not in DOTFILE_NAMES:
                    continue
            out.append(os.path.join(dirpath, name))
    return out


def _read_head(path, limit=256 * 1024):
    """Baca potongan awal file teks; None bila gagal."""
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read(limit)
    except Exception:
        return None


def _strip_html_clipboard(raw):
    """CF_HTML -> text; cukup untuk inspeksi NIK/token di clipboard browser."""
    text = str(raw or "")
    lower = text.lower()
    start = lower.find("<html")
    if start >= 0:
        text = text[start:]
    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    try:
        import html as _html
        text = _html.unescape(text)
    except Exception:
        pass
    return re.sub(r"\s+", " ", text).strip()


def _strip_rtf_clipboard(raw):
    """RTF -> text kasar; menjaga kata, membuang control word/formatting."""
    text = str(raw or "")
    text = re.sub(
        r"\\'([0-9a-fA-F]{2})",
        lambda m: bytes([int(m.group(1), 16)]).decode("cp1252", "replace"),
        text)
    text = re.sub(r"\\[a-zA-Z]+-?\d* ?", " ", text)
    text = text.replace("{", " ").replace("}", " ").replace("\\", " ")
    return re.sub(r"\s+", " ", text).strip()


# ======================================================================
# Scanner per-vektor
# ======================================================================

class ClipboardScanner:
    """Ambil isi clipboard (teks). Hanya bernilai bila ada library clipboard."""

    CHANNEL = "clipboard"
    # CAKRA-81: loop --clipboard-watch (tiap 2 detik) hanya memeriksa clipboard
    # yang berubah (GetClipboardSequenceNumber), bukan isi yang sama berulang.
    only_changes = False
    _last_seq = None

    def available(self):
        if _linux_clip() is not None:
            return True
        return HAS_WIN32_CLIP or HAS_PYPERCLIP

    def get_text(self):
        if _linux_clip() is not None:
            return self._linux_text()
        if HAS_WIN32_CLIP:
            try:
                win32clipboard.OpenClipboard()
                try:
                    if win32clipboard.IsClipboardFormatAvailable(win32clipboard.CF_UNICODETEXT):
                        data = win32clipboard.GetClipboardData(win32clipboard.CF_UNICODETEXT)
                        return str(data)
                    if win32clipboard.IsClipboardFormatAvailable(win32clipboard.CF_TEXT):
                        data = win32clipboard.GetClipboardData(win32clipboard.CF_TEXT)
                        return data.decode("mbcs", "replace")
                    # Browser/Office sering tidak mengisi CF_UNICODETEXT; ambil
                    # representasi HTML/RTF agar konten tetap bisa diinspeksi.
                    for fmt_name, converter in (
                            ("HTML Format", _strip_html_clipboard),
                            ("Rich Text Format", _strip_rtf_clipboard)):
                        try:
                            fmt = win32clipboard.RegisterClipboardFormat(fmt_name)
                        except Exception:
                            continue
                        if win32clipboard.IsClipboardFormatAvailable(fmt):
                            data = win32clipboard.GetClipboardData(fmt)
                            if isinstance(data, bytes):
                                data = data.decode("utf-8", "replace")
                            text = converter(data)
                            if text:
                                return text
                finally:
                    win32clipboard.CloseClipboard()
            except Exception:
                return None
        if HAS_PYPERCLIP:
            try:
                return pyperclip.paste()
            except Exception:
                return None
        return None

    def clear(self, tries=10, wait=0.05):
        """Kosongkan clipboard (prevent). Mengembalikan True bila berhasil.
        CAKRA-81: OpenClipboard gagal selama aplikasi lain sedang memegang
        clipboard (mis. tepat setelah Ctrl+C di Office), jadi dicoba ulang."""
        if _linux_clip() is not None:
            return self._linux_clear()
        if HAS_WIN32_CLIP:
            for _ in range(max(1, tries)):
                try:
                    win32clipboard.OpenClipboard()
                except Exception:
                    time.sleep(wait)
                    continue
                try:
                    win32clipboard.EmptyClipboard()
                    return True
                except Exception:
                    pass
                finally:
                    try:
                        win32clipboard.CloseClipboard()
                    except Exception:
                        pass
                time.sleep(wait)
        if HAS_PYPERCLIP:
            try:
                pyperclip.copy("")
                return True
            except Exception:
                pass
        return False

    def context(self):
        """Konteks clipboard tanpa menyimpan isinya (B8).

        Mengembalikan {"sequence": int, "source_pid": int|None,
        "source_app": str, "source_title": str} — angka sequence untuk deteksi
        perubahan dan foreground window sebagai perkiraan aplikasi sumber.
        Tidak pernah mengembalikan teks clipboard.
        """
        ctx = {"sequence": None, "source_pid": None, "source_app": "",
               "source_title": ""}
        if _linux_clip() is not None:
            return self._linux_context(ctx)
        if CURRENT_OS == "windows" and HAS_CTYPES:
            try:
                ctx["sequence"] = int(ctypes.windll.user32.GetClipboardSequenceNumber())
            except Exception:
                pass
        if CURRENT_OS == "windows" and HAS_WIN32_CTX:
            try:
                hwnd = win32gui.GetForegroundWindow()
                if hwnd:
                    ctx["source_title"] = str(win32gui.GetWindowText(hwnd) or "")
                    _tid, pid = win32process.GetWindowThreadProcessId(hwnd)
                    ctx["source_pid"] = int(pid) if pid else None
                    if HAS_PSUTIL and ctx["source_pid"]:
                        try:
                            ctx["source_app"] = str(
                                psutil.Process(ctx["source_pid"]).name() or "")
                        except Exception:
                            pass
            except Exception:
                pass
        return ctx

    def get_files(self):
        """Daftar path file yang sedang disalin (CF_HDROP). Kosong bila tak ada."""
        if _linux_clip() is not None:
            return self._linux_files()
        if not HAS_WIN32_CLIP:
            return []
        try:
            win32clipboard.OpenClipboard()
            try:
                if win32clipboard.IsClipboardFormatAvailable(win32clipboard.CF_HDROP):
                    data = win32clipboard.GetClipboardData(win32clipboard.CF_HDROP)
                    if isinstance(data, str):
                        return [data]
                    return [str(p) for p in data if p]
            finally:
                win32clipboard.CloseClipboard()
        except Exception:
            pass
        return []

    def sequence(self):
        """Nomor urut clipboard Windows; Linux: lihat _linux_sequence. None di OS lain."""
        if _linux_clip() is not None:
            return self._linux_sequence()
        if CURRENT_OS == "windows" and HAS_CTYPES:
            try:
                return int(ctypes.windll.user32.GetClipboardSequenceNumber())
            except Exception:
                return None
        return None

    def candidates(self):
        out = []
        if self.only_changes:
            seq = self.sequence()
            if seq is not None and seq == self._last_seq:
                return out
            self._last_seq = seq
        text = self.get_text()
        if text is None:   # clipboard sedang dipegang aplikasi lain: coba lagi nanti
            self._last_seq = None
        if text and text.strip():
            out.append({
                "path": "clipboard://text",
                "text": text,
                "dest_type": "clipboard",
                "destination": "clipboard",
                "policy": "endpoint-clipboard-text",
            })
        # file yang disalin lewat Explorer: inspeksi isinya, bukan hanya namanya
        for path in self.get_files():
            out.append({
                "path": path,
                "text": None,
                "dest_type": "clipboard",
                "destination": "clipboard",
                "policy": "endpoint-clipboard-file",
            })
        return out


    # -- CAKRA-87: Linux (sesi pengguna) ---------------------------------
    # Isi dibaca lewat linux_desktop (python-xlib di X11/XWayland, wl-paste di
    # Wayland dengan data-control, xclip/xsel sebagai cadangan). Dikosongkan =
    # agent menjadi pemilik clipboard dan menolak setiap tempel.
    def _linux_text(self):
        try:
            res = _linux_clip().get_text()
        except Exception:
            return None
        if res is None:
            return None
        text, target = res
        if target == "text/html":
            return _strip_html_clipboard(text)
        return text

    def _linux_files(self):
        try:
            return [p for p in (_linux_clip().get_files() or []) if p]
        except Exception:
            return []

    def _linux_clear(self):
        try:
            return bool(_linux_clip().clear())
        except Exception:
            return False

    def _linux_sequence(self):
        try:
            return _linux_clip().sequence()
        except Exception:
            return None

    def _linux_context(self, ctx):
        ctx["sequence"] = self._linux_sequence()
        try:
            import linux_desktop
            pid, names = linux_desktop.foreground()
            ctx["source_pid"] = pid
            ctx["source_title"] = " ".join(names)[:120]
            if HAS_PSUTIL and pid:
                ctx["source_app"] = str(psutil.Process(pid).name() or "")
        except Exception:
            pass
        return ctx


class RemovableScanner:
    """Pindai drive removable (USB) untuk file baru/berisi data sensitif."""

    CHANNEL = "removable"
    POLICY = "endpoint-usb-write"

    def __init__(self, exts=None, max_files=800, include_unknown=False):
        self.exts = exts
        self.max_files = max_files
        self.include_unknown = include_unknown

    def roots(self):
        return self.list_drives()

    @staticmethod
    def list_drives():
        """Daftar root drive removable. Hanya media lepas yang relevan.

        Windows : drive bertipe DRIVE_REMOVABLE (USB).
        POSIX   : /media/<user>/<label> dan /run/media/<user>/<label> saja.
                  /mnt dan / secara sengaja TIDAK dipindai — di WSL/VM itu sering
                  berisi mount disk host (mis. /mnt/c) yang akan memindai seluruh
                  filesystem Windows. Itu bukan "media removable".
        """
        drives = []
        if CURRENT_OS == "windows":
            try:
                import ctypes
                DRIVE_REMOVABLE = 2
                bitmask = ctypes.windll.kernel32.GetLogicalDrives()
                for i in range(26):
                    if bitmask & (1 << i):
                        letter = "%s:\\" % chr(65 + i)
                        dtype = ctypes.windll.kernel32.GetDriveTypeW(letter)
                        if dtype == DRIVE_REMOVABLE:
                            drives.append(letter)
            except Exception:
                pass
        elif CURRENT_OS == "linux":
            # CAKRA-65: daemon berjalan sebagai root, jadi /media/<user> milik
            # pengguna yang login tidak bisa ditebak dari getpass. Mount USB
            # dibaca dari /proc/mounts + sysfs (disk di bus USB / removable),
            # ditambah mount di /media/<siapa pun>/<label> (fallback tanpa sysfs).
            try:
                import cakra_platform
                for m in cakra_platform.removable_mounts():
                    if m["mount"] not in drives:
                        drives.append(m["mount"])
                for mp in cakra_platform.media_mounts():
                    if mp not in drives and os.path.isdir(mp):
                        drives.append(mp)
            except Exception:
                pass
        elif CURRENT_OS == "darwin":
            # CAKRA-86: volume USB di /Volumes/<label> dari diskutil (disk boot,
            # disk image .dmg dan volume sistem tidak ikut)
            try:
                import cakra_platform
                for m in cakra_platform.mac_removable_volumes():
                    if m["mount"] not in drives:
                        drives.append(m["mount"])
            except Exception:
                pass
        else:
            import getpass
            try:
                user = getpass.getuser()
            except Exception:
                user = ""
            bases = [os.path.join("/media", user)] if user else []
            if user:
                bases.append(os.path.join("/run", "media", user))
            bases.append("/media")
            for base in bases:
                if not os.path.isdir(base):
                    continue
                try:
                    for d in os.listdir(base):
                        full = os.path.join(base, d)
                        # hanya mount point yang benar-benar ter-mount dan bisa dibaca
                        if os.path.isdir(full) and os.path.ismount(full):
                            drives.append(full)
                except Exception:
                    continue
        return drives

    def candidates(self):
        out = []
        for drive in self.list_drives():
            for path in _list_files(drive, exts=self.exts,
                                    max_files=self.max_files,
                                    include_unknown=self.include_unknown):
                out.append({
                    "path": path,
                    "text": None,  # dibaca nanti oleh inspector.extract_text
                    "dest_type": "removable",
                    "destination": drive,
                    "policy": self.POLICY,
                })
        return out


class PrintScanner:
    """
    Vektor print spool.

    Windows: enumerasi job aktif via win32print (printer, job id, nama dokumen),
    lalu inspeksi isi file spool .SPL bila tersedia (maks 2 MB). Ini meniru
    agent PowerShell lama yang membaca event PrintService 307 + isi spool.
    OS lain: tidak tersedia.
    """

    CHANNEL = "print"
    SPOOL_DIR = r"\Windows\System32\spool\PRINTERS"
    MAX_SPOOL_BYTES = 2 * 1024 * 1024
    MAX_XPS_BYTES = 8 * 1024 * 1024   # total isi halaman XPS yang dibaca
    # CAKRA-81: nilai winspool.h. JOB_CONTROL_SUSPEND yang dipakai dulu tidak ada
    # di win32print, jadi "suspend" selalu gagal diam-diam.
    JOB_CONTROL_PAUSE = 1
    JOB_CONTROL_RESUME = 2
    JOB_CONTROL_CANCEL = 3
    JOB_CONTROL_DELETE = 5
    JOB_STATUS_SPOOLING = 0x8
    JOB_STATUS_DELETING = 0x4
    POOL_FRESH_SECONDS = 120

    def available(self):
        if CURRENT_OS != "windows":
            return False
        try:
            import win32print  # noqa: F401
            return True
        except ImportError:
            return os.path.isdir(self._spool_dir())

    @staticmethod
    def _spool_dir():
        windir = os.environ.get("WINDIR", r"C:\Windows").rstrip("\\/")
        return windir + PrintScanner.SPOOL_DIR

    def jobs(self):
        """Daftar job print aktif (Windows + pywin32). List kosong bila tak tersedia."""
        if CURRENT_OS != "windows":
            return []
        try:
            import win32print
        except ImportError:
            return []
        out = []
        try:
            flags = win32print.PRINTER_ENUM_LOCAL | win32print.PRINTER_ENUM_CONNECTIONS
            for entry in win32print.EnumPrinters(flags, None, 2):
                printer = entry[2]
                try:
                    handle = win32print.OpenPrinter(printer)
                except Exception:
                    continue
                try:
                    try:
                        jobs = win32print.EnumJobs(handle, 0, -1, 2)
                    except Exception:
                        jobs = []
                finally:
                    try:
                        win32print.ClosePrinter(handle)
                    except Exception:
                        pass
                for job in jobs:
                    out.append({
                        "printer": printer,
                        "job_id": int(job.get("JobId") or 0),
                        "document": str(job.get("pDocument") or ""),
                        "owner": str(job.get("pUserName") or ""),
                        "status": int(job.get("Status") or 0),
                    })
        except Exception:
            return []
        return out

    @classmethod
    def spool_file(cls, spool_dir, job_id, active_jobs=1, now=None):
        """File .SPL milik job. Windows menamai 00012.SPL (5 digit); sejak Windows 8
        spooler bisa memakai file pool FPnnnnn.SPL yang tidak memuat JobId: bila
        hanya satu job aktif, file .SPL terbaru (< 2 menit) yang dipakai."""
        for name in ("%05d.SPL" % job_id, "%d.SPL" % job_id):
            p = os.path.join(spool_dir, name)
            if os.path.isfile(p):
                return p
        if active_jobs != 1:
            return ""
        now = time.time() if now is None else now
        best, best_m = "", 0.0
        try:
            for name in os.listdir(spool_dir):
                if not name.upper().endswith(".SPL"):
                    continue
                p = os.path.join(spool_dir, name)
                try:
                    m = os.path.getmtime(p)
                except OSError:
                    continue
                if now - m <= cls.POOL_FRESH_SECONDS and m > best_m:
                    best, best_m = p, m
        except OSError:
            return ""
        return best

    @classmethod
    def spool_text(cls, path):
        """Teks dari file spool: EMF/RAW (ASCII + UTF-16) atau XPS (zip; atribut
        UnicodeString di halaman .fpage)."""
        with open(path, "rb") as f:
            head = f.read(4)
        if head.startswith(b"PK"):
            import zipfile
            parts, total = [], 0
            with zipfile.ZipFile(path) as z:
                for info in z.infolist():
                    if not info.filename.lower().endswith(".fpage"):
                        continue
                    if total + info.file_size > cls.MAX_XPS_BYTES:
                        break
                    total += info.file_size
                    raw = z.read(info).decode("utf-8", "ignore")
                    parts.extend(re.findall(r'UnicodeString="([^"]*)"', raw))
            return "\n".join(parts)
        with open(path, "rb") as f:
            raw = f.read(cls.MAX_SPOOL_BYTES)
        return raw.decode("latin-1", "ignore") + "\n" + raw.decode("utf-16-le", "ignore")

    def candidates(self):
        out = []
        spool_dir = self._spool_dir()
        jobs = self.jobs()
        for job in jobs:
            doc = job["document"]
            job_id = job["job_id"]
            text = doc  # nama dokumen selalu tersedia; isi spool dibaca bila ada
            spl = self.spool_file(spool_dir, job_id, active_jobs=len(jobs))
            if spl:
                try:
                    text = doc + "\n" + self.spool_text(spl)
                except Exception:
                    pass
            out.append({
                "path": spl or "printjob://%d" % job_id,
                "text": text,
                "dest_type": "print",
                "destination": job["printer"],
                "policy": "endpoint-print-spool",
                "printer": job["printer"],
                "job_id": job_id,
                "document": doc,
            })
        # fallback: file spool tanpa job info (mis. pywin32 tidak ada)
        if not out and os.path.isdir(spool_dir):
            try:
                for name in os.listdir(spool_dir):
                    if not name.lower().endswith(".spl"):
                        continue
                    path = os.path.join(spool_dir, name)
                    try:
                        with open(path, "rb") as f:
                            raw = f.read(self.MAX_SPOOL_BYTES)
                    except Exception:
                        continue
                    text = (raw.decode("latin-1", "ignore") + "\n"
                            + raw.decode("utf-16-le", "ignore"))
                    out.append({
                        "path": path, "text": text, "dest_type": "print",
                        "destination": "print-spool", "policy": "endpoint-print-spool",
                        "printer": "", "job_id": 0, "document": name,
                    })
            except Exception:
                pass
        return out

    @staticmethod
    def _set_job(printer, job_id, command):
        """SetJob(level 0, command). Coba dengan hak admin printer dulu (service
        SYSTEM / task admin), lalu hak biasa (job milik pengguna sendiri)."""
        if CURRENT_OS != "windows" or not printer or not job_id:
            return False
        try:
            import win32print
        except ImportError:
            return False
        access = [{"DesiredAccess": getattr(win32print, "PRINTER_ALL_ACCESS", 0xF000C)}, None]
        for defaults in access:
            try:
                handle = win32print.OpenPrinter(printer, defaults) if defaults \
                    else win32print.OpenPrinter(printer)
            except Exception:
                continue
            try:
                win32print.SetJob(handle, int(job_id), 0, None, int(command))
                return True
            except Exception:
                continue
            finally:
                try:
                    win32print.ClosePrinter(handle)
                except Exception:
                    pass
        return False

    @classmethod
    def pause(cls, printer, job_id):
        return cls._set_job(printer, job_id, cls.JOB_CONTROL_PAUSE)

    @classmethod
    def resume(cls, printer, job_id):
        return cls._set_job(printer, job_id, cls.JOB_CONTROL_RESUME)

    @classmethod
    def cancel(cls, printer, job_id):
        """Batalkan job print (prevent). DELETE dulu (job dibuang dari antrean),
        CANCEL sebagai cadangan. True bila berhasil."""
        return (cls._set_job(printer, job_id, cls.JOB_CONTROL_DELETE)
                or cls._set_job(printer, job_id, cls.JOB_CONTROL_CANCEL))

    @classmethod
    def suspend(cls, printer, job_id):
        """Nama lama (2.4-2.8); sejak CAKRA-81 job dibatalkan."""
        return cls.cancel(printer, job_id)


class CloudScanner:
    """Pindai folder sinkronisasi cloud (OneDrive, Google Drive, Dropbox, dsb.)."""

    CHANNEL = "cloud"
    POLICY = "endpoint-cloud-sync"

    DEFAULT_ROOTS = [
        "OneDrive", "OneDrive - Personal", "Google Drive", "GoogleDrive",
        "Dropbox", "Box", "Box Sync", "iCloudDrive", "Nextcloud", "Seafile",
    ]

    def __init__(self, extra_roots=None, exts=None, max_files=800,
                 include_unknown=False):
        self.extra = list(extra_roots or [])
        self.exts = exts
        self.max_files = max_files
        self.include_unknown = include_unknown

    def roots(self):
        home = os.path.expanduser("~")
        roots = []
        for name in self.DEFAULT_ROOTS + self.extra:
            p = os.path.join(home, name)
            if os.path.isdir(p):
                roots.append(p)
        # path absolut yang dikonfigurasi eksplisit
        for p in self.extra:
            if os.path.isabs(p) and os.path.isdir(p) and p not in roots:
                roots.append(p)
        return roots

    def candidates(self):
        out = []
        for root in self.roots():
            for path in _list_files(root, exts=self.exts,
                                    max_files=self.max_files,
                                    include_unknown=self.include_unknown):
                out.append({
                    "path": path,
                    "text": None,
                    "dest_type": "cloud",
                    "destination": root,
                    "policy": self.POLICY,
                })
        return out


class NetworkScanner:
    """Pindai share jaringan ter-map (Windows mapped drive / POSIX mount)."""

    CHANNEL = "network"
    POLICY = "endpoint-network-share"

    def __init__(self, extra_roots=None, exts=None, max_files=800,
                 include_unknown=False):
        self.extra = list(extra_roots or [])
        self.exts = exts
        self.max_files = max_files
        self.include_unknown = include_unknown

    def roots(self):
        roots = list(self.extra)
        if CURRENT_OS == "windows":
            try:
                import ctypes
                DRIVE_REMOTE = 4
                bitmask = ctypes.windll.kernel32.GetLogicalDrives()
                for i in range(26):
                    if bitmask & (1 << i):
                        letter = "%s:\\" % chr(65 + i)
                        if ctypes.windll.kernel32.GetDriveTypeW(letter) == DRIVE_REMOTE:
                            roots.append(letter)
            except Exception:
                pass
        else:
            # heuristik: mount cifs/nfs di /proc/mounts
            try:
                with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        parts = line.split()
                        if len(parts) >= 3 and parts[2] in ("cifs", "nfs", "nfs4", "smbfs"):
                            roots.append(parts[1])
            except Exception:
                pass
        # unik + hanya yang ada
        seen = []
        for r in roots:
            if r and os.path.exists(r) and r not in seen:
                seen.append(r)
        return seen

    def candidates(self):
        out = []
        for root in self.roots():
            for path in _list_files(root, exts=self.exts,
                                    max_files=self.max_files,
                                    include_unknown=self.include_unknown):
                out.append({
                    "path": path,
                    "text": None,
                    "dest_type": "network",
                    "destination": root,
                    "policy": self.POLICY,
                })
        return out


class WatchPathScanner:
    """Pindai watch paths (folder yang dipantau eksplisit)."""

    CHANNEL = "local"
    POLICY = "endpoint-watch-path"

    def __init__(self, watch_paths, exts=None, max_files=800,
                 include_unknown=False, unknown_roots=None):
        self.watch_paths = [p for p in (watch_paths or []) if p]
        self.exts = exts
        self.max_files = max_files
        self.include_unknown = include_unknown
        # Folder canary harus melihat nama/ekstensi apa pun; file yang di-rename
        # tidak boleh lolos hanya karena ekstensinya tidak ada di whitelist.
        self.unknown_roots = {os.path.normcase(os.path.abspath(p))
                              for p in (unknown_roots or []) if p}

    def roots(self):
        return [p for p in self.watch_paths if os.path.isdir(p)]

    def candidates(self):
        out = []
        for root in self.watch_paths:
            if not os.path.isdir(root):
                continue
            unknown = (self.include_unknown
                       or os.path.normcase(os.path.abspath(root)) in self.unknown_roots)
            for path in _list_files(root, exts=self.exts,
                                    max_files=self.max_files,
                                    include_unknown=unknown):
                out.append({
                    "path": path,
                    "text": None,
                    "dest_type": "local",
                    "destination": root,
                    "policy": self.POLICY,
                })
        return out


class DocumentProcessScanner:
    """Deteksi dokumen Office/PDF yang sedang dibuka proses editor.

    Word/Excel/PowerPoint/PDF reader memegang handle file dokumen. Scanner ini
    membaca daftar open_files + command line proses, sehingga file yang sedang
    dibuka ikut diinspeksi tanpa menunggu file berubah di disk.
    """

    CHANNEL = "document"
    PROCESS_NAMES = {
        "winword.exe", "excel.exe", "powerpnt.exe",
        "acrord32.exe", "acrobat.exe", "foxitpdfreader.exe",
        "foxitpdfeditor.exe", "sumatrapdf.exe", "wordpad.exe",
        "wps.exe", "et.exe", "wpp.exe", "soffice.bin",
    }

    def __init__(self, exts=None):
        self.exts = tuple(e.lower() for e in (exts or ()))
        if not self.exts:
            self.exts = (".docx", ".doc", ".xlsx", ".xls", ".pptx", ".ppt", ".pdf")

    def candidates(self):
        out = []
        if not HAS_PSUTIL:
            return out
        seen = set()
        try:
            procs = psutil.process_iter(["pid", "name", "open_files", "cmdline"])
        except Exception:
            return out
        for proc in procs:
            try:
                info = proc.info or {}
                name = str(info.get("name") or "").lower()
                if name not in self.PROCESS_NAMES:
                    continue
                paths = []
                for f in info.get("open_files") or []:
                    paths.append(getattr(f, "path", "") or "")
                for arg in info.get("cmdline") or []:
                    if isinstance(arg, str):
                        paths.append(arg)
                for raw in paths:
                    path = str(raw).strip().strip('"')
                    if not path or path.lower().startswith("~$"):
                        continue
                    if not path.lower().endswith(self.exts):
                        continue
                    if not os.path.isfile(path):
                        continue
                    key = os.path.normcase(os.path.abspath(path))
                    if key in seen:
                        continue
                    seen.add(key)
                    out.append({
                        "path": path,
                        "text": None,
                        "dest_type": "local",
                        "destination": name,
                        "policy": "endpoint-document-open",
                    })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            except Exception:
                continue
        return out


# ======================================================================
# USB write-protect nyata (Windows registry) — port dari OSEndpointEnforcer
# ======================================================================

class UsbWriteProtect:
    """Terapkan/cabut write-protect USB via registry Windows (butuh admin).

    Ownership state disimpan di file JSON (usb_state_path) supaya uninstaller
    bisa membedakan "registry yang kami pasang" dari policy lain; kami TIDAK
    auto-unblock saat crash — itu membuka jalan data keluar.
    """

    KEY = r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies"
    VALUE = "WriteProtect"
    _state_path = None

    @classmethod
    def set_state_path(cls, path):
        cls._state_path = path

    @classmethod
    def _record_state(cls, block):
        if not cls._state_path:
            return
        try:
            import json
            import time as _time
            os.makedirs(os.path.dirname(cls._state_path), exist_ok=True)
            with open(cls._state_path, "w", encoding="utf-8") as fh:
                json.dump({"owned": bool(block), "block": bool(block),
                           "ts": int(_time.time())}, fh)
        except Exception:
            pass

    @classmethod
    def owned_state(cls):
        if not cls._state_path or not os.path.exists(cls._state_path):
            return None
        try:
            import json
            with open(cls._state_path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            return None

    @staticmethod
    def available():
        return CURRENT_OS == "windows"

    @classmethod
    def set(cls, block: bool):
        if not cls.available():
            return {"status": "skipped", "detail": "bukan Windows"}
        try:
            import winreg
            key = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, cls.KEY, 0,
                                     winreg.KEY_SET_VALUE)
            try:
                winreg.SetValueEx(key, cls.VALUE, 0, winreg.REG_DWORD, 1 if block else 0)
            finally:
                winreg.CloseKey(key)
            cls._record_state(block)
            return {"status": "ok",
                    "detail": "USB write-protect %s" % ("AKTIF" if block else "nonaktif")}
        except PermissionError:
            return {"status": "error",
                    "detail": "butuh Administrator untuk mengubah registry USB"}
        except Exception as e:
            return {"status": "error", "detail": str(e)}

    @classmethod
    def get(cls):
        if not cls.available():
            return None
        try:
            import winreg
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, cls.KEY, 0,
                                 winreg.KEY_READ)
            try:
                val, _ = winreg.QueryValueEx(key, cls.VALUE)
                return bool(val)
            finally:
                winreg.CloseKey(key)
        except Exception:
            return None

    @classmethod
    def status(cls):
        """dict: {available, write_protect, owned, block, ts} — honest state."""
        current = cls.get()
        owned = cls.owned_state() or {}
        return {
            "available": cls.available(),
            "write_protect": current,
            "owned": bool(owned.get("owned", False)),
            "block": bool(owned.get("block", False)),
            "ts": int(owned.get("ts") or 0),
        }
