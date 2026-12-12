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


# ======================================================================
# Util umum
# ======================================================================

def _list_files(root, exts=None, max_files=800, max_depth=6, skip_dirs=None):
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
            if exts:
                if os.path.splitext(name)[1].lower() not in exts:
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


# ======================================================================
# Scanner per-vektor
# ======================================================================

class ClipboardScanner:
    """Ambil isi clipboard (teks). Hanya bernilai bila ada library clipboard."""

    CHANNEL = "clipboard"

    def available(self):
        return HAS_WIN32_CLIP or HAS_PYPERCLIP

    def get_text(self):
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

    def clear(self):
        """Kosongkan clipboard (prevent). Mengembalikan True bila berhasil."""
        if HAS_WIN32_CLIP:
            try:
                win32clipboard.OpenClipboard()
                try:
                    win32clipboard.EmptyClipboard()
                finally:
                    win32clipboard.CloseClipboard()
                return True
            except Exception:
                pass
        if HAS_PYPERCLIP:
            try:
                pyperclip.copy("")
                return True
            except Exception:
                pass
        return False

    def get_files(self):
        """Daftar path file yang sedang disalin (CF_HDROP). Kosong bila tak ada."""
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

    def candidates(self):
        out = []
        text = self.get_text()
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


class RemovableScanner:
    """Pindai drive removable (USB) untuk file baru/berisi data sensitif."""

    CHANNEL = "removable"
    POLICY = "endpoint-usb-write"

    def __init__(self, exts=None, max_files=800):
        self.exts = exts
        self.max_files = max_files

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
            for path in _list_files(drive, exts=self.exts, max_files=self.max_files):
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
                    })
        except Exception:
            return []
        return out

    def candidates(self):
        out = []
        spool_dir = self._spool_dir()
        for job in self.jobs():
            doc = job["document"]
            job_id = job["job_id"]
            text = doc  # nama dokumen selalu tersedia; isi spool dibaca bila ada
            spl = os.path.join(spool_dir, "%d.SPL" % job_id)
            if os.path.isfile(spl):
                try:
                    with open(spl, "rb") as f:
                        raw = f.read(self.MAX_SPOOL_BYTES)
                    # teks ASCII + Unicode (spool sering menyimpan UTF-16)
                    text = (doc + "\n" + raw.decode("latin-1", "ignore")
                            + "\n" + raw.decode("utf-16-le", "ignore"))
                except Exception:
                    pass
            out.append({
                "path": spl if os.path.isfile(spl) else "printjob://%d" % job_id,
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
    def suspend(printer, job_id):
        """Suspend job print (prevent). True bila berhasil."""
        if CURRENT_OS != "windows" or not printer or not job_id:
            return False
        try:
            import win32print
            handle = win32print.OpenPrinter(printer)
            try:
                win32print.SetJob(handle, int(job_id), 0, None,
                                  win32print.JOB_CONTROL_SUSPEND)
                return True
            finally:
                win32print.ClosePrinter(handle)
        except Exception:
            return False


class CloudScanner:
    """Pindai folder sinkronisasi cloud (OneDrive, Google Drive, Dropbox, dsb.)."""

    CHANNEL = "cloud"
    POLICY = "endpoint-cloud-sync"

    DEFAULT_ROOTS = [
        "OneDrive", "OneDrive - Personal", "Google Drive", "GoogleDrive",
        "Dropbox", "Box", "Box Sync", "iCloudDrive", "Nextcloud", "Seafile",
    ]

    def __init__(self, extra_roots=None, exts=None, max_files=800):
        self.extra = list(extra_roots or [])
        self.exts = exts
        self.max_files = max_files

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
            for path in _list_files(root, exts=self.exts, max_files=self.max_files):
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

    def __init__(self, extra_roots=None, exts=None, max_files=800):
        self.extra = list(extra_roots or [])
        self.exts = exts
        self.max_files = max_files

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
            for path in _list_files(root, exts=self.exts, max_files=self.max_files):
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

    def __init__(self, watch_paths, exts=None, max_files=800):
        self.watch_paths = [p for p in (watch_paths or []) if p]
        self.exts = exts
        self.max_files = max_files

    def roots(self):
        return [p for p in self.watch_paths if os.path.isdir(p)]

    def candidates(self):
        out = []
        for root in self.watch_paths:
            if not os.path.isdir(root):
                continue
            for path in _list_files(root, exts=self.exts, max_files=self.max_files):
                out.append({
                    "path": path,
                    "text": None,
                    "dest_type": "local",
                    "destination": root,
                    "policy": self.POLICY,
                })
        return out


# ======================================================================
# USB write-protect nyata (Windows registry) — port dari OSEndpointEnforcer
# ======================================================================

class UsbWriteProtect:
    """Terapkan/cabut write-protect USB via registry Windows (butuh admin)."""

    KEY = r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies"
    VALUE = "WriteProtect"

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
