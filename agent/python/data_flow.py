#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Where a file comes from and where it goes (CAKRA-32, agent half).

- file_sha256(): content hash, bounded by size, cached on (size, mtime).
- OriginIndex: small local index "hash -> places this PC has seen the file".
  A copy that shows up on USB, in a cloud folder or on a share gets the earlier
  place as origin; a file that shows up in a watched folder after being seen on
  USB comes in from removable media.
- usb_details(), share_of(), cloud_details(): destination details. Windows
  APIs (kernel32, WMI through pywin32, registry) are used when present; every
  lookup falls back to "" instead of failing.
- zone_identifier(): source URL of a downloaded file (NTFS Zone.Identifier).
- FlowWatcher: file system notifications (watchdog, ReadDirectoryChangesW on
  Windows) so a short copy to USB is seen within seconds. The interval scan
  stays as a safety net.

Nothing here reads or sends file contents; only hashes, paths and device names.
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import platform
import re
import sys
import threading
import time
from collections import OrderedDict

CURRENT_OS = platform.system().lower()

try:
    from watchdog.observers import Observer as _Observer
    from watchdog.events import FileSystemEventHandler as _Handler
    HAS_WATCHDOG = True
except ImportError:  # interval scan only
    _Observer = None
    _Handler = object
    HAS_WATCHDOG = False

# Kinds of place a file can be seen in (same names as destination_type).
SOURCE_KINDS = ("local", "network", "cloud", "removable")
# Which earlier place names the origin best: for an outgoing copy the PC's own
# folders, for an incoming file the removable media it came from.
_PREF_OUT = {"local": 3, "network": 2, "cloud": 2, "removable": 1}
_PREF_IN = {"removable": 3, "network": 2, "cloud": 2}


# ======================================================================
# Hash
# ======================================================================

class HashCache:
    """sha256 per path, recomputed only when size or mtime changes."""

    def __init__(self, max_bytes: int, max_entries: int = 20000):
        self.max_bytes = int(max_bytes)
        self.max_entries = int(max_entries)
        self._cache: OrderedDict = OrderedDict()
        self.computed = 0  # for tests and measurements

    def get(self, path) -> str:
        try:
            st = os.stat(path)
        except OSError:
            return ""
        if st.st_size > self.max_bytes:
            return ""
        key = os.path.normcase(os.path.abspath(path))
        stamp = (st.st_size, int(st.st_mtime_ns))
        hit = self._cache.get(key)
        if hit and hit[0] == stamp:
            self._cache.move_to_end(key)
            return hit[1]
        digest = file_sha256(path, self.max_bytes)
        if digest:
            self.computed += 1
            self._cache[key] = (stamp, digest)
            self._cache.move_to_end(key)
            while len(self._cache) > self.max_entries:
                self._cache.popitem(last=False)
        return digest


def file_sha256(path, max_bytes: int) -> str:
    """Hex SHA-256 of the file, "" when bigger than max_bytes or unreadable."""
    h = hashlib.sha256()
    total = 0
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    return ""
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


# ======================================================================
# Origin index
# ======================================================================

def _norm(path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


class OriginIndex:
    """hash -> up to MAX_PLACES places [path, kind, first_seen, last_seen].

    Stored as JSON in the agent state dir (origin_index.json), written with a
    temp file and os.replace like the queue. Bounded: least recently seen
    hashes are dropped past max_entries."""

    FILE = "origin_index.json"
    MAX_PLACES = 4

    def __init__(self, state_dir: str, max_entries: int = 20000):
        self.path = os.path.join(state_dir, self.FILE)
        self.max_entries = max(100, int(max_entries))
        self._data: OrderedDict = OrderedDict()
        self._dirty = False
        self._lock = threading.Lock()
        self._load()

    def _load(self) -> None:
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except Exception:  # missing or broken file: start empty
            return
        if not isinstance(raw, dict):
            return
        for sha, places in (raw.get("files") or {}).items():
            if not (isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha)):
                continue
            ok = [p for p in places if isinstance(p, list) and len(p) == 4
                  and isinstance(p[0], str) and p[1] in SOURCE_KINDS]
            if ok:
                self._data[sha] = ok[-self.MAX_PLACES:]
        while len(self._data) > self.max_entries:
            self._data.popitem(last=False)

    def __len__(self) -> int:
        return len(self._data)

    def see(self, sha: str, path: str, kind: str, now: float | None = None) -> None:
        """Remember that this PC holds the file at path."""
        if not sha or kind not in SOURCE_KINDS:
            return
        now = float(now if now is not None else time.time())
        key = _norm(path)
        with self._lock:
            places = self._data.get(sha)
            if places is None:
                places = []
                self._data[sha] = places
            for p in places:
                if _norm(p[0]) == key:
                    p[1] = kind
                    p[3] = now
                    break
            else:
                places.append([str(path), kind, now, now])
                if len(places) > self.MAX_PLACES:
                    places.sort(key=lambda p: p[3])
                    del places[0]
                self._dirty = True
            self._data.move_to_end(sha)
            while len(self._data) > self.max_entries:
                self._data.popitem(last=False)
                self._dirty = True

    def origin(self, sha: str, path: str, dest_kind: str):
        """Earlier place of this content, or None.

        A place counts when it is another path. Places of another kind than the
        destination win (USB copy -> the watched folder, not another USB),
        then the most recently seen one. Places whose file is gone still count:
        a file moved to USB is still worth naming."""
        places = self._data.get(sha) if sha else None
        if not places:
            return None
        key = _norm(path)
        others = [p for p in places if _norm(p[0]) != key]
        if not others:
            return None
        pref = _PREF_IN if dest_kind == "local" else _PREF_OUT
        # A file in a watched folder only has an origin when it came from
        # elsewhere; a copy between two local folders is not a data flow.
        others = [p for p in others if p[1] in pref]
        if not others:
            return None
        best = max(others, key=lambda p: (p[1] != dest_kind, pref[p[1]], p[3]))
        return {"path": best[0], "kind": best[1], "first_seen": best[2]}

    def save(self) -> None:
        if not self._dirty:
            return
        with self._lock:
            blob = json.dumps({"version": 1, "files": self._data}, separators=(",", ":"))
            self._dirty = False
        tmp = self.path + ".tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(blob)
            os.replace(tmp, self.path)
        except OSError:
            self._dirty = True


# ======================================================================
# Downloads: Zone.Identifier
# ======================================================================

def _strip_url(url: str) -> str:
    """Drop query string and fragment: they often hold tokens."""
    url = str(url or "").strip()
    if not re.match(r"^https?://", url, re.I):
        return ""
    return url.split("#", 1)[0].split("?", 1)[0][:1024]


def zone_identifier(path) -> dict:
    """{"zone": int, "url": str, "referrer": str} from path:Zone.Identifier.

    On NTFS this is the alternate data stream that browsers and mail clients
    write on downloads. Elsewhere the open fails and {} is returned."""
    try:
        with open(str(path) + ":Zone.Identifier", "r", encoding="utf-8", errors="ignore") as f:
            raw = f.read(4096)
    except OSError:
        return {}
    out = {}
    for line in raw.splitlines():
        k, _, v = line.partition("=")
        k = k.strip().lower()
        if k == "zoneid":
            try:
                out["zone"] = int(v.strip())
            except ValueError:
                pass
        elif k == "hosturl":
            out["url"] = _strip_url(v)
        elif k == "referrerurl":
            out["referrer"] = _strip_url(v)
    return out


# ======================================================================
# USB details
# ======================================================================

_usb_cache: dict = {}
_USB_TTL = 600


def _windows_volume(root: str) -> dict:
    """Volume label and file system serial (kernel32.GetVolumeInformationW)."""
    try:
        import ctypes
        label = ctypes.create_unicode_buffer(261)
        fs = ctypes.create_unicode_buffer(261)
        serial = ctypes.c_uint32()
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(root), label, 261, ctypes.byref(serial), None, None, fs, 261)
        if not ok:
            return {}
        s = serial.value
        return {"label": label.value, "volume_serial": "%04X-%04X" % (s >> 16, s & 0xFFFF)}
    except Exception:
        return {}


def _windows_disk(root: str) -> dict:
    """Model and hardware serial of the USB disk behind a drive letter (WMI)."""
    try:
        import win32com.client  # pywin32
        letter = root.rstrip("\\/")[:2].upper()
        wmi = win32com.client.GetObject("winmgmts:\\\\.\\root\\cimv2")
        q1 = ("ASSOCIATORS OF {Win32_LogicalDisk.DeviceID='%s'} "
              "WHERE AssocClass=Win32_LogicalDiskToPartition" % letter)
        for part in wmi.ExecQuery(q1):
            q2 = ("ASSOCIATORS OF {Win32_DiskPartition.DeviceID='%s'} "
                  "WHERE AssocClass=Win32_DiskDriveToDiskPartition" % part.DeviceID)
            for disk in wmi.ExecQuery(q2):
                serial = str(disk.SerialNumber or "").strip()
                pnp = str(disk.PNPDeviceID or "")
                if not serial and "\\" in pnp:  # USBSTOR\...\<serial>&0
                    serial = pnp.rsplit("\\", 1)[-1].split("&")[0]
                return {"model": str(disk.Model or "").strip(), "serial": serial}
    except Exception:
        pass
    return {}


def _posix_usb(root: str) -> dict:
    """Label from the mount folder, model/serial from /dev/disk/by-id."""
    out = {"label": os.path.basename(str(root).rstrip("/"))}
    if CURRENT_OS == "darwin":
        try:  # CAKRA-86: label + model dari diskutil (tanpa /proc/mounts di macOS)
            import cakra_platform
            for m in cakra_platform.mac_removable_volumes():
                if m["mount"] == str(root).rstrip("/"):
                    out["label"] = m.get("label") or out["label"]
                    if m.get("model"):
                        out["model"] = m["model"]
        except Exception:
            pass
        return out
    dev = ""
    try:
        import cakra_platform  # CAKRA-65: \040 (spasi) di /proc/mounts dibaca benar
        for m in cakra_platform.read_mounts():
            if m["mount"] == str(root).rstrip("/"):
                dev = os.path.realpath(m["device"])
        for m in cakra_platform.removable_mounts():
            if m["mount"] == str(root).rstrip("/"):
                if m.get("model"):
                    out["model"] = m["model"]
                if m.get("serial"):
                    out["serial"] = m["serial"]
    except Exception:
        pass
    if dev and not out.get("serial"):
        for link in glob.glob("/dev/disk/by-id/usb-*"):
            if os.path.realpath(link) == dev:
                name = re.sub(r"-0:\d+(-part\d+)?$", "", os.path.basename(link)[4:])
                model, _, serial = name.rpartition("_")
                out["model"] = model.replace("_", " ")
                out["serial"] = serial
                break
    return out


def usb_details(root: str) -> dict:
    """{"dest_device_name", "dest_device_serial"} for a removable root."""
    now = time.time()
    hit = _usb_cache.get(root)
    if hit and now - hit[0] < _USB_TTL:
        return dict(hit[1])
    if CURRENT_OS == "windows":
        info = _windows_volume(root)
        disk = _windows_disk(root)
        info.update({k: v for k, v in disk.items() if v})
    else:
        info = _posix_usb(root)
    label = str(info.get("label") or "").strip()
    model = str(info.get("model") or "").strip()
    name = label
    if model and model.lower() != label.lower():
        name = "%s (%s)" % (label, model) if label else model
    serial = str(info.get("serial") or "").strip()
    if not serial and info.get("volume_serial"):
        serial = "VOL-" + info["volume_serial"]
    out = {"dest_device_name": name[:128], "dest_device_serial": serial[:128]}
    _usb_cache[root] = (now, out)
    return dict(out)


# ======================================================================
# Shares
# ======================================================================

def _windows_mapped(letter: str) -> str:
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(512)
        size = ctypes.c_uint32(512)
        if ctypes.windll.mpr.WNetGetConnectionW(letter, buf, ctypes.byref(size)) == 0:
            return buf.value
    except Exception:
        pass
    return ""


def share_of(path: str, root: str = "") -> str:
    """\\\\server\\share for a UNC path, a mapped drive or a POSIX cifs/nfs mount."""
    for cand in (str(path or ""), str(root or "")):
        m = re.match(r"^(?:\\\\|//)([^\\/]+)[\\/]+([^\\/]+)", cand)
        if m:
            return ("\\\\%s\\%s" % (m.group(1), m.group(2)))[:256]
    target = str(root or path or "")
    if CURRENT_OS == "windows" and re.match(r"^[A-Za-z]:", target):
        unc = _windows_mapped(target[:2])
        if unc:
            return unc[:256]
    if CURRENT_OS != "windows":
        try:
            with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as f:
                best = ""
                src = ""
                for line in f:
                    parts = line.split()
                    if len(parts) >= 3 and parts[2] in ("cifs", "nfs", "nfs4", "smbfs"):
                        mnt = parts[1]
                        if (target == mnt or target.startswith(mnt.rstrip("/") + "/")) \
                                and len(mnt) > len(best):
                            best, src = mnt, parts[0]
                if src:
                    return src[:256]
        except OSError:
            pass
    return ""


# ======================================================================
# Cloud
# ======================================================================

def _onedrive_accounts() -> list:
    """[(folder, kind, account)] from HKCU\\Software\\Microsoft\\OneDrive\\Accounts."""
    if CURRENT_OS != "windows":
        return []
    out = []
    try:
        import winreg
        base = r"Software\Microsoft\OneDrive\Accounts"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base) as k:
            i = 0
            while True:
                try:
                    name = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(k, name) as sub:
                        def val(v):
                            try:
                                return str(winreg.QueryValueEx(sub, v)[0] or "")
                            except OSError:
                                return ""
                        folder = val("UserFolder")
                        if not folder:
                            continue
                        personal = name.lower() == "personal"
                        account = val("UserEmail") or val("DisplayName")
                        out.append((folder, "personal" if personal else "business", account))
                except OSError:
                    continue
    except Exception:
        return []
    return out


def _dropbox_accounts() -> list:
    """[(folder, kind, "")] from Dropbox info.json (no e-mail is stored there)."""
    out = []
    for env in ("APPDATA", "LOCALAPPDATA"):
        base = os.environ.get(env)
        if not base:
            continue
        try:
            with open(os.path.join(base, "Dropbox", "info.json"), "r", encoding="utf-8") as f:
                info = json.load(f)
        except Exception:
            continue
        for kind in ("personal", "business"):
            entry = info.get(kind) or {}
            if entry.get("path"):
                out.append((entry["path"], kind, ""))
    home = os.path.expanduser("~")
    try:
        with open(os.path.join(home, ".dropbox", "info.json"), "r", encoding="utf-8") as f:
            info = json.load(f)
        for kind in ("personal", "business"):
            entry = info.get(kind) or {}
            if entry.get("path"):
                out.append((entry["path"], kind, ""))
    except Exception:
        pass
    return out


_PROVIDERS = (
    (r"onedrive", "OneDrive"),
    (r"google ?drive|my drive|googledrive", "Google Drive"),
    (r"dropbox", "Dropbox"),
    (r"icloud", "iCloud Drive"),
    (r"\bbox\b|box sync", "Box"),
    (r"nextcloud", "Nextcloud"),
    (r"seafile", "Seafile"),
)
# No "-" in the local part: folder names like "GoogleDrive-budi@gmail.com".
_EMAIL = re.compile(r"[A-Za-z0-9._%+]+@[\w-]+(?:\.[\w-]+)+")


def _under(path: str, folder: str) -> bool:
    p, f = _norm(path), _norm(folder)
    return p == f or p.startswith(f.rstrip("\\/") + os.sep)


def cloud_details(root: str, path: str = "", accounts=None) -> dict:
    """{"dest_provider", "dest_account"} for a cloud sync folder.

    OneDrive: the registry tells personal from business and holds the e-mail.
    Without it the folder name does: "OneDrive - Personal" or plain "OneDrive"
    is personal, "OneDrive - <Organisation>" is business. Dropbox: info.json.
    Google Drive keeps no readable account; a folder named after an e-mail
    (GoogleDrive-<mail>) is used when present."""
    target = str(path or root)
    if accounts is None:
        accounts = ([("OneDrive",) + a for a in _onedrive_accounts()]
                    + [("Dropbox",) + a for a in _dropbox_accounts()])
    for provider, folder, kind, account in accounts:
        if folder and _under(target, folder):
            name = "%s %s" % (provider, "Personal" if kind == "personal" else "Business")
            return {"dest_provider": name[:64], "dest_account": str(account)[:256]}
    base = re.split(r"[\\/]", str(root).rstrip("\\/"))[-1]
    low = (base + " " + str(root)).lower()
    provider = ""
    for pat, name in _PROVIDERS:
        if re.search(pat, low):
            provider = name
            break
    account = ""
    m = _EMAIL.search(base)
    if m:
        account = m.group(0)
    if provider == "OneDrive":
        m2 = re.match(r"^OneDrive\s*-\s*(.+)$", base, re.I)
        if not m2 or m2.group(1).strip().lower() == "personal":
            provider = "OneDrive Personal"
        else:
            provider = "OneDrive Business"
            account = account or m2.group(1).strip()
    return {"dest_provider": provider[:64], "dest_account": account[:256]}


# ======================================================================
# Clipboard owner
# ======================================================================

def clipboard_owner_app() -> str:
    """Process name of the window that put data on the clipboard ("" if unknown)."""
    if CURRENT_OS != "windows":
        return ""
    try:
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.windll.user32
        hwnd = user32.GetClipboardOwner()
        if not hwnd:
            return ""
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if not pid.value:
            return ""
        try:
            import psutil
            return psutil.Process(pid.value).name()[:128]
        except Exception:
            return ""
    except Exception:
        return ""


# ======================================================================
# File system notifications
# ======================================================================

class _Collector(_Handler):
    def __init__(self, sink):
        if HAS_WATCHDOG:
            super().__init__()
        self.sink = sink

    def on_any_event(self, event):  # created, modified, moved
        if getattr(event, "is_directory", False):
            return
        kind = getattr(event, "event_type", "")
        if kind == "moved":
            self.sink(getattr(event, "dest_path", ""))
        elif kind in ("created", "modified", "closed"):
            self.sink(getattr(event, "src_path", ""))


# CAKRA-86: macOS FSEvents (watchdog) allows one stream per folder per process.
# The DLP watcher and the malware watcher watch the same folders, so on macOS they
# share ONE observer and each adds its own handler; the second observer used to
# die with "Cannot add watch ... it is already scheduled" and lose its events.
_SHARED = {"observer": None, "lock": threading.Lock()}


def _shared_observer(factory):
    with _SHARED["lock"]:
        obs = _SHARED["observer"]
        if obs is None or not obs.is_alive():
            obs = factory()
            obs.start()
            _SHARED["observer"] = obs
        return obs


class FlowWatcher:
    """Collects changed file paths under the watched roots.

    observer_factory exists for tests; by default watchdog's Observer is used
    (ReadDirectoryChangesW on Windows, inotify on Linux). Without watchdog the
    watcher is inactive and the agent keeps its interval scan."""

    def __init__(self, exts=None, observer_factory=None, max_pending=5000, shared=None):
        self.exts = {e.lower() for e in (exts or [])}
        self._factory = observer_factory or (_Observer if HAS_WATCHDOG else None)
        # shared observer: macOS by default (see _SHARED), never with a test factory
        self.shared = (sys.platform == "darwin" and observer_factory is None) \
            if shared is None else bool(shared)
        self._handler = None
        self._observer = None
        self._watches: dict = {}
        self._pending: OrderedDict = OrderedDict()
        self._lock = threading.Lock()
        self.max_pending = max_pending
        self.wake = threading.Event()
        self.dropped = 0

    @property
    def active(self) -> bool:
        return self._factory is not None

    def _sink(self, path) -> None:
        path = str(path or "")
        if not path:
            return
        if self.exts and os.path.splitext(path)[1].lower() not in self.exts:
            return
        with self._lock:
            self._pending[path] = time.time()
            self._pending.move_to_end(path)
            while len(self._pending) > self.max_pending:
                self._pending.popitem(last=False)
                self.dropped += 1
        self.wake.set()

    def sync(self, roots) -> None:
        """Watch exactly these roots (USB drives come and go)."""
        if not self.active:
            return
        wanted = {r for r in roots if r and os.path.isdir(r)}
        if self._observer is None:
            if self.shared:
                self._observer = _shared_observer(self._factory)
            else:
                self._observer = self._factory()
                self._observer.start()
        for root in list(self._watches):
            if root not in wanted:
                self._unwatch(self._watches.pop(root))
        if self.shared:
            # one handler per watcher, so leaving removes only our own
            if self._handler is None:
                self._handler = _Collector(self._sink)
            handler = self._handler
        else:
            handler = _Collector(self._sink)
        for root in wanted - set(self._watches):
            try:
                self._watches[root] = self._observer.schedule(handler, root, recursive=True)
            except Exception:
                continue  # unreadable root, vanished USB: interval scan covers it

    def drain(self, settle: float = 1.0) -> list:
        """Paths that changed and have been quiet for `settle` seconds."""
        now = time.time()
        out = []
        with self._lock:
            for path, ts in list(self._pending.items()):
                if now - ts >= settle:
                    out.append(path)
                    del self._pending[path]
            if not self._pending:
                self.wake.clear()
        return out

    def pending(self) -> int:
        with self._lock:
            return len(self._pending)

    def _unwatch(self, watch) -> None:
        try:
            if not self.shared:
                self._observer.unschedule(watch)
                return
            self._observer.remove_handler_for_watch(self._handler, watch)
            left = getattr(self._observer, "_handlers", {}).get(watch)
            if not left:
                self._observer.unschedule(watch)
        except Exception:
            pass

    def stop(self) -> None:
        if self._observer is not None and self.shared:
            for watch in list(self._watches.values()):
                self._unwatch(watch)
            self._observer = None
            self._watches.clear()
            return
        if self._observer is not None:
            try:
                self._observer.stop()
                self._observer.join(timeout=5)
            except Exception:
                pass
            self._observer = None
            self._watches.clear()
