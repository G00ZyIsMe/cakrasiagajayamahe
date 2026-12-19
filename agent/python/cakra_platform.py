#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 LAPISAN PLATFORM (CAKRA-65)
==============================================================================

Satu tempat untuk hal yang berbeda per OS, supaya modul lain tidak menebak
sendiri. Windows tetap memakai kode lamanya di masing-masing modul (registry,
GetDriveType, WTS); modul ini hanya dipanggil di cabang non-Windows, kecuali
os_label() yang dikirim semua agen di header X-Cakra-OS.

Linux (Ubuntu 22.04 / 24.04 desktop):
  - USB storage = disk di /sys/block yang jalurnya lewat bus USB (atau
    removable=1), bukan loop/ram/zram/dm/md/sr/nbd.
  - Titik mount USB dibaca dari /proc/mounts (udisks memasang di
    /media/<user>/<label>; path dengan spasi ditulis \\040 di sana).
  - Pengguna aktif: daemon berjalan sebagai root lewat systemd, jadi nama
    pengguna diambil dari sesi grafis (utmp lewat psutil, lalu loginctl).
  - Blokir tulis USB: aturan udev membuat setiap blok USB read-only
    (blockdev --setro) saat dicolok, sehingga udisks memasangnya read-only;
    USB yang sudah terpasang dibuat read-only + remount ro. Butuh root.
  - Pesan ke pengguna: notify-send ke sesi grafis pengguna aktif (best effort).

Semua fungsi menerima path/runner pengganti supaya bisa diuji tanpa root.
==============================================================================
"""

import os
import platform
import re
import subprocess
import sys

SYSTEM = platform.system().lower()          # "windows" | "linux" | "darwin"
IS_WINDOWS = sys.platform == "win32"
IS_LINUX = sys.platform.startswith("linux")
IS_MAC = sys.platform == "darwin"

SYS_BLOCK = "/sys/block"
SYS_CLASS_BLOCK = "/sys/class/block"
PROC_MOUNTS = "/proc/mounts"
OS_RELEASE = "/etc/os-release"

UDEV_RULE_PATH = "/etc/udev/rules.d/99-cakra-dlp-usb-readonly.rules"
UDEV_MARK = "# Cakra DLP (CAKRA-65)"
_SKIP_DISKS = re.compile(r"^(loop|ram|zram|dm-|md|sr|nbd|fd|nvme\d+c)")
_BLOCKDEV_CANDIDATES = ("/usr/sbin/blockdev", "/sbin/blockdev")


def _blockdev():
    for c in _BLOCKDEV_CANDIDATES:
        if os.path.exists(c):
            return c
    return "blockdev"


def udev_rule_text(blockdev=None):
    """Aturan udev: setiap disk/partisi di bus USB dibuat read-only saat
    ditambahkan, sebelum udisks memasangnya. RUN dijalankan udev sebelum event
    diteruskan ke udisks, jadi udisks melihat ReadOnly=true dan memasang ro."""
    bd = blockdev or _blockdev()
    return (
        "%s: USB storage read-only selama panel memblokir USB.\n"
        "# Dipasang dan dihapus oleh agen (usb_policy.LinuxBackend); jangan diubah manual.\n"
        'ACTION=="add|change", SUBSYSTEM=="block", ENV{ID_BUS}=="usb", '
        'ENV{DEVTYPE}=="disk|partition", RUN+="%s --setro $devnode"\n' % (UDEV_MARK, bd))


# ------------------------------------------------------------------------------
# Identitas OS
# ------------------------------------------------------------------------------
def _ascii(text, limit=64):
    out = "".join(ch if (ch.isascii() and (ch.isalnum() or ch in " ._-()/")) else ""
                  for ch in str(text or ""))
    return re.sub(r"\s+", " ", out).strip()[:limit]


def read_os_release(path=OS_RELEASE):
    out = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if "=" not in line or line.startswith("#"):
                    continue
                k, v = line.split("=", 1)
                out[k] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return out


def os_label(system=None, release=None, os_release_path=OS_RELEASE):
    """Nama OS singkat untuk header X-Cakra-OS, mis. 'Windows 10',
    'Ubuntu 24.04.1 LTS', 'macOS 14.5'. Hanya ASCII, maks 64 karakter."""
    system = (system or platform.system() or "").strip()
    low = system.lower()
    if low == "windows":
        rel = release if release is not None else platform.release()
        return _ascii("Windows %s" % rel if rel else "Windows")
    if low == "linux":
        info = read_os_release(os_release_path)
        name = info.get("PRETTY_NAME") or " ".join(
            x for x in (info.get("NAME"), info.get("VERSION_ID")) if x)
        return _ascii(name or "Linux") or "Linux"
    if low == "darwin":
        rel = release if release is not None else platform.mac_ver()[0]
        return _ascii("macOS %s" % rel if rel else "macOS")
    return _ascii(system or "unknown") or "unknown"


def os_family(system=None):
    low = (system or platform.system() or "").lower()
    return {"windows": "windows", "linux": "linux", "darwin": "macos"}.get(low, low or "unknown")


def is_root():
    try:
        return os.geteuid() == 0
    except AttributeError:      # Windows
        return False


# ------------------------------------------------------------------------------
# USB storage di Linux
# ------------------------------------------------------------------------------
def unescape_mount(path):
    """/proc/mounts menulis spasi, tab, baris baru dan backslash sebagai oktal."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), path)


def parse_mounts(text):
    """[{device, mount, fstype, options, ro}] dari isi /proc/mounts."""
    out = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        opts = parts[3].split(",")
        out.append({"device": unescape_mount(parts[0]), "mount": unescape_mount(parts[1]),
                    "fstype": parts[2], "options": opts, "ro": "ro" in opts})
    return out


def read_mounts(path=PROC_MOUNTS):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return parse_mounts(f.read())
    except OSError:
        return []


def _read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return ""


def usb_disks(sys_block=SYS_BLOCK):
    """Disk lepas yang terpasang: [{name, dev, usb, removable, ro, model,
    vendor, serial, size_bytes}]. USB = jalur sysfs perangkat melewati bus usb."""
    out = []
    try:
        names = sorted(os.listdir(sys_block))
    except OSError:
        return out
    for name in names:
        if _SKIP_DISKS.match(name):
            continue
        base = os.path.join(sys_block, name)
        try:
            real = os.path.realpath(base)
        except OSError:
            real = base
        usb = "/usb" in real
        removable = _read(os.path.join(base, "removable")) == "1"
        if not (usb or removable):
            continue
        size = _read(os.path.join(base, "size"))
        try:
            size_bytes = int(size) * 512
        except ValueError:
            size_bytes = 0
        if size_bytes == 0 and not usb:
            continue        # pembaca kartu kosong
        out.append({
            "name": name, "dev": "/dev/" + name, "usb": usb, "removable": removable,
            "ro": _read(os.path.join(base, "ro")) == "1",
            "model": _read(os.path.join(base, "device", "model")),
            "vendor": _read(os.path.join(base, "device", "vendor")),
            "serial": _usb_serial(real),
            "size_bytes": size_bytes,
            "partitions": sorted(p for p in _listdir(base) if p.startswith(name)),
        })
    return out


def _listdir(path):
    try:
        return os.listdir(path)
    except OSError:
        return []


def _usb_serial(real):
    """Nomor seri USB: file 'serial' di folder perangkat usb terdekat."""
    path = real
    for _ in range(12):
        path = os.path.dirname(path)
        if not path or path == "/":
            break
        s = _read(os.path.join(path, "serial"))
        if s and os.path.exists(os.path.join(path, "idVendor")):
            return s
    return ""


def disk_of(devnode, sys_class_block=SYS_CLASS_BLOCK):
    """'/dev/sdb1' -> 'sdb'; '/dev/sdb' -> 'sdb'; selain blok -> ''."""
    dev = os.path.realpath(devnode) if devnode.startswith("/dev/") else devnode
    name = os.path.basename(dev)
    if not name:
        return ""
    entry = os.path.join(sys_class_block, name)
    if os.path.exists(os.path.join(entry, "partition")):
        try:
            return os.path.basename(os.path.dirname(os.path.realpath(entry)))
        except OSError:
            return ""
    return name if os.path.exists(entry) else ""


def removable_mounts(mounts=None, disks=None, sys_class_block=SYS_CLASS_BLOCK):
    """Titik mount USB/removable: [{mount, device, disk, fstype, ro, label}].
    Root filesystem dan /boot tidak pernah dianggap USB."""
    mounts = read_mounts() if mounts is None else mounts
    disks = usb_disks() if disks is None else disks
    by_name = {d["name"]: d for d in disks}
    out, seen = [], set()
    for m in mounts:
        dev = m.get("device") or ""
        mp = m.get("mount") or ""
        if not dev.startswith("/dev/") or mp in ("/", "") or mp.startswith("/boot"):
            continue
        disk = disk_of(dev, sys_class_block)
        if disk not in by_name or mp in seen:
            continue
        seen.add(mp)
        out.append({"mount": mp, "device": dev, "disk": disk, "fstype": m.get("fstype", ""),
                    "ro": bool(m.get("ro")), "label": os.path.basename(mp.rstrip("/")),
                    "model": by_name[disk].get("model", ""),
                    "serial": by_name[disk].get("serial", "")})
    return out


def media_mounts(mounts=None):
    """Fallback tanpa sysfs: mount di /media/<user>/<label> dan /run/media/<user>/<label>."""
    mounts = read_mounts() if mounts is None else mounts
    out = []
    for m in mounts:
        mp = m.get("mount") or ""
        parts = mp.strip("/").split("/")
        if (parts[:1] == ["media"] and len(parts) >= 2) or (
                parts[:2] == ["run", "media"] and len(parts) >= 3):
            out.append(mp)
    return out


# ------------------------------------------------------------------------------
# Blokir tulis USB di Linux (root)
# ------------------------------------------------------------------------------
def _run(cmd, timeout=20):
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          encoding="utf-8", errors="replace")
    return proc.returncode, (proc.stdout or ""), (proc.stderr or "")


def set_disk_read_only(disk, on, sys_block=SYS_BLOCK, mounts=None, runner=None,
                       sys_class_block=SYS_CLASS_BLOCK):
    """Disk + partisinya read-only (on) atau kembali rw; mount yang ada ikut
    di-remount. {'status': 'ok'|'error', 'detail'}."""
    run = runner or _run
    bd = _blockdev()
    names = [disk] + sorted(p for p in _listdir(os.path.join(sys_block, disk))
                            if p.startswith(disk))
    errs = []
    for n in names:
        try:
            code, out, err = run([bd, "--setro" if on else "--setrw", "/dev/" + n])
        except Exception as e:  # noqa: BLE001
            code, out, err = 1, "", str(e)
        if code != 0:
            errs.append("%s: %s" % (n, (err or out or "blockdev gagal").strip()[:80]))
    mounts = read_mounts() if mounts is None else mounts
    for m in mounts:
        if disk_of(m.get("device") or "", sys_class_block) != disk:
            continue
        if bool(m.get("ro")) == bool(on):
            continue
        try:
            code, out, err = run(["mount", "-o", "remount,%s" % ("ro" if on else "rw"),
                                  m["mount"]])
        except Exception as e:  # noqa: BLE001
            code, out, err = 1, "", str(e)
        if code != 0:
            errs.append("remount %s: %s" % (m["mount"], (err or out or "gagal").strip()[:80]))
    if errs and on:
        return {"status": "error", "detail": "; ".join(errs)[:200]}
    return {"status": "ok", "detail": "; ".join(errs)[:200]}


def udev_rule_installed(path=UDEV_RULE_PATH):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return UDEV_MARK in f.read()
    except OSError:
        return False


def install_udev_rule(on, path=UDEV_RULE_PATH, runner=None):
    """Pasang/hapus aturan udev lalu reload. {'status', 'detail'}."""
    run = runner or _run
    try:
        if on:
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(udev_rule_text())
            os.replace(tmp, path)
        elif os.path.exists(path):
            if not udev_rule_installed(path):
                return {"status": "error", "detail": "%s bukan milik agen" % path}
            os.remove(path)
    except PermissionError:
        return {"status": "error", "detail": "butuh root untuk %s" % path}
    except OSError as e:
        return {"status": "error", "detail": str(e)[:200]}
    try:
        run(["udevadm", "control", "--reload-rules"])
    except Exception as e:  # noqa: BLE001
        return {"status": "ok", "detail": "aturan udev ditulis, reload gagal: %s" % e}
    return {"status": "ok", "detail": "aturan udev %s" % ("dipasang" if on else "dihapus")}


# ------------------------------------------------------------------------------
# Pengguna aktif dan pesan
# ------------------------------------------------------------------------------
def _graphical(terminal):
    t = str(terminal or "")
    return t.startswith(":") or t.startswith("seat") or t in ("tty7", "tty1", "tty2")


def active_user(users_fn=None, loginctl_fn=None):
    """Pengguna yang sedang duduk di depan PC (bukan root), '' bila tidak ada."""
    entries = []
    try:
        if users_fn is None:
            import psutil
            users_fn = psutil.users
        entries = list(users_fn() or [])
    except Exception:  # noqa: BLE001
        entries = []
    names = [(getattr(u, "name", "") or "", getattr(u, "terminal", "") or "") for u in entries]
    for name, term in names:
        if name and name != "root" and _graphical(term):
            return name
    for name, _term in names:
        if name and name != "root":
            return name
    try:
        text = (loginctl_fn or _loginctl_users)()
    except Exception:  # noqa: BLE001
        text = ""
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] != "root":
            return parts[1]
    return ""


def _loginctl_users():
    code, out, _err = _run(["loginctl", "list-users", "--no-legend"], timeout=5)
    return out if code == 0 else ""


MIN_HUMAN_UID = 1000


def user_for_path(path, lstat_fn=None, name_fn=None):
    """CAKRA-85 (CAKRA-82 N23): pemilik file sebagai nama pengguna, '' bila
    pemiliknya root / akun sistem (uid < 1000) atau tidak diketahui. Agent root
    melayani semua pengguna PC; pengguna login pertama belum tentu pemilik file."""
    try:
        st = (lstat_fn or os.lstat)(path)
        uid = int(st.st_uid)
    except (OSError, AttributeError, ValueError):
        return ""
    if uid < MIN_HUMAN_UID or uid == 65534:      # root, sistem, nobody
        return ""
    try:
        if name_fn is not None:
            return name_fn(uid) or ""
        import pwd
        return pwd.getpwuid(uid).pw_name
    except Exception:  # noqa: BLE001 - uid tanpa akun (USB dari PC lain)
        return ""


def notify_user(title, text, user="", runner=None, uid_fn=None, exists_fn=None):
    """notify-send ke sesi grafis `user` (CAKRA-85: pemilik file), atau ke pengguna
    aktif bila `user` kosong / tidak punya sesi. True bila terkirim."""
    if not IS_LINUX and runner is None:
        return False
    run = runner or _run

    def uid_of(name):
        if uid_fn is not None:
            return uid_fn(name)
        import pwd
        return pwd.getpwnam(name).pw_uid

    exists = exists_fn or (os.path.exists if runner is None else (lambda _p: True))
    tried = []
    for name in ([user] if user else []) + [None]:
        if name is None:
            name = active_user()
        if not name or name in tried:
            continue
        tried.append(name)
        try:
            uid = uid_of(name)
        except Exception:  # noqa: BLE001
            continue
        if exists("/run/user/%d/bus" % uid):
            break
    else:
        return False
    user = name
    bus = "unix:path=/run/user/%d/bus" % uid
    cmd = ["notify-send", "-u", "critical", "-a", "Cakra Siaga", title, text]
    if is_root() or runner is not None:
        cmd = ["runuser", "-u", user, "--", "env", "DBUS_SESSION_BUS_ADDRESS=" + bus] + cmd
    try:
        code, _o, _e = run(cmd, timeout=10)
        return code == 0
    except Exception:  # noqa: BLE001
        return False
