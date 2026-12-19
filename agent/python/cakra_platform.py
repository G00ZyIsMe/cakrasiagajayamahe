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
        return _ascii(("macOS %s" % rel if rel else "macOS") + mac_arch_suffix(release))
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


# ==============================================================================
# macOS 13+ (CAKRA-86) - Intel dan Apple Silicon
# ==============================================================================
# Semua fungsi macOS diawali mac_ dan hanya dipanggil di cabang darwin, supaya
# jalur Windows dan Linux di atas tidak berubah.
#
#  - Volume lepas: `diskutil list -plist external` + `diskutil info -plist`.
#    Yang dihitung hanya volume yang ter-mount di /Volumes/ di disk fisik
#    eksternal (bukan disk image .dmg, bukan volume sistem). Disk tempat macOS
#    boot SELALU dikecualikan: Mac bisa boot dari SSD USB eksternal (iMac uji
#    CAKRA-86 begitu), dan blokir USB tidak boleh membuat sistem read-only.
#  - Blokir tulis: tidak ada udev di macOS dan blokir sungguhan (sebelum file
#    ditulis) butuh MDM atau entitlement Endpoint Security dari Apple. Yang bisa
#    tanpa itu: volume USB di-remount read-only (`mount -u -r`, atau
#    `diskutil unmount` + `diskutil mount readOnly`), dan volume yang baru
#    dicolok diperiksa ulang oleh pengawas /Volumes (tiap 2 detik) di
#    usb_policy.MacBackend. Ada jeda singkat setelah USB dicolok.
#  - Pengguna aktif: pemilik /dev/console. Pesan: osascript lewat
#    `launchctl asuser` di sesi pengguna itu.
MAC_DISKUTIL = "/usr/sbin/diskutil"
MAC_MOUNT = "/sbin/mount"
MAC_OSASCRIPT = "/usr/bin/osascript"
MAC_LAUNCHCTL = "/bin/launchctl"
MAC_SUDO = "/usr/bin/sudo"
MAC_VOLUMES = "/Volumes"
MAC_CONSOLE = "/dev/console"
MAC_MIN_HUMAN_UID = 501             # akun pengguna macOS mulai 501; di bawahnya akun sistem
MAC_NOBODY_UIDS = (4294967294, 4294967295, 65534, -2)
MAC_NOT_REMOVABLE_PROTOCOLS = ("disk image", "virtual interface")
MAC_CACHE_SECONDS = 2.0
_WHOLE = re.compile(r"^(disk\d+)")
_mac_cache = {"at": 0.0, "vols": None}
_mac_boot = {"disks": None}


def mac_arch_suffix(release=None, machine=None):
    """' (Apple Silicon)' / ' (Intel)' untuk X-Cakra-OS; kosong saat tes memberi
    release sendiri tanpa machine (label lama tetap sama)."""
    if machine is None:
        if release is not None:
            return ""
        machine = platform.machine()
    m = str(machine or "").lower()
    if m in ("arm64", "aarch64"):
        return " (Apple Silicon)"
    if m in ("x86_64", "i386"):
        return " (Intel)"
    return ""


def mac_whole(ident):
    """'disk4s1' -> 'disk4'; '/dev/disk4' -> 'disk4'; lainnya -> ''."""
    m = _WHOLE.match(os.path.basename(str(ident or "")))
    return m.group(1) if m else ""


def mac_diskutil(args, runner=None, timeout=20):
    """`diskutil <args> -plist` sebagai dict ({} bila gagal)."""
    import plistlib
    run = runner or _run
    try:
        code, out, _err = run([MAC_DISKUTIL] + list(args[:1]) + ["-plist"] + list(args[1:]),
                              timeout=timeout)
    except Exception:  # noqa: BLE001
        return {}
    if code != 0 or not out:
        return {}
    try:
        data = plistlib.loads(out.encode("utf-8") if isinstance(out, str) else out)
    except Exception:  # noqa: BLE001
        return {}
    return data if isinstance(data, dict) else {}


def mac_boot_disks(runner=None, cached=True):
    """Disk yang menyimpan sistem: disk utuh dari '/', '/System/Volumes/Data' dan
    physical store APFS-nya (mis. {'disk3', 'disk2'} untuk boot dari SSD USB)."""
    if cached and runner is None and _mac_boot["disks"] is not None:
        return set(_mac_boot["disks"])
    out = set()
    for target in ("/", "/System/Volumes/Data"):
        info = mac_diskutil(["info", target], runner)
        for key in ("ParentWholeDisk", "DeviceIdentifier", "APFSContainerReference"):
            w = mac_whole(info.get(key))
            if w:
                out.add(w)
        for store in info.get("APFSPhysicalStores") or []:
            w = mac_whole((store or {}).get("APFSPhysicalStore") or
                          (store or {}).get("DeviceIdentifier"))
            if w:
                out.add(w)
    if runner is None and out:
        _mac_boot["disks"] = set(out)
    return out


def _mac_volume_entries(listing):
    """[(id volume, mount point, disk utuh di daftar, physical store)] dari
    `diskutil list -plist external`."""
    out = []
    for whole in listing.get("AllDisksAndPartitions") or []:
        if not isinstance(whole, dict):
            continue
        wid = str(whole.get("DeviceIdentifier") or "")
        stores = [mac_whole((s or {}).get("DeviceIdentifier"))
                  for s in whole.get("APFSPhysicalStores") or []]
        physical = next((s for s in stores if s), "") or wid
        vols = []
        if whole.get("MountPoint"):
            vols.append(whole)
        vols += [p for p in (whole.get("Partitions") or []) if isinstance(p, dict)]
        vols += [v for v in (whole.get("APFSVolumes") or []) if isinstance(v, dict)]
        for v in vols:
            mp = str(v.get("MountPoint") or "")
            if mp:
                out.append((str(v.get("DeviceIdentifier") or wid), mp, wid, physical))
    return out


def mac_removable_volumes(runner=None, boot=None, use_cache=True):
    """Volume USB/eksternal yang ter-mount: [{mount, device, volume, disk, fstype,
    ro, label, model, serial, protocol}]. disk = disk fisik (bukan kontainer APFS)."""
    now = __import__("time").monotonic()
    if use_cache and runner is None and _mac_cache["vols"] is not None \
            and now - _mac_cache["at"] < MAC_CACHE_SECONDS:
        return [dict(v) for v in _mac_cache["vols"]]
    listing = mac_diskutil(["list", "external"], runner)
    boot = mac_boot_disks(runner) if boot is None else set(boot)
    out, whole_info = [], {}
    for vol, mp, wid, physical in _mac_volume_entries(listing):
        if not mp.startswith(MAC_VOLUMES + "/") or wid in boot or physical in boot:
            continue
        if physical not in whole_info:
            whole_info[physical] = mac_diskutil(["info", physical], runner)
        winfo = whole_info[physical]
        proto = str(winfo.get("BusProtocol") or "")
        if (not winfo or winfo.get("Internal") is True
                or proto.lower() in MAC_NOT_REMOVABLE_PROTOCOLS
                or str(winfo.get("VirtualOrPhysical") or "").lower() == "virtual"
                or winfo.get("OSInternalMedia") is True):
            continue
        info = mac_diskutil(["info", vol], runner)
        if not info or str(info.get("MountPoint") or mp) != mp:
            continue
        out.append({
            "mount": mp, "device": "/dev/" + vol, "volume": vol, "disk": physical,
            "fstype": str(info.get("FilesystemType") or info.get("FilesystemName") or ""),
            "ro": info.get("WritableVolume") is False,
            "label": str(info.get("VolumeName") or os.path.basename(mp)),
            "model": str(winfo.get("MediaName") or winfo.get("IORegistryEntryName") or ""),
            "serial": "", "protocol": proto,
        })
    if runner is None:
        _mac_cache.update(at=now, vols=[dict(v) for v in out])
    return out


def mac_forget_cache():
    _mac_cache.update(at=0.0, vols=None)


def mac_usb_disks(vols=None, runner=None):
    """Disk fisik eksternal yang punya volume ter-mount: [{name, dev, ro, model,
    volumes}]. ro = semua volumenya read-only."""
    vols = mac_removable_volumes(runner) if vols is None else vols
    by = {}
    for v in vols:
        d = by.setdefault(v["disk"], {"name": v["disk"], "dev": "/dev/" + v["disk"],
                                      "usb": True, "removable": True, "model": v.get("model", ""),
                                      "serial": "", "volumes": [], "ro": True})
        d["volumes"].append(v["volume"])
        d["ro"] = d["ro"] and bool(v.get("ro"))
    return [by[k] for k in sorted(by)]


def mac_volume_mounts(volumes_dir=MAC_VOLUMES, ismount=None):
    """Isi /Volumes yang benar-benar titik mount (tanpa diskutil; untuk pengawas)."""
    ismount = ismount or os.path.ismount
    out = []
    for name in sorted(_listdir(volumes_dir)):
        p = os.path.join(volumes_dir, name)
        try:
            if os.path.islink(p) or not ismount(p):
                continue
        except OSError:
            continue
        out.append(p)
    return out


def mac_set_volume_read_only(vol, on, runner=None, info_fn=None):
    """Volume read-only (on) atau kembali normal. {'status': 'ok'|'error', 'detail'}.
    Pertama `mount -u -r|-w` (tanpa melepas volume); bila tidak berlaku,
    `diskutil unmount` lalu `diskutil mount [readOnly]`. Tanpa force: volume yang
    sedang dipakai menulis dilaporkan gagal dan dicoba lagi tick berikutnya."""
    run = runner or _run
    info_fn = info_fn or (lambda v: mac_diskutil(["info", v], runner))
    vol = os.path.basename(str(vol))
    if not mac_whole(vol):
        return {"status": "error", "detail": "volume tidak dikenal: %s" % vol[:40]}

    def state():
        i = info_fn(vol) or {}
        return str(i.get("MountPoint") or ""), i.get("WritableVolume")

    mp, writable = state()
    if not mp:      # sudah dilepas / dicabut: tidak pernah memasang volume sendiri
        return {"status": "ok", "detail": "%s tidak ter-mount" % vol, "changed": False}
    if on and writable is False:
        return {"status": "ok", "detail": "%s sudah read-only" % vol, "changed": False}
    if not on and writable is not False:
        return {"status": "ok", "detail": "%s normal" % vol, "changed": False}
    errs = []
    try:
        code, out, err = run([MAC_MOUNT, "-u", "-r" if on else "-w", mp], timeout=20)
    except Exception as e:  # noqa: BLE001
        code, out, err = 1, "", str(e)
    if code == 0:
        mp2, w2 = state()
        if mp2 and (w2 is False) == bool(on):
            return {"status": "ok", "detail": "%s %s (mount -u)" % (vol, "ro" if on else "rw"),
                    "changed": True}
    else:
        errs.append("mount -u: %s" % (err or out or "gagal").strip()[:80])
    try:
        code, out, err = run([MAC_DISKUTIL, "unmount", vol], timeout=30)
    except Exception as e:  # noqa: BLE001
        code, out, err = 1, "", str(e)
    if code != 0:
        errs.append("unmount: %s" % (err or out or "volume sedang dipakai").strip()[:80])
        return {"status": "error" if on else "ok", "detail": "; ".join(errs)[:200]}
    cmd = [MAC_DISKUTIL, "mount"] + (["readOnly"] if on else []) + [vol]
    try:
        code, out, err = run(cmd, timeout=30)
    except Exception as e:  # noqa: BLE001
        code, out, err = 1, "", str(e)
    if code != 0:
        errs.append("diskutil mount: %s" % (err or out or "gagal").strip()[:80])
        return {"status": "error" if on else "ok", "detail": "; ".join(errs)[:200]}
    return {"status": "ok", "detail": "%s %s (diskutil)" % (vol, "ro" if on else "rw"),
            "changed": True}


def mac_active_user(stat_fn=None, name_fn=None):
    """Pengguna yang login di layar (pemilik /dev/console), '' bila tidak ada
    (layar login: root) atau tidak diketahui."""
    try:
        uid = int((stat_fn or os.stat)(MAC_CONSOLE).st_uid)
    except (OSError, AttributeError, ValueError):
        return ""
    if uid < MAC_MIN_HUMAN_UID or uid in MAC_NOBODY_UIDS:
        return ""
    try:
        if name_fn is not None:
            return name_fn(uid) or ""
        import pwd
        return pwd.getpwuid(uid).pw_name
    except Exception:  # noqa: BLE001
        return ""


def mac_user_for_path(path, lstat_fn=None, name_fn=None):
    """Seperti user_for_path, dengan batas uid macOS (501)."""
    try:
        uid = int((lstat_fn or os.lstat)(path).st_uid)
    except (OSError, AttributeError, ValueError):
        return ""
    if uid < MAC_MIN_HUMAN_UID or uid in MAC_NOBODY_UIDS:
        return ""
    try:
        if name_fn is not None:
            return name_fn(uid) or ""
        import pwd
        return pwd.getpwuid(uid).pw_name
    except Exception:  # noqa: BLE001
        return ""


def mac_osascript_cmd(title, text, dialog=False, seconds=60):
    """osascript dengan judul/isi sebagai argv (tidak pernah disisipkan ke teks
    AppleScript, jadi tanda kutip di nama file tidak bisa menyuntik perintah)."""
    if dialog:
        body = ('display dialog (item 2 of argv) with title (item 1 of argv) '
                'buttons {"OK"} default button 1 with icon caution giving up after %d'
                % max(5, int(seconds)))
    else:
        body = "display notification (item 2 of argv) with title (item 1 of argv)"
    return [MAC_OSASCRIPT, "-e", "on run argv", "-e", body, "-e", "end run",
            str(title)[:120], str(text)[:900]]


def mac_notify_user(title, text, user="", dialog=False, runner=None, spawn=None,
                    uid_fn=None, root=None):
    """Pesan ke sesi grafis `user` (pemilik file) atau pengguna di layar. Agent
    root: `launchctl asuser <uid> sudo -u <user> osascript ...`. dialog=True:
    jendela peringatan yang tertutup sendiri setelah 60 detik, dijalankan tanpa
    menunggu. True bila perintah terkirim."""
    if not IS_MAC and runner is None and spawn is None:
        return False
    root = is_root() if root is None else root
    name = user or mac_active_user()
    if not name and root:
        return False
    cmd = mac_osascript_cmd(title, text, dialog=dialog)
    if root:
        try:
            if uid_fn is not None:
                uid = uid_fn(name)
            else:
                import pwd
                uid = pwd.getpwnam(name).pw_uid
        except Exception:  # noqa: BLE001
            if user:      # pemilik file tanpa sesi: coba pengguna di layar
                return mac_notify_user(title, text, "", dialog, runner, spawn, uid_fn, root)
            return False
        cmd = [MAC_LAUNCHCTL, "asuser", str(uid), MAC_SUDO, "-u", name, "--"] + cmd
    try:
        if dialog:
            (spawn or (lambda c: subprocess.Popen(
                c, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, start_new_session=True)))(cmd)
            return True
        code, _o, _e = (runner or _run)(cmd, timeout=10)
        return code == 0
    except Exception:  # noqa: BLE001
        return False


# --- pemilih per OS (dipakai modul lain supaya tidak bercabang sendiri) -------
def file_owner_user(path):
    """Pemilik file sebagai nama pengguna untuk agent root di Linux/macOS; ''
    di Windows atau bila tidak diketahui."""
    if IS_MAC:
        return mac_user_for_path(path)
    if IS_LINUX:
        return user_for_path(path)
    return ""
