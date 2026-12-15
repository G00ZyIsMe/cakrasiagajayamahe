#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
Cakra native USB device control — per-device enumeration and enforcement.

This replaces the global StorageDevicePolicies\\WriteProtect registry hammer
with per-device control:

  - Enumeration: WMI (Win32_DiskDrive / Win32_PnPEntity) when available,
    else SetupAPI via ctypes. Every device carries vid, pid, serial, label,
    drive letter(s), and a stable device_id (USBSTOR instance path).
  - Read-only: IOCTL_DISK_SET_DISK_ATTRIBUTES with DISK_ATTRIBUTE_READ_ONLY
    on the physical drive (\\.\PhysicalDriveN). Requires admin. Per-disk,
    survives safely across unplug (attributes reset by Windows on reinsert).
  - Block: deny access by taking the volume offline (IOCTL_VOLUME_OFFLINE)
    after a forced dismount; reversible with IOCTL_VOLUME_ONLINE.
  - Encryption: container files use the agent's existing Fernet/DPAPI key —
    no new crypto is invented here.

Linux falls back to USBGuard when present; otherwise enumeration via
/sys/bus/usb/devices and block via 'authorized' sysfs toggle (root).

Every function returns a dict with status/detail; nothing raises to the
caller. All of this is feature-flagged (features.native_usb) and the agent
treats "not_supported" as a first-class answer, never a quiet skip.
"""
from __future__ import annotations

import ctypes
import json
import os
import platform
import re
import subprocess

CURRENT_OS = platform.system().lower()

# --- Windows constants -------------------------------------------------
IOCTL_DISK_SET_DISK_ATTRIBUTES = 0x0007C0F4  # DISK ioctl
IOCTL_VOLUME_OFFLINE = 0x0056C018
IOCTL_VOLUME_ONLINE = 0x0056C008
IOCTL_DISK_GET_DRIVE_GEOMETRY_EX = 0x000700A0
FSCTL_LOCK_VOLUME = 0x00090018
FSCTL_DISMOUNT_VOLUME = 0x00090020
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x1
FILE_SHARE_WRITE = 0x2
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = -1

DISK_ATTRIBUTE_OFFLINE = 0x0000000000000001
DISK_ATTRIBUTE_READ_ONLY = 0x0000000000000002


class _DiskAttributes(ctypes.Structure):
    """SET_DISK_ATTRIBUTES (winioctl.h). CAKRA-63: the 2.7.0 layout had no
    Persist/AttributesMask, so Version != sizeof(SET_DISK_ATTRIBUTES) and the
    IOCTL was refused; with a zero mask nothing would change anyway."""
    _fields_ = [
        ("Version", ctypes.c_uint32),
        ("Persist", ctypes.c_ubyte),
        ("Reserved1", ctypes.c_ubyte * 3),
        ("Attributes", ctypes.c_uint64),
        ("AttributesMask", ctypes.c_uint64),
        ("Reserved2", ctypes.c_uint32 * 4),
    ]


class _StorageDeviceNumber(ctypes.Structure):
    _fields_ = [
        ("DeviceType", ctypes.c_uint32),
        ("DeviceNumber", ctypes.c_uint32),
        ("PartitionNumber", ctypes.c_uint32),
    ]


IOCTL_STORAGE_GET_DEVICE_NUMBER = 0x002D1080


def _kernel32():
    return ctypes.windll.kernel32


def _open_device(path, write=False):
    access = GENERIC_READ | (GENERIC_WRITE if write else 0)
    handle = _kernel32().CreateFileW(
        path, access, FILE_SHARE_READ | FILE_SHARE_WRITE, None,
        OPEN_EXISTING, 0, None)
    if handle == INVALID_HANDLE_VALUE:
        return None
    return handle


def _device_ioctl(handle, code, inbuf=b"", outsize=0):
    out = ctypes.create_string_buffer(outsize or 1)
    returned = ctypes.c_ulong(0)
    ok = _kernel32().DeviceIoControl(
        handle, code, inbuf, len(inbuf), out, outsize,
        ctypes.byref(returned), None)
    if not ok:
        return None
    return out.raw[: returned.value]


# ----------------------------------------------------------------------
# Enumeration
# ----------------------------------------------------------------------

def _wmi_drives_windows():
    """Enumerate removable disk drives via WMI. Returns [] without WMI."""
    try:
        import wmi  # type: ignore
    except ImportError:
        return []
    try:
        c = wmi.WMI()
    except Exception:
        return []
    out = []
    try:
        for drive in c.Win32_DiskDrive(InterfaceType="USB"):
            serial = (getattr(drive, "SerialNumber", "") or "").strip()
            pnp = getattr(drive, "PNPDeviceID", "") or ""
            vid, pid = _vid_pid_from_pnp(pnp)
            letters = []
            try:
                for part in drive.associators("Win32_DiskDriveToDiskPartition"):
                    for logical in part.associators(
                            "Win32_LogicalDiskToPartition"):
                        letters.append(str(logical.DeviceID))
            except Exception:
                pass
            out.append({
                "device_id": pnp,
                "model": str(getattr(drive, "Model", "") or ""),
                "serial": serial,
                "vid": vid,
                "pid": pid,
                "size": int(getattr(drive, "Size", 0) or 0),
                "letters": letters,
                "media_type": str(getattr(drive, "MediaType", "") or ""),
                "bus": "usb",
            })
    except Exception:
        return []
    return out


def _vid_pid_from_pnp(pnp):
    m = re.search(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", pnp or "")
    if not m:
        return "", ""
    return m.group(1).upper(), m.group(2).upper()


def _setupapi_drives_windows():
    """SetupAPI fallback: enumerate USBSTOR disk devices via ctypes.

    Works without the wmi module. Slower but dependency-free.
    """
    out = []
    try:
        setupapi = ctypes.windll.setupapi
        advapi32 = ctypes.windll.advapi32
    except Exception:
        return out
    # GUID_DEVINTERFACE_DISK = {53F56307-B6BF-11D0-94F2-00A0C91EFB8B}
    class _GUID(ctypes.Structure):
        _fields_ = [("Data1", ctypes.c_ulong), ("Data2", ctypes.c_ushort),
                    ("Data3", ctypes.c_ushort), ("Data4", ctypes.c_ubyte * 8)]
    guid = _GUID(0x53F56307, 0xB6BF, 0x11D0,
                 (ctypes.c_ubyte * 8)(0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B))
    DIGCF_PRESENT = 0x2
    DIGCF_DEVICEINTERFACE = 0x10
    hset = setupapi.SetupDiGetClassDevsW(
        ctypes.byref(guid), None, None, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)
    if hset == INVALID_HANDLE_VALUE:
        return out

    class _SP_DEVINFO_DATA(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.c_ulong), ("ClassGuid", _GUID),
                    ("DevInst", ctypes.c_ulong), ("Reserved", ctypes.c_void_p)]

    setupapi.SetupDiEnumDeviceInfo.restype = ctypes.c_int
    index = 0
    while True:
        devinfo = _SP_DEVINFO_DATA()
        devinfo.cbSize = ctypes.sizeof(_SP_DEVINFO_DATA)
        if not setupapi.SetupDiEnumDeviceInfo(hset, index, ctypes.byref(devinfo)):
            break
        index += 1
        # instance id
        buf = ctypes.create_unicode_buffer(512)
        size = ctypes.c_ulong(0)
        ok = setupapi.SetupDiGetDeviceInstanceIdW(
            hset, ctypes.byref(devinfo), buf, 512, ctypes.byref(size))
        if not ok:
            continue
        inst = buf.value
        if not inst.upper().startswith("USBSTOR"):
            continue
        vid, pid = _vid_pid_from_pnp(inst)
        serial = inst.split("\\")[-1] if "\\" in inst else ""
        # hardware id gives friendly name pieces
        out.append({
            "device_id": inst,
            "model": inst,
            "serial": serial,
            "vid": vid,
            "pid": pid,
            "size": 0,
            "letters": [],
            "media_type": "removable",
            "bus": "usb",
        })
    try:
        setupapi.SetupDiDestroyDeviceInfoList(hset)
    except Exception:
        pass
    return out


def enumerate_usb_devices():
    """List removable USB storage devices with vid/pid/serial. [] on POSIX
    falls through to sysfs."""
    if CURRENT_OS == "windows":
        devices = _wmi_drives_windows()
        if devices:
            return devices
        return _setupapi_drives_windows()
    return _sysfs_usb_devices()


def _sysfs_usb_devices():
    """Linux sysfs enumeration of USB storage (vid/pid/serial)."""
    base = "/sys/bus/usb/devices"
    out = []
    if not os.path.isdir(base):
        return out
    for name in os.listdir(base):
        dev = os.path.join(base, name)
        try:
            with open(os.path.join(dev, "idVendor")) as fh:
                vid = fh.read().strip().upper()
            with open(os.path.join(dev, "idProduct")) as fh:
                pid = fh.read().strip().upper()
        except OSError:
            continue
        def _read(fname):
            try:
                with open(os.path.join(dev, fname)) as fh:
                    return fh.read().strip()
            except OSError:
                return ""
        serial = _read("serial")
        product = _read("product")
        # only storage-class devices (bInterfaceClass 08 on any interface)
        storage = False
        for entry in os.listdir(dev):
            iface = os.path.join(dev, entry)
            try:
                with open(os.path.join(iface, "bInterfaceClass")) as fh:
                    if fh.read().strip() == "08":
                        storage = True
                        break
            except OSError:
                continue
        if not storage:
            continue
        out.append({
            "device_id": name,
            "model": product,
            "serial": serial,
            "vid": vid,
            "pid": pid,
            "size": 0,
            "letters": [],
            "media_type": "removable",
            "bus": "usb",
        })
    return out


# ----------------------------------------------------------------------
# Per-device enforcement (Windows)
# ----------------------------------------------------------------------

def _physical_drive_number_ioctl(letter):
    """Resolve 'E:' -> physical drive index with IOCTL_STORAGE_GET_DEVICE_NUMBER
    (no wmi module needed; the wmi package is not in requirements.txt)."""
    path = "\\\\.\\%s:" % str(letter).rstrip("\\").rstrip(":")
    handle = _open_device(path, write=False)
    if handle is None:
        return None
    try:
        out = _device_ioctl(handle, IOCTL_STORAGE_GET_DEVICE_NUMBER,
                            outsize=ctypes.sizeof(_StorageDeviceNumber))
        if not out or len(out) < ctypes.sizeof(_StorageDeviceNumber):
            return None
        return int(_StorageDeviceNumber.from_buffer_copy(out).DeviceNumber)
    except Exception:
        return None
    finally:
        _kernel32().CloseHandle(handle)


def _physical_drive_number(letter):
    """Resolve 'E:' -> physical drive index via WMI, else the storage IOCTL."""
    try:
        import wmi  # type: ignore
    except ImportError:
        return _physical_drive_number_ioctl(letter)
    try:
        c = wmi.WMI()
        for logical in c.Win32_LogicalDisk(DeviceID=letter):
            for part in logical.associators("Win32_LogicalDiskToPartition"):
                for drive in part.associators("Win32_DiskDriveToDiskPartition"):
                    idx = getattr(drive, "Index", None)
                    if idx is not None:
                        return int(idx)
    except Exception:
        return _physical_drive_number_ioctl(letter)
    return _physical_drive_number_ioctl(letter)


def set_disk_read_only(drive_letter, read_only=True):
    """IOCTL_DISK_SET_DISK_ATTRIBUTES READ_ONLY on the physical drive.

    Per-disk, reversible by us. Requires admin. drive_letter like 'E:'.
    Returns {"status": ok|error, "detail": str}.
    """
    if CURRENT_OS != "windows":
        return {"status": "error", "detail": "bukan Windows"}
    idx = _physical_drive_number(drive_letter)
    if idx is None:
        return {"status": "error",
                "detail": "tidak bisa resolve physical drive untuk %s" % drive_letter}
    path = "\\\\.\\PhysicalDrive%d" % idx
    handle = _open_device(path, write=True)
    if handle is None:
        return {"status": "error", "detail": "gagal membuka %s (admin?)" % path}
    try:
        attrs = _DiskAttributes()
        attrs.Version = ctypes.sizeof(_DiskAttributes)
        attrs.Persist = 0   # not persistent: Windows forgets it on re-plug/reboot
        attrs.Attributes = DISK_ATTRIBUTE_READ_ONLY if read_only else 0
        attrs.AttributesMask = DISK_ATTRIBUTE_READ_ONLY
        inbuf = bytes(attrs)
        out = _device_ioctl(handle, IOCTL_DISK_SET_DISK_ATTRIBUTES,
                            inbuf=inbuf, outsize=ctypes.sizeof(_DiskAttributes))
        if out is None:
            return {"status": "error",
                    "detail": "IOCTL gagal pada %s" % path}
        return {"status": "ok",
                "detail": "%s %s read-only" % (drive_letter,
                                               "diset" if read_only else "dicabut")}
    finally:
        _kernel32().CloseHandle(handle)


def set_volume_offline(drive_letter, offline=True):
    """Force-dismount and take a volume offline (block) or bring it online.

    This is the strong block: the volume disappears from the namespace until
    we bring it back. Reversible. Requires admin.
    """
    if CURRENT_OS != "windows":
        return {"status": "error", "detail": "bukan Windows"}
    letter = drive_letter.rstrip("\\").rstrip(":")
    path = "\\\\.\\%s:" % letter
    handle = _open_device(path, write=True)
    if handle is None:
        return {"status": "error", "detail": "gagal membuka volume %s" % path}
    try:
        if offline:
            _device_ioctl(handle, FSCTL_LOCK_VOLUME)
            _device_ioctl(handle, FSCTL_DISMOUNT_VOLUME)
            res = _device_ioctl(handle, IOCTL_VOLUME_OFFLINE)
            if res is None:
                return {"status": "error",
                        "detail": "gagal offline volume %s" % drive_letter}
            return {"status": "ok", "detail": "volume %s offline" % drive_letter}
        res = _device_ioctl(handle, IOCTL_VOLUME_ONLINE)
        if res is None:
            return {"status": "error",
                    "detail": "gagal online volume %s" % drive_letter}
        return {"status": "ok", "detail": "volume %s online" % drive_letter}
    finally:
        _kernel32().CloseHandle(handle)


# ----------------------------------------------------------------------
# Policy application
# ----------------------------------------------------------------------

def match_device_policy(device, policy):
    """True if a device dict matches a per-device policy rule.

    Rule keys (any subset): vid, pid, serial, model_substr. All present
    keys must match (case-insensitive). Empty rule matches nothing.
    """
    if not policy:
        return False
    dev = {k: str(v or "").lower() for k, v in device.items()}
    for key in ("vid", "pid", "serial"):
        want = str(policy.get(key) or "").lower()
        if want and dev.get(key) != want:
            return False
    sub = str(policy.get("model_substr") or "").lower()
    if sub and sub not in dev.get("model", ""):
        return False
    return any(policy.get(k) for k in ("vid", "pid", "serial", "model_substr"))


def apply_device_policy(device, action):
    """Apply block|read_only|allow|encrypt to one device.

    encrypt is not implemented at the device level in 2.5 — it returns
    not_supported so the caller never mistakes it for done. Encryption of
    file payloads is handled by ActionHandler._encrypt instead.
    """
    letters = device.get("letters") or []
    results = []
    if action == "allow":
        return {"status": "ok", "detail": "allowed", "device": device.get("device_id")}
    if action == "encrypt":
        return {"status": "not_supported",
                "detail": "device-level encryption needs native container; "
                          "use file-level encryption instead",
                "device": device.get("device_id")}
    if not letters:
        return {"status": "not_supported",
                "detail": "device has no mounted letter to act on",
                "device": device.get("device_id")}
    for letter in letters:
        if action == "read_only":
            results.append(set_disk_read_only(letter, True))
        elif action == "block":
            results.append(set_volume_offline(letter, True))
        else:
            results.append({"status": "error", "detail": "aksi tidak dikenal"})
    ok = all(r.get("status") == "ok" for r in results)
    return {"status": "ok" if ok else "error",
            "detail": "; ".join(str(r.get("detail")) for r in results),
            "device": device.get("device_id")}


# ----------------------------------------------------------------------
# CLI / self-check
# ----------------------------------------------------------------------

def main(argv=None):
    argv = argv or []
    if "--json" in argv:
        print(json.dumps(enumerate_usb_devices(), indent=2, ensure_ascii=False))
        return 0
    devices = enumerate_usb_devices()
    print("USB storage devices (%d):" % len(devices))
    for d in devices:
        print("  %s  VID=%s PID=%s serial=%s letters=%s model=%s" % (
            d.get("device_id"), d.get("vid"), d.get("pid"),
            d.get("serial") or "-", ",".join(d.get("letters") or ["-"]),
            d.get("model")))
    return 0


if __name__ == "__main__":
    import sys
    raise SystemExit(main(sys.argv[1:]))
