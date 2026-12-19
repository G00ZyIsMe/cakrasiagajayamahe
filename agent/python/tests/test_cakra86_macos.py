"""CAKRA-86: agent on macOS 13+. Platform layer (diskutil plists from the real
test iMac in tests/macos_fixtures, plus a synthetic USB stick), volume read-only
via mount -u / diskutil, MacBackend + watcher, ClamAV from Homebrew (never run
as root when owned by a user), notifications through osascript argv.
Nothing here needs a Mac or root: every command goes through a fake runner.

The fixture Mac boots from an external USB SSD (disk2 -> APFS disk3): the boot
disk must never count as removable, or a USB block would make macOS read-only."""
import os
import plistlib
import shutil
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
if AGENT not in sys.path:
    sys.path.insert(0, AGENT)

import cakra_platform as cp  # noqa: E402
import usb_policy  # noqa: E402

FIX = os.path.join(HERE, "macos_fixtures")


def _load(name):
    with open(os.path.join(FIX, name), "rb") as f:
        return plistlib.load(f)


def _dump(obj):
    return plistlib.dumps(obj).decode("utf-8")


def _whole(ident, proto="USB", media="DataTraveler 3.0", internal=False, virtual="Physical"):
    return {"DeviceIdentifier": ident, "ParentWholeDisk": ident, "BusProtocol": proto,
            "Internal": internal, "VirtualOrPhysical": virtual, "MediaName": media,
            "OSInternalMedia": False, "MountPoint": ""}


def _vol(ident, mp, fstype="msdos", writable=True, name=None):
    return {"DeviceIdentifier": ident, "MountPoint": mp, "FilesystemType": fstype,
            "WritableVolume": writable, "VolumeName": name or os.path.basename(mp)}


class Diskutil:
    """Fake `diskutil` + `mount`: the real iMac listing plus extra disks."""

    def __init__(self, extra_wholes=(), extra_info=None, fail=False):
        self.listing = _load("list-external.plist")
        self.listing["AllDisksAndPartitions"] += list(extra_wholes)
        self.info = {
            "/": _load("info-root.plist"),
            "/System/Volumes/Data": _load("info-data.plist"),
            "disk2": _load("info-disk2.plist"), "disk3": _load("info-disk3.plist"),
            "disk6": _load("info-disk6.plist"), "disk7s1": _load("info-disk7s1.plist"),
        }
        self.info.update(extra_info or {})
        self.fail = fail
        self.calls = []
        self.results = {}     # tuple(cmd[:3]) -> (code, out, err)

    def __call__(self, cmd, timeout=None):
        self.calls.append(list(cmd))
        if self.fail:
            return 1, "", "diskutil: boom"
        key = tuple(cmd[:3])
        if key in self.results:
            return self.results[key]
        if cmd[0] == cp.MAC_DISKUTIL and cmd[1:3] == ["list", "-plist"]:
            return 0, _dump(self.listing), ""
        if cmd[0] == cp.MAC_DISKUTIL and cmd[1:3] == ["info", "-plist"]:
            info = self.info.get(cmd[3])
            return (0, _dump(info), "") if info else (1, "", "Could not find disk")
        return 0, "", ""


def usb_stick():
    """disk8 (FAT stick, label with a space) and disk9 -> APFS container disk10."""
    wholes = [
        {"Content": "FDisk_partition_scheme", "DeviceIdentifier": "disk8", "OSInternal": False,
         "Partitions": [{"Content": "DOS_FAT_32", "DeviceIdentifier": "disk8s1",
                         "MountPoint": "/Volumes/KINGSTON USB", "VolumeName": "KINGSTON USB"}]},
        {"Content": "GUID_partition_scheme", "DeviceIdentifier": "disk9", "OSInternal": False,
         "Partitions": [{"Content": "Apple_APFS", "DeviceIdentifier": "disk9s2"}]},
        {"APFSPhysicalStores": [{"DeviceIdentifier": "disk9s2"}], "DeviceIdentifier": "disk10",
         "APFSVolumes": [{"DeviceIdentifier": "disk10s1", "MountPoint": "/Volumes/Backup",
                          "VolumeName": "Backup"},
                         {"DeviceIdentifier": "disk10s2",
                          "MountPoint": "/private/var/folders/x/hidden"}]},
    ]
    info = {"disk8": _whole("disk8"), "disk9": _whole("disk9", media="Samsung T7"),
            "disk8s1": _vol("disk8s1", "/Volumes/KINGSTON USB", name="KINGSTON USB"),
            "disk10s1": _vol("disk10s1", "/Volumes/Backup", fstype="apfs", writable=False)}
    return wholes, info


class PlatformTests(unittest.TestCase):
    def test_os_label_and_arch(self):
        self.assertEqual(cp.os_label("Darwin", "15.4"), "macOS 15.4")
        self.assertEqual(cp.mac_arch_suffix(machine="arm64"), " (Apple Silicon)")
        self.assertEqual(cp.mac_arch_suffix(machine="x86_64"), " (Intel)")
        self.assertEqual(cp.mac_arch_suffix(machine="ppc"), "")
        with mock.patch.object(cp.platform, "mac_ver", lambda: ("14.5", ("", "", ""), "")), \
                mock.patch.object(cp.platform, "machine", lambda: "arm64"):
            self.assertEqual(cp.os_label("Darwin"), "macOS 14.5 (Apple Silicon)")
        self.assertEqual(cp.os_family("Darwin"), "macos")

    def test_whole(self):
        self.assertEqual(cp.mac_whole("disk4s1"), "disk4")
        self.assertEqual(cp.mac_whole("/dev/disk12s3s1"), "disk12")
        self.assertEqual(cp.mac_whole("sdb1"), "")

    def test_boot_disks_follow_apfs_physical_store(self):
        self.assertEqual(cp.mac_boot_disks(Diskutil()), {"disk2", "disk3"})

    def test_real_imac_has_no_removable_volume(self):
        # USB boot SSD, sealed system snapshot, Cryptex disk images: none count
        self.assertEqual(cp.mac_removable_volumes(Diskutil()), [])

    def test_usb_stick_and_apfs_usb_disk(self):
        wholes, info = usb_stick()
        vols = cp.mac_removable_volumes(Diskutil(wholes, info))
        self.assertEqual([v["mount"] for v in vols], ["/Volumes/KINGSTON USB", "/Volumes/Backup"])
        stick, apfs = vols
        self.assertEqual((stick["volume"], stick["disk"], stick["device"]),
                         ("disk8s1", "disk8", "/dev/disk8s1"))
        self.assertEqual((stick["fstype"], stick["ro"], stick["label"], stick["model"]),
                         ("msdos", False, "KINGSTON USB", "DataTraveler 3.0"))
        # APFS volume on a synthesized container: the disk is the physical one
        self.assertEqual((apfs["volume"], apfs["disk"], apfs["ro"]), ("disk10s1", "disk9", True))
        disks = cp.mac_usb_disks(vols)
        self.assertEqual([(d["name"], d["volumes"], d["ro"]) for d in disks],
                         [("disk8", ["disk8s1"], False), ("disk9", ["disk10s1"], True)])

    def test_internal_disk_image_and_virtual_are_skipped(self):
        wholes, info = usb_stick()
        info["disk8"] = _whole("disk8", proto="Disk Image")
        info["disk9"] = _whole("disk9", internal=True)
        self.assertEqual(cp.mac_removable_volumes(Diskutil(wholes, info)), [])
        info["disk8"] = _whole("disk8", virtual="Virtual")
        self.assertEqual(cp.mac_removable_volumes(Diskutil(wholes, info)), [])

    def test_boot_disk_on_usb_is_never_removable_even_under_volumes(self):
        # an extra volume of the boot SSD mounted under /Volumes stays excluded
        listing_extra = [{"DeviceIdentifier": "disk3", "APFSPhysicalStores":
                          [{"DeviceIdentifier": "disk2s2"}],
                          "APFSVolumes": [{"DeviceIdentifier": "disk3s9",
                                           "MountPoint": "/Volumes/Extra"}]}]
        du = Diskutil(listing_extra, {"disk3s9": _vol("disk3s9", "/Volumes/Extra")})
        self.assertEqual(cp.mac_removable_volumes(du), [])

    def test_diskutil_failure_and_garbage(self):
        self.assertEqual(cp.mac_removable_volumes(Diskutil(fail=True)), [])
        self.assertEqual(cp.mac_diskutil(["info", "x"], lambda c, timeout=None: (0, "<nope", "")),
                         {})

    def test_volume_mounts_reads_volumes_dir(self):
        tmp = tempfile.mkdtemp(prefix="c86v-")
        self.addCleanup(shutil.rmtree, tmp, True)
        for n in ("KINGSTON USB", "SSD"):
            os.mkdir(os.path.join(tmp, n))
        os.symlink("/", os.path.join(tmp, "Macintosh HD"))
        got = cp.mac_volume_mounts(tmp, ismount=lambda p: True)
        self.assertEqual(got, [os.path.join(tmp, "KINGSTON USB"), os.path.join(tmp, "SSD")])

    def test_users(self):
        st = lambda uid: (lambda _p: types.SimpleNamespace(st_uid=uid))  # noqa: E731
        name = lambda uid: {501: "rangga"}.get(uid, "")  # noqa: E731
        self.assertEqual(cp.mac_active_user(st(501), name), "rangga")
        self.assertEqual(cp.mac_active_user(st(0), name), "")       # login window
        self.assertEqual(cp.mac_user_for_path("/x", st(501), name), "rangga")
        self.assertEqual(cp.mac_user_for_path("/x", st(200), name), "")   # _system account
        self.assertEqual(cp.mac_user_for_path("/x", st(4294967294), name), "")
        with mock.patch.object(cp, "IS_MAC", True), mock.patch.object(cp, "IS_LINUX", False), \
                mock.patch.object(cp, "mac_user_for_path", lambda p: "rangga"):
            self.assertEqual(cp.file_owner_user("/x"), "rangga")


class ReadOnlyTests(unittest.TestCase):
    def _state(self, *states):
        seq = list(states)

        def info(_vol):
            mp, w = seq.pop(0) if len(seq) > 1 else seq[0]
            return {"MountPoint": mp, "WritableVolume": w}
        return info

    def test_mount_u_first(self):
        du = Diskutil()
        r = cp.mac_set_volume_read_only("disk8s1", True, du,
                                        self._state(("/Volumes/K", True), ("/Volumes/K", False)))
        self.assertEqual((r["status"], r["changed"]), ("ok", True))
        self.assertEqual(du.calls, [[cp.MAC_MOUNT, "-u", "-r", "/Volumes/K"]])

    def test_fallback_unmount_then_mount_readonly(self):
        du = Diskutil()
        du.results[(cp.MAC_MOUNT, "-u", "-r")] = (1, "", "mount: Resource busy")
        r = cp.mac_set_volume_read_only("/dev/disk8s1", True, du,
                                        self._state(("/Volumes/K", True)))
        self.assertEqual(r["status"], "ok")
        self.assertEqual(du.calls[1:], [[cp.MAC_DISKUTIL, "unmount", "disk8s1"],
                                        [cp.MAC_DISKUTIL, "mount", "readOnly", "disk8s1"]])

    def test_busy_volume_is_an_error_without_force(self):
        du = Diskutil()
        du.results[(cp.MAC_MOUNT, "-u", "-r")] = (1, "", "busy")
        du.results[(cp.MAC_DISKUTIL, "unmount", "disk8s1")] = (1, "", "dissented by PID 77")
        r = cp.mac_set_volume_read_only("disk8s1", True, du, self._state(("/Volumes/K", True)))
        self.assertEqual(r["status"], "error")
        self.assertIn("dissented", r["detail"])
        self.assertFalse(any("force" in c for call in du.calls for c in call))

    def test_noop_cases_run_nothing(self):
        du = Diskutil()
        r = cp.mac_set_volume_read_only("disk8s1", True, du, self._state(("/Volumes/K", False)))
        self.assertEqual((r["status"], r["changed"]), ("ok", False))
        r = cp.mac_set_volume_read_only("disk8s1", True, du, self._state(("", None)))
        self.assertIn("tidak ter-mount", r["detail"])          # never mounts on its own
        r = cp.mac_set_volume_read_only("disk8s1", False, du, self._state(("/Volumes/K", True)))
        self.assertFalse(r["changed"])
        self.assertEqual(du.calls, [])
        self.assertEqual(cp.mac_set_volume_read_only("../etc", True, du)["status"], "error")

    def test_lift(self):
        du = Diskutil()
        r = cp.mac_set_volume_read_only("disk8s1", False, du,
                                        self._state(("/Volumes/K", False), ("/Volumes/K", True)))
        self.assertTrue(r["changed"])
        self.assertEqual(du.calls, [[cp.MAC_MOUNT, "-u", "-w", "/Volumes/K"]])


class NotifyTests(unittest.TestCase):
    def test_osascript_argv_not_script(self):
        evil = 'a" & do shell script "touch /tmp/x'
        cmd = cp.mac_osascript_cmd("Judul", evil)
        self.assertEqual(cmd[-2:], ["Judul", evil])
        self.assertFalse(any(evil in part for part in cmd[:-2]))
        self.assertIn("display dialog", " ".join(cp.mac_osascript_cmd("t", "x", dialog=True)))

    def test_root_goes_through_launchctl_asuser(self):
        calls, spawned = [], []
        ok = cp.mac_notify_user("T", "isi", user="rangga",
                                runner=lambda c, timeout=None: calls.append(c) or (0, "", ""),
                                uid_fn=lambda n: 501, root=True)
        self.assertTrue(ok)
        self.assertEqual(calls[0][:7], [cp.MAC_LAUNCHCTL, "asuser", "501", cp.MAC_SUDO,
                                        "-u", "rangga", "--"])
        ok = cp.mac_notify_user("T", "isi", user="rangga", dialog=True, spawn=spawned.append,
                                uid_fn=lambda n: 501, root=True)
        self.assertTrue(ok and "display dialog" in " ".join(spawned[0]))

    def test_unknown_owner_falls_back_to_console_user(self):
        calls = []

        def uid(n):
            if n == "ghost":
                raise KeyError(n)
            return 502
        with mock.patch.object(cp, "mac_active_user", lambda: "dina"):
            cp.mac_notify_user("T", "x", user="ghost", uid_fn=uid, root=True,
                               runner=lambda c, timeout=None: calls.append(c) or (0, "", ""))
        self.assertIn("dina", calls[0])

    def test_non_root_runs_osascript_directly(self):
        calls = []
        cp.mac_notify_user("T", "x", user="me", root=False,
                           runner=lambda c, timeout=None: calls.append(c) or (0, "", ""))
        self.assertEqual(calls[0][0], cp.MAC_OSASCRIPT)

    def test_malware_popup_on_mac_is_a_dialog(self):
        from malware import notify
        got = {}
        with mock.patch.object(notify.sys, "platform", "darwin"), \
                mock.patch.object(cp, "mac_notify_user",
                                  lambda t, x, user="", dialog=False: got.update(
                                      user=user, dialog=dialog) or True):
            self.assertTrue(notify.show("virus", log_fn=lambda *_: None, user="rangga"))
        self.assertEqual(got, {"user": "rangga", "dialog": True})


class FakeMacPlat:
    """MacBackend dependencies: volumes with a ro flag, a call log."""
    IS_MAC = True

    def __init__(self, root=True):
        self.root = root
        self.vols = [{"volume": "disk8s1", "disk": "disk8", "mount": "/Volumes/K", "ro": False},
                     {"volume": "disk11s1", "disk": "disk11", "mount": "/Volumes/WIN",
                      "ro": True}]   # NTFS: read-only by nature
        self.calls = []
        self.mounts = ["/Volumes/K", "/Volumes/WIN"]

    def is_root(self):
        return self.root

    def mac_forget_cache(self):
        pass

    def mac_removable_volumes(self):
        return [dict(v) for v in self.vols]

    def mac_usb_disks(self):
        return cp.mac_usb_disks(self.mac_removable_volumes())

    def mac_volume_mounts(self):
        return list(self.mounts)

    def mac_set_volume_read_only(self, vol, on):
        self.calls.append((vol, on))
        for v in self.vols:
            if v["volume"] == vol:
                changed = v["ro"] != on
                v["ro"] = on
                return {"status": "ok", "detail": vol, "changed": changed}
        return {"status": "ok", "detail": "tidak ter-mount", "changed": False}


class MacBackendTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="c86b-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_block_and_lift_through_enforcer(self):
        plat = FakeMacPlat()
        be = usb_policy.MacBackend(plat, start_thread=False)
        enf = usb_policy.UsbEnforcer(self.tmp, backend=be, log_fn=lambda *_: None)
        self.assertTrue(be.state_path.endswith("usb_macos.json"))   # bound by the enforcer
        state, detail = enf.apply("block_write")
        self.assertEqual(state, "blocked", detail)
        self.assertIn("remount read-only USB macOS", detail)
        self.assertEqual(plat.calls, [("disk8s1", True)])
        self.assertEqual(be.made_ro, ["disk8s1"])
        # idempotent while everything is ro and the watcher runs
        plat.calls.clear()
        enf.apply("block_write")
        self.assertEqual(plat.calls, [])
        # an admin re-mounted it rw from Disk Utility: the next tick reapplies
        plat.vols[0]["ro"] = False
        enf.apply("block_write")
        self.assertEqual(plat.calls, [("disk8s1", True)])
        # state survives a restart of the agent
        be2 = usb_policy.MacBackend(plat, start_thread=False)
        be2.bind_state(self.tmp)
        self.assertEqual(be2.made_ro, ["disk8s1"])
        plat.calls.clear()
        state, detail = enf.apply("allow")
        self.assertEqual(state, "allowed")
        # only what the agent made read-only is lifted; the NTFS volume is untouched
        self.assertEqual(plat.calls, [("disk8s1", False)])
        self.assertFalse(be.watching)
        self.assertEqual(be.made_ro, [])

    def test_unplugged_volume_is_forgotten(self):
        plat = FakeMacPlat()
        be = usb_policy.MacBackend(plat, start_thread=False)
        be.bind_state(self.tmp)
        be.global_set(True)
        plat.vols = plat.vols[1:]        # stick pulled out; disk8s1 may be reused later
        be.apply_all()
        self.assertEqual(be.made_ro, [])

    def test_native_usb_keys_are_volumes(self):
        plat = FakeMacPlat()
        enf = usb_policy.UsbEnforcer(self.tmp, backend=usb_policy.MacBackend(
            plat, start_thread=False), log_fn=lambda *_: None)
        state, detail = enf.apply("block_write", native_usb=True)
        self.assertEqual(state, "blocked")
        self.assertIn("disk8s1", enf.own["read_only"])

    def test_not_root_or_not_mac(self):
        enf = usb_policy.UsbEnforcer(self.tmp, backend=usb_policy.MacBackend(
            FakeMacPlat(root=False), start_thread=False), log_fn=lambda *_: None)
        state, detail = enf.apply("block_write")
        self.assertEqual(state, "error")
        self.assertIn("macOS tidak berjalan sebagai root", detail)
        plat = FakeMacPlat()
        plat.IS_MAC = False
        self.assertIn("bukan macOS", usb_policy.MacBackend(plat).unsupported_reason())

    def test_watcher_makes_new_volume_read_only(self):
        plat = FakeMacPlat()
        plat.mounts = ["/Volumes/WIN"]
        be = usb_policy.MacBackend(plat, poll_seconds=0.01)
        be.bind_state(self.tmp, log_fn=lambda *_: None)
        stop = threading.Event()
        ticks = []

        def mounts():
            ticks.append(1)
            if len(ticks) >= 3:
                stop.set()
            return ["/Volumes/WIN"] if len(ticks) == 1 else ["/Volumes/WIN", "/Volumes/K"]
        plat.mac_volume_mounts = mounts
        be._watch_loop(stop)
        self.assertIn(("disk8s1", True), plat.calls)

    def test_watcher_thread_starts_and_stops(self):
        plat = FakeMacPlat()
        be = usb_policy.MacBackend(plat, poll_seconds=0.01)
        be.bind_state(self.tmp, log_fn=lambda *_: None)
        be.global_set(True)
        self.assertTrue(be._thread.is_alive())
        self.assertTrue(be.global_get())
        th = be._thread
        be.global_set(False)
        th.join(1)
        self.assertFalse(th.is_alive())
        self.assertFalse(be.global_get())

    def test_default_backend_on_mac(self):
        with mock.patch.object(usb_policy.sys, "platform", "darwin"):
            self.assertIsInstance(usb_policy.default_backend(), usb_policy.MacBackend)
        with mock.patch.object(usb_policy.sys, "platform", "linux"):
            self.assertIsInstance(usb_policy.default_backend(), usb_policy.LinuxBackend)


class ClamAVMacTests(unittest.TestCase):
    def test_homebrew_binary_never_runs_as_root(self):
        from malware.clamav import ClamAVDetector
        d = ClamAVDetector(5, clamscan="/opt/homebrew/bin/clamscan", clamdscan="", sockets=())
        st = lambda uid: (lambda _p: types.SimpleNamespace(st_uid=uid))  # noqa: E731
        cmd = ["/opt/homebrew/bin/clamscan", "x"]
        self.assertEqual(d.run_as_owner(cmd, st(501), st(501), euid=0),
                         ["/usr/bin/sudo", "-n", "-u", "#501", "--"] + cmd)
        # symlink owned by root, Cellar target owned by the brew user
        self.assertEqual(d.run_as_owner(cmd, st(0), st(501), euid=0)[:4],
                         ["/usr/bin/sudo", "-n", "-u", "#501"])
        self.assertEqual(d.run_as_owner(cmd, st(0), st(0), euid=0), cmd)      # apt / pkg
        self.assertEqual(d.run_as_owner(cmd, st(501), st(501), euid=501), cmd)  # not root

    def test_scan_uses_owner_prefix(self):
        from malware.clamav import ClamAVDetector
        calls = []
        d = ClamAVDetector(5, runner=lambda c, t: calls.append(c) or types.SimpleNamespace(
            returncode=0, stdout="", stderr=""), clamscan="/opt/homebrew/bin/clamscan",
            clamdscan="", sockets=())
        with mock.patch.object(d, "run_as_owner", lambda c: ["SUDO"] + c):
            d.scan("/Volumes/K")
        self.assertEqual(calls[0][:2], ["SUDO", "/opt/homebrew/bin/clamscan"])

    def test_homebrew_paths_and_message(self):
        from malware import clamav
        tmp = tempfile.mkdtemp(prefix="c86c-")
        self.addCleanup(shutil.rmtree, tmp, True)
        exe = os.path.join(tmp, "clamscan")
        with open(exe, "w") as f:
            f.write("#!/bin/sh\n")
        os.chmod(exe, 0o755)
        with mock.patch.object(clamav.sys, "platform", "darwin"), \
                mock.patch.object(clamav.shutil, "which", lambda n: None), \
                mock.patch.object(clamav, "MAC_BIN_DIRS", (tmp,)):
            self.assertEqual(clamav._which("clamscan"), exe)
            d = clamav.ClamAVDetector(5)
            self.assertIn(clamav.MAC_CLAMD_SOCKETS[0], d.sockets)
            self.assertFalse(any(s.startswith("/tmp/") for s in d.sockets))
            self.assertEqual(clamav.ClamAVDetector(5, clamscan="", clamdscan="").available(),
                             "ClamAV tidak terpasang (brew install clamav)")
        with mock.patch.object(clamav.sys, "platform", "linux"), \
                mock.patch.object(clamav.shutil, "which", lambda n: None):
            self.assertEqual(clamav._which("clamscan"), "")

    def test_guard_picks_clamav_on_mac(self):
        from malware import scanner
        tmp = tempfile.mkdtemp(prefix="c86g-")
        self.addCleanup(shutil.rmtree, tmp, True)
        with mock.patch.object(scanner.sys, "platform", "darwin"):
            g = scanner.MalwareGuard({}, tmp, log_fn=lambda *_: None, list_drives_fn=list)
            self.assertEqual(g.defender.name, "clamav")
            self.assertEqual(g.headers().get("X-Cakra-Malware-Engine"), "clamav")
            with mock.patch.object(cp, "mac_user_for_path", lambda p: "rangga"):
                self.assertEqual(g._user_for("/Users/rangga/Downloads/a.exe"), "rangga")


class DetectionWiringTests(unittest.TestCase):
    def test_profiles_on_mac(self):
        from malware import folders
        with mock.patch.object(folders.sys, "platform", "darwin"), \
                mock.patch.object(folders.glob, "glob", lambda pat: [
                    "/Users/rangga", "/Users/Shared", "/Users/Guest", "/Users/.localized"]
                    if pat == "/Users/*" else []), \
                mock.patch.object(folders.os.path, "isdir", lambda p: True), \
                mock.patch.object(folders.os.path, "expanduser", lambda p: "/Users/rangga"):
            self.assertEqual(folders.profiles(), ["/Users/rangga"])

    def test_removable_scanner_on_mac(self):
        import endpoint_vectors as ev
        with mock.patch.object(ev, "CURRENT_OS", "darwin"), \
                mock.patch.object(cp, "mac_removable_volumes",
                                  lambda: [{"mount": "/Volumes/KINGSTON USB"}]):
            self.assertEqual(ev.RemovableScanner.list_drives(), ["/Volumes/KINGSTON USB"])

    def test_visibility_and_data_flow_on_mac(self):
        import data_flow
        import endpoint_visibility as evis
        vol = {"mount": "/Volumes/KINGSTON USB", "fstype": "msdos", "model": "DataTraveler 3.0",
               "label": "KINGSTON USB"}
        with mock.patch.object(evis.sys, "platform", "darwin"), \
                mock.patch.object(evis, "IS_WINDOWS", False), \
                mock.patch.object(cp, "mac_removable_volumes", lambda: [vol]):
            got = evis.USBCollector.list_removable()
        self.assertEqual(list(got), [evis._norm("/Volumes/KINGSTON USB")])
        info = list(got.values())[0]
        self.assertEqual((info["device_type"], info["filesystem"], info["model"]),
                         ("usb", "msdos", "DataTraveler 3.0"))
        with mock.patch.object(data_flow, "CURRENT_OS", "darwin"), \
                mock.patch.object(cp, "mac_removable_volumes", lambda: [vol]):
            self.assertEqual(data_flow._posix_usb("/Volumes/KINGSTON USB/"),
                             {"label": "KINGSTON USB", "model": "DataTraveler 3.0"})

    def test_local_and_file_user_as_root_on_mac(self):
        import dlp_agent
        with mock.patch.object(dlp_agent.os, "name", "posix"), \
                mock.patch.object(dlp_agent.sys, "platform", "darwin"), \
                mock.patch.object(dlp_agent.os, "geteuid", lambda: 0, create=True), \
                mock.patch.object(cp, "mac_active_user", lambda: "rangga"), \
                mock.patch.object(cp, "mac_user_for_path", lambda p: "dina"):
            self.assertEqual(dlp_agent._local_user(), "rangga")
            self.assertEqual(dlp_agent._file_user("/Users/dina/a.docx", "rangga"), "dina")

    def test_full_disk_access_check(self):
        import dlp_agent

        def listdir(path):
            if path.endswith("Documents"):
                raise PermissionError(1, "Operation not permitted")
            return []
        ok, why = dlp_agent.mac_full_disk_access("rangga", listdir=listdir)
        self.assertFalse(ok)
        self.assertIn("/Users/rangga/Documents", why)
        self.assertIn("Akses Disk Penuh", why)
        self.assertTrue(dlp_agent.mac_full_disk_access("rangga", listdir=lambda p: [])[0])
        self.assertTrue(dlp_agent.mac_full_disk_access("")[0])

    def test_cli_usb_enforcement_on_mac(self):
        import dlp_agent
        enf = dlp_agent.OSEndpointEnforcer.__new__(dlp_agent.OSEndpointEnforcer)
        enf.cfg, enf.os_name = {}, "Darwin"
        with mock.patch.object(usb_policy.MacBackend, "supported", lambda self: False):
            self.assertIn("root", enf.apply_usb_policy(True)["detail"])


class SharedWatcherTests(unittest.TestCase):
    """The DLP and malware watchers watch the same folder. On macOS (FSEvents) a
    second observer for that folder died with "already scheduled"; they now share
    one observer. Runs with the real watchdog (inotify here, FSEvents on a Mac)."""

    def test_two_watchers_same_folder_both_see_files(self):
        import time
        import data_flow
        if not data_flow.HAS_WATCHDOG:
            self.skipTest("watchdog")
        tmp = os.path.realpath(tempfile.mkdtemp(prefix="c86w-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        a = data_flow.FlowWatcher([".txt"], shared=True)
        b = data_flow.FlowWatcher([".txt"], shared=True)
        a.sync([tmp])
        b.sync([tmp])
        self.assertIs(a._observer, b._observer)

        def wait(w, name):
            for _ in range(60):
                got = w.drain(0.2)
                if any(p.endswith(name) for p in got):
                    return True
                time.sleep(0.1)
            return False
        time.sleep(0.5)
        with open(os.path.join(tmp, "one.txt"), "w") as f:
            f.write("x")
        self.assertTrue(wait(a, "one.txt"))
        self.assertTrue(wait(b, "one.txt"))
        a.stop()                      # leaving must not cut off the other watcher
        with open(os.path.join(tmp, "two.txt"), "w") as f:
            f.write("x")
        self.assertTrue(wait(b, "two.txt"))
        b.stop()

    def test_default_is_shared_only_on_mac(self):
        import data_flow
        with mock.patch.object(data_flow.sys, "platform", "darwin"):
            self.assertTrue(data_flow.FlowWatcher([".txt"]).shared)
            self.assertFalse(data_flow.FlowWatcher([".txt"], observer_factory=object).shared)
        with mock.patch.object(data_flow.sys, "platform", "linux"):
            self.assertFalse(data_flow.FlowWatcher([".txt"]).shared)


if __name__ == "__main__":
    unittest.main()
