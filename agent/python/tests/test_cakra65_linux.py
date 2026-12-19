"""CAKRA-65: agent on Ubuntu/Linux. Platform layer, USB disks and mounts from a
fake sysfs + /proc/mounts, udev read-only block, ClamAV detector, OS header.
Nothing here needs root or touches the host: every path is a temp folder and
every command goes through a fake runner."""
import os
import shutil
import sys
import tempfile
import types
import unittest
from collections import namedtuple
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
if AGENT not in sys.path:
    sys.path.insert(0, AGENT)

import cakra_platform as cp  # noqa: E402
import usb_policy  # noqa: E402

User = namedtuple("User", "name terminal host started pid")


class FakeSys:
    """Fake /sys/block + /sys/class/block with an internal NVMe disk, a USB stick
    sdb (two partitions, serial on the usb device) and an internal SATA sda."""

    def __init__(self, root):
        self.root = root
        self.block = os.path.join(root, "sys", "block")
        self.cls = os.path.join(root, "sys", "class", "block")
        os.makedirs(self.block)
        os.makedirs(self.cls)
        self.add_disk("nvme0n1", "devices/pci0000:00/0000:00:1d.0/nvme/nvme0/nvme0n1",
                      parts=["nvme0n1p1", "nvme0n1p2"])
        self.add_disk("sda", "devices/pci0000:00/0000:00:17.0/ata1/host0/target0/block/sda",
                      parts=["sda1"])
        usbdev = "devices/pci0000:00/0000:00:14.0/usb1/1-2"
        os.makedirs(os.path.join(root, usbdev))
        with open(os.path.join(root, usbdev, "serial"), "w") as f:
            f.write("60A44C42\n")
        with open(os.path.join(root, usbdev, "idVendor"), "w") as f:
            f.write("0951\n")
        self.add_disk("sdb", usbdev + "/1-2:1.0/host6/target6:0:0/6:0:0:0/block/sdb",
                      parts=["sdb1", "sdb2"], removable="1", model="DataTraveler 3.0")
        self.add_disk("loop0", "devices/virtual/block/loop0")

    def add_disk(self, name, rel, parts=(), removable="0", model="", ro="0"):
        real = os.path.join(self.root, rel)
        os.makedirs(os.path.join(real, "device"), exist_ok=True)
        for fn, val in (("removable", removable), ("size", "31457280"), ("ro", ro)):
            with open(os.path.join(real, fn), "w") as f:
                f.write(val + "\n")
        with open(os.path.join(real, "device", "model"), "w") as f:
            f.write(model + "\n")
        os.symlink(real, os.path.join(self.block, name))
        os.symlink(real, os.path.join(self.cls, name))
        for p in parts:
            pdir = os.path.join(real, p)
            os.makedirs(pdir)
            with open(os.path.join(pdir, "partition"), "w") as f:
                f.write("1\n")
            os.symlink(pdir, os.path.join(self.cls, p))


MOUNTS = """\
/dev/nvme0n1p2 / ext4 rw,relatime 0 0
/dev/nvme0n1p1 /boot/efi vfat rw 0 0
/dev/sda1 /data ext4 rw 0 0
/dev/sdb1 /media/rangga/KINGSTON\\040USB vfat rw,nosuid,nodev,uid=1000 0 0
/dev/sdb2 /media/rangga/BACKUP ext4 ro,nosuid 0 0
tmpfs /run tmpfs rw 0 0
"""


class Runner:
    def __init__(self, code=0, out="", err=""):
        self.calls, self.code, self.out, self.err = [], code, out, err

    def __call__(self, cmd, timeout=None):
        self.calls.append(list(cmd))
        return self.code, self.out, self.err


class PlatformTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="c65-")
        self.fs = FakeSys(self.tmp)
        self.mounts = cp.parse_mounts(MOUNTS)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_os_label(self):
        rel = os.path.join(self.tmp, "os-release")
        with open(rel, "w") as f:
            f.write('NAME="Ubuntu"\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\n')
        self.assertEqual(cp.os_label("Linux", os_release_path=rel), "Ubuntu 24.04.1 LTS")
        self.assertEqual(cp.os_label("Linux", os_release_path=rel + ".none"), "Linux")
        self.assertEqual(cp.os_label("Windows", "10"), "Windows 10")
        self.assertEqual(cp.os_label("Darwin", "14.5"), "macOS 14.5")
        with open(rel, "w") as f:
            f.write('PRETTY_NAME="Évil\\r\\nX-Injected: 1 ' + "x" * 80 + '"\n')
        label = cp.os_label("Linux", os_release_path=rel)
        self.assertTrue(label.isascii() and "\n" not in label and len(label) <= 64, label)
        self.assertEqual(cp.os_family("Linux"), "linux")

    def test_parse_mounts_unescapes_spaces(self):
        m = [x for x in self.mounts if x["device"] == "/dev/sdb1"][0]
        self.assertEqual(m["mount"], "/media/rangga/KINGSTON USB")
        self.assertFalse(m["ro"])
        self.assertTrue([x for x in self.mounts if x["device"] == "/dev/sdb2"][0]["ro"])

    def test_usb_disks_only_usb_or_removable(self):
        disks = cp.usb_disks(self.fs.block)
        self.assertEqual([d["name"] for d in disks], ["sdb"])
        d = disks[0]
        self.assertTrue(d["usb"] and d["removable"])
        self.assertEqual(d["serial"], "60A44C42")
        self.assertEqual(d["model"], "DataTraveler 3.0")
        self.assertEqual(d["partitions"], ["sdb1", "sdb2"])
        self.assertEqual(cp.usb_disks(os.path.join(self.tmp, "nope")), [])

    def test_disk_of(self):
        self.assertEqual(cp.disk_of("/dev/sdb1", self.fs.cls), "sdb")
        self.assertEqual(cp.disk_of("/dev/sdb", self.fs.cls), "sdb")
        self.assertEqual(cp.disk_of("/dev/nvme0n1p2", self.fs.cls), "nvme0n1")
        self.assertEqual(cp.disk_of("/dev/zzz9", self.fs.cls), "")

    def test_removable_mounts(self):
        disks = cp.usb_disks(self.fs.block)
        got = cp.removable_mounts(self.mounts, disks, self.fs.cls)
        self.assertEqual([m["mount"] for m in got],
                         ["/media/rangga/KINGSTON USB", "/media/rangga/BACKUP"])
        self.assertEqual(got[0]["serial"], "60A44C42")
        self.assertEqual(got[0]["label"], "KINGSTON USB")
        # internal disk mounted under /media is never USB, root never is
        fake = cp.parse_mounts("/dev/sda1 /media/x/DATA ext4 rw 0 0\n/dev/sdb1 / ext4 rw 0 0\n")
        self.assertEqual(cp.removable_mounts(fake, disks, self.fs.cls), [])

    def test_media_mounts_fallback(self):
        self.assertEqual(cp.media_mounts(self.mounts),
                         ["/media/rangga/KINGSTON USB", "/media/rangga/BACKUP"])
        self.assertEqual(cp.media_mounts(cp.parse_mounts(
            "/dev/sdc1 /run/media/ani/STICK vfat rw 0 0\n/dev/x /media ext4 rw 0 0\n")),
            ["/run/media/ani/STICK"])

    def test_active_user(self):
        users = [User("root", "pts/0", "", 0, 1), User("rangga", ":0", "", 0, 2)]
        self.assertEqual(cp.active_user(lambda: users, lambda: ""), "rangga")
        self.assertEqual(cp.active_user(lambda: [User("ani", "pts/1", "", 0, 3)],
                                        lambda: ""), "ani")
        self.assertEqual(cp.active_user(lambda: [], lambda: "1000 budi no\n0 root no\n"), "budi")
        self.assertEqual(cp.active_user(lambda: [User("root", "tty1", "", 0, 1)],
                                        lambda: ""), "")

    def test_notify_user_goes_to_user_session_bus(self):
        run = Runner()
        self.assertTrue(cp.notify_user("Judul", "Isi", user="rangga", runner=run,
                                       uid_fn=lambda u: 1000))
        cmd = run.calls[0]
        self.assertEqual(cmd[:4], ["runuser", "-u", "rangga", "--"])
        self.assertIn("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus", cmd)
        self.assertEqual(cmd[-2:], ["Judul", "Isi"])
        self.assertFalse(cp.notify_user("a", "b", user="x", runner=Runner(),
                                        uid_fn=lambda u: (_ for _ in ()).throw(KeyError(u))))

    def test_set_disk_read_only_and_remount(self):
        run = Runner()
        res = cp.set_disk_read_only("sdb", True, sys_block=self.fs.block, mounts=self.mounts,
                                    runner=run, sys_class_block=self.fs.cls)
        self.assertEqual(res["status"], "ok", res)
        devs = [c[-1] for c in run.calls if "--setro" in c]
        self.assertEqual(devs, ["/dev/sdb", "/dev/sdb1", "/dev/sdb2"])
        remounts = [c for c in run.calls if c[0] == "mount"]
        # sdb2 is already ro: only the rw mount is remounted
        self.assertEqual(remounts, [["mount", "-o", "remount,ro", "/media/rangga/KINGSTON USB"]])
        run = Runner(code=1, err="Permission denied")
        res = cp.set_disk_read_only("sdb", True, sys_block=self.fs.block, mounts=[],
                                    runner=run, sys_class_block=self.fs.cls)
        self.assertEqual(res["status"], "error")
        self.assertIn("Permission denied", res["detail"])
        run = Runner()
        cp.set_disk_read_only("sdb", False, sys_block=self.fs.block, mounts=self.mounts,
                              runner=run, sys_class_block=self.fs.cls)
        self.assertTrue(all("--setrw" in c for c in run.calls if c[0].endswith("blockdev")))
        self.assertIn(["mount", "-o", "remount,rw", "/media/rangga/BACKUP"], run.calls)

    def test_udev_rule_install_and_remove(self):
        path = os.path.join(self.tmp, "99-cakra.rules")
        run = Runner()
        self.assertFalse(cp.udev_rule_installed(path))
        self.assertEqual(cp.install_udev_rule(True, path, run)["status"], "ok")
        self.assertTrue(cp.udev_rule_installed(path))
        with open(path) as f:
            text = f.read()
        self.assertIn('ENV{ID_BUS}=="usb"', text)
        self.assertIn("--setro $devnode", text)
        self.assertIn(["udevadm", "control", "--reload-rules"], run.calls)
        self.assertEqual(cp.install_udev_rule(False, path, run)["status"], "ok")
        self.assertFalse(os.path.exists(path))
        # a rule the agent did not write is never deleted
        with open(path, "w") as f:
            f.write("# admin rule\n")
        self.assertEqual(cp.install_udev_rule(False, path, run)["status"], "error")
        self.assertTrue(os.path.exists(path))


class FakePlat:
    IS_LINUX = True

    def __init__(self, root=True):
        self.root = root
        self.rule = False
        self.disks = [{"name": "sdb", "ro": False}]
        self.calls = []

    def is_root(self):
        return self.root

    def usb_disks(self):
        return [dict(d) for d in self.disks]

    def install_udev_rule(self, on):
        self.calls.append(("udev", on))
        self.rule = on
        return {"status": "ok", "detail": "aturan udev %s" % ("dipasang" if on else "dihapus")}

    def udev_rule_installed(self):
        return self.rule

    def set_disk_read_only(self, disk, on):
        self.calls.append(("ro", disk, on))
        for d in self.disks:
            if d["name"] == disk:
                d["ro"] = on
        return {"status": "ok", "detail": ""}


class LinuxBackendTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="c65b-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_block_and_lift_through_enforcer(self):
        plat = FakePlat()
        be = usb_policy.LinuxBackend(plat)
        enf = usb_policy.UsbEnforcer(self.tmp, backend=be, log_fn=lambda *_: None)
        state, detail = enf.apply("block_write")
        self.assertEqual(state, "blocked", detail)
        self.assertIn("udev USB read-only", detail)
        self.assertIn(("udev", True), plat.calls)
        self.assertIn(("ro", "sdb", True), plat.calls)
        self.assertTrue(enf.own["global"])
        # idempotent: nothing reapplied while the rule is there and the disk is ro
        plat.calls.clear()
        enf.apply("block_write")
        self.assertEqual(plat.calls, [])
        # someone made the stick writable again: the next tick reapplies
        plat.disks[0]["ro"] = False
        enf.apply("block_write")
        self.assertIn(("ro", "sdb", True), plat.calls)
        # a new stick plugged in later is covered by the rule (and reapplied)
        plat.disks.append({"name": "sdc", "ro": False})
        enf.apply("block_write")
        self.assertIn(("ro", "sdc", True), plat.calls)
        state, detail = enf.apply("allow")
        self.assertEqual(state, "allowed")
        self.assertIn("udev USB read-only dicabut", detail)
        self.assertFalse(plat.rule)
        self.assertTrue(all(not d["ro"] for d in plat.disks))

    def test_native_usb_per_disk_keys_are_disk_names(self):
        plat = FakePlat()
        enf = usb_policy.UsbEnforcer(self.tmp, backend=usb_policy.LinuxBackend(plat),
                                     log_fn=lambda *_: None)
        state, detail = enf.apply("block_write", native_usb=True)
        self.assertEqual(state, "blocked")
        self.assertEqual(enf.own["read_only"], ["sdb"])
        self.assertIn("native read_only sdb", detail)

    def test_not_root_reports_why(self):
        enf = usb_policy.UsbEnforcer(self.tmp, backend=usb_policy.LinuxBackend(FakePlat(False)),
                                     log_fn=lambda *_: None)
        state, detail = enf.apply("block_write")
        self.assertEqual(state, "error")
        self.assertIn("root", detail)

    def test_default_backend_per_os(self):
        with mock.patch.object(usb_policy.sys, "platform", "linux"):
            self.assertIsInstance(usb_policy.default_backend(), usb_policy.LinuxBackend)
        with mock.patch.object(usb_policy.sys, "platform", "win32"):
            self.assertIsInstance(usb_policy.default_backend(), usb_policy.NativeBackend)

    def test_windows_wording_unchanged(self):
        class Win:
            def supported(self):
                return False
        enf = usb_policy.UsbEnforcer(self.tmp, backend=Win(), log_fn=lambda *_: None)
        self.assertEqual(enf.apply("block_write")[1],
                         "bukan Windows: blokir USB tidak bisa diterapkan")
        self.assertEqual(enf._key("e:\\"), "E:")


class RemovableDetectTests(unittest.TestCase):
    def test_removable_scanner_on_linux_uses_mounts(self):
        import endpoint_vectors as ev
        tmp = tempfile.mkdtemp(prefix="c65r-")
        try:
            with mock.patch.object(ev, "CURRENT_OS", "linux"), \
                    mock.patch.object(cp, "removable_mounts",
                                      lambda: [{"mount": tmp}]), \
                    mock.patch.object(cp, "media_mounts", lambda: [tmp, "/nope/x"]):
                self.assertEqual(ev.RemovableScanner.list_drives(), [tmp])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_usb_block_reporter_linux_paths(self):
        import usb_block_events as ube
        tmp = tempfile.mkdtemp(prefix="c65u-")
        try:
            r = ube.UsbBlockReporter(
                tmp, {}, log_fn=lambda *_: None,
                drives_fn=lambda: {"/media/rangga/KINGSTON": {"label": "KINGSTON",
                                                              "serial": "60A44C42"}},
                details_fn=lambda root: {"dest_device_name": "KINGSTON (DataTraveler 3.0)",
                                         "dest_device_serial": "60A44C42", "root": root},
                is_windows=False)
            recs = r.tick(True, "pol-1", user_fn=lambda: "rangga")
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0]["destination"], "/media/rangga/KINGSTON")
            self.assertEqual(recs[0]["user"], "rangga")
            self.assertEqual(r.audit_state, "off")   # no Security log on Linux
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_default_drives_keeps_mount_paths_on_linux(self):
        import usb_block_events as ube
        fake = types.SimpleNamespace(USBCollector=types.SimpleNamespace(
            list_removable=lambda: {"/media/rangga/STICK": {"label": "STICK"}}))
        with mock.patch.dict(sys.modules, {"endpoint_visibility": fake}), \
                mock.patch.object(ube, "IS_WINDOWS", False):
            self.assertEqual(ube._default_drives(), {"/media/rangga/STICK": {"label": "STICK"}})
        with mock.patch.dict(sys.modules, {"endpoint_visibility": fake}), \
                mock.patch.object(ube, "IS_WINDOWS", True):
            self.assertEqual(list(ube._default_drives()), ["K:"])


class ClamAVTests(unittest.TestCase):
    def test_parse_output(self):
        from malware.clamav import parse_output
        got = parse_output("/media/u/USB STICK/eicar.com: Win.Test.EICAR_HDB-1 FOUND\n"
                           "/x/ok.txt: OK\n")
        self.assertEqual(got, {os.path.normcase("/media/u/USB STICK/eicar.com"):
                               "Win.Test.EICAR_HDB-1"})

    def _det(self, code, out="", err="", daemon=False):
        from malware.clamav import ClamAVDetector
        calls = []

        def runner(cmd, timeout):
            calls.append(cmd)
            return types.SimpleNamespace(returncode=code, stdout=out, stderr=err)
        tmp = tempfile.mkdtemp(prefix="c65c-")
        self.addCleanup(shutil.rmtree, tmp, True)
        sock = os.path.join(tmp, "clamd.ctl")
        if daemon:
            open(sock, "w").close()
        d = ClamAVDetector(5, runner=runner, clamscan="/usr/bin/clamscan",
                           clamdscan="/usr/bin/clamdscan", sockets=(sock,))
        return d, calls

    def test_scan_codes(self):
        d, calls = self._det(1, "/m/u/e.com: Eicar-Signature FOUND\n")
        self.assertEqual(d.available(), "")
        self.assertEqual(d.scan("/m/u/e.com"), {"/m/u/e.com": "Eicar-Signature"})
        self.assertEqual(calls[0][0], "/usr/bin/clamscan")   # no daemon socket
        d, calls = self._det(0, daemon=True)
        self.assertEqual(d.scan("/m/u"), {})
        self.assertEqual(calls[0][:2], ["/usr/bin/clamdscan", "--fdpass"])
        d, _ = self._det(2, err="LibClamAV Error: no database")
        with self.assertRaises(RuntimeError):
            d.scan("/m/u")

    def test_inspect_and_missing(self):
        from malware.clamav import ClamAVDetector
        from malware.contract import Candidate
        tmp = tempfile.mkdtemp(prefix="c65i-")
        self.addCleanup(shutil.rmtree, tmp, True)
        p = os.path.join(tmp, "a.exe")
        with open(p, "wb") as f:
            f.write(b"MZ" + b"\0" * 64)
        cand = Candidate.from_path(p, origin="usb")
        d, _ = self._det(1, "%s: Eicar-Signature FOUND\n" % p)
        r = d.inspect(cand)
        self.assertEqual((r.detector, r.verdict), ("clamav", "malicious"))
        self.assertEqual(r.reasons, ["clamav: Eicar-Signature"])
        none = ClamAVDetector(5, clamscan="", clamdscan="", sockets=())
        r = none.inspect(cand)
        self.assertEqual(r.verdict, "unknown")
        self.assertIn("ClamAV tidak terpasang", r.reasons[0])

    def test_guard_picks_clamav_on_linux_only(self):
        from malware import scanner
        tmp = tempfile.mkdtemp(prefix="c65g-")
        self.addCleanup(shutil.rmtree, tmp, True)
        with mock.patch.object(scanner.sys, "platform", "linux"):
            g = scanner.MalwareGuard({}, tmp, log_fn=lambda *_: None, list_drives_fn=list)
            self.assertEqual(g.defender.name, "clamav")
            self.assertEqual(g.headers().get("X-Cakra-Malware-Engine"), "clamav")
        with mock.patch.object(scanner.sys, "platform", "win32"):
            g = scanner.MalwareGuard({}, tmp, log_fn=lambda *_: None, list_drives_fn=list)
            self.assertEqual(g.defender.name, "defender")
            self.assertNotIn("X-Cakra-Malware-Engine", g.headers())


class HeaderAndUserTests(unittest.TestCase):
    def test_shipper_sends_os(self):
        import cakra_shipper
        tmp = tempfile.mkdtemp(prefix="c65s-")
        self.addCleanup(shutil.rmtree, tmp, True)
        with mock.patch.object(cakra_shipper, "_OS_LABEL", "Ubuntu 24.04 LTS"):
            s = cakra_shipper.CakraShipper({"panel_url": "", "dlp_token": ""}, tmp,
                                           log_fn=lambda *_: None)
            h = s.status_headers()
        self.assertEqual(h["X-Cakra-OS"], "Ubuntu 24.04 LTS")
        self.assertIn("X-Cakra-Host", h)

    def test_local_user_as_root_on_linux(self):
        import dlp_agent
        with mock.patch.object(dlp_agent.os, "name", "posix"), \
                mock.patch.object(dlp_agent.sys, "platform", "linux"), \
                mock.patch.object(dlp_agent.os, "geteuid", lambda: 0, create=True), \
                mock.patch.object(cp, "active_user", lambda: "rangga"):
            self.assertEqual(dlp_agent._local_user(), "rangga")


if __name__ == "__main__":
    unittest.main()
