#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAKRA-85: agent-side fixes for the CAKRA-82 review (N1 N2 N3 N9 N10 N11 N12 N22
N23 N24 N25). The PoCs in ~/work/CAKRA-82/poc are turned into regression tests:
Linux paths run for real (the "root-owned" folder is a temp folder; links made by
the test user count as user links, safe_fs.trusted_link_uids is set to {0});
Windows paths run safe_fs against a fake WinApi."""
from __future__ import annotations

import ctypes
import hashlib
import io
import json
import multiprocessing as mp
import os
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import zipfile
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import agent_health  # noqa: E402
import safe_fs  # noqa: E402
from malware import archive_detector, defender  # noqa: E402
from malware.archive_detector import ArchiveDetector, TooManyEntries  # noqa: E402
from malware.contract import Candidate  # noqa: E402
from malware.quarantine import Quarantine  # noqa: E402

try:
    import cakra_encrypt
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    HAS_CRYPTO = cakra_encrypt.HAS_CRYPTO
except Exception:  # pragma: no cover
    HAS_CRYPTO = False

LINUX = sys.platform.startswith("linux")
# CAKRA-86: the link-safe file code (dir fds, O_NOFOLLOW) must hold on macOS too
POSIX = LINUX or sys.platform == "darwin"
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def user_links_untrusted():
    """Links made by this (non-root) test user = links made by a normal user."""
    return mock.patch.object(safe_fs, "trusted_link_uids", lambda: {0})


class Base(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="c85-")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.user_dir = os.path.join(self.base, "home_u", "Downloads")
        self.protected = os.path.join(self.base, "etc")
        os.makedirs(self.user_dir)
        os.makedirs(self.protected)
        self.victim = os.path.join(self.protected, "shadow")
        with open(self.victim, "w") as f:
            f.write("root:$6$hash:...\n")
        p = user_links_untrusted()
        p.start()
        self.addCleanup(p.stop)

    def write(self, path, data=b"x"):
        with open(path, "wb") as f:
            f.write(data)
        return path

    def swap_dir_for_link(self, d, target):
        os.rename(d, d + ".old")
        os.symlink(target, d)


# ---------------------------------------------------------------------- N1
@unittest.skipUnless(POSIX, "POSIX dir fds")
class N1QuarantineTests(Base):
    def test_parent_swapped_after_judging_does_not_delete_outside(self):
        mal = self.write(os.path.join(self.user_dir, "shadow"), EICAR)
        cand = Candidate.from_path(mal, origin="local")
        self.swap_dir_for_link(self.user_dir, self.protected)     # after hashing
        q = Quarantine(os.path.join(self.base, "state")).put(mal, cand.sha256,
                                                             expect=cand.ident)
        self.assertFalse(q["done"])
        self.assertTrue(os.path.exists(self.victim))
        self.assertIn("symlink", q["error"])

    def test_parent_swapped_between_copy_and_delete(self):
        mal = self.write(os.path.join(self.user_dir, "shadow"), EICAR)
        sha = hashlib.sha256(EICAR).hexdigest()
        real_chunks = safe_fs._PosixFile.chunks
        test = self

        def chunks_then_swap(sf):
            yield from real_chunks(sf)
            test.swap_dir_for_link(test.user_dir, test.protected)   # attacker wins the race
        with mock.patch.object(safe_fs._PosixFile, "chunks", chunks_then_swap):
            q = Quarantine(os.path.join(self.base, "state")).put(mal, sha)
        self.assertTrue(q["done"], q)
        self.assertTrue(os.path.exists(self.victim))                 # /etc/shadow stays
        self.assertFalse(os.path.exists(os.path.join(self.user_dir + ".old", "shadow")))

    def test_file_swapped_for_other_inode_is_refused(self):
        mal = self.write(os.path.join(self.user_dir, "evil.exe"), EICAR)
        cand = Candidate.from_path(mal, origin="local")
        os.remove(mal)
        self.write(mal, EICAR)                                        # new inode, same name
        q = Quarantine(os.path.join(self.base, "state")).put(mal, cand.sha256,
                                                             expect=cand.ident)
        self.assertFalse(q["done"])
        self.assertTrue(os.path.exists(mal))

    def test_symlink_file_is_never_quarantined(self):
        link = os.path.join(self.user_dir, "evil.exe")
        os.symlink(self.victim, link)
        q = Quarantine(os.path.join(self.base, "state")).put(link, "")
        self.assertFalse(q["done"])
        self.assertTrue(os.path.exists(self.victim))

    def test_real_race_poc_c1b(self):
        """poc/c1b: inotify attacker swaps Downloads for a link on the 2nd close."""
        from malware.scanner import MalwareGuard
        wins = 0
        for i in range(8):
            base = tempfile.mkdtemp(prefix="c85-race-")
            try:
                user_dir = os.path.join(base, "Downloads")
                protected = os.path.join(base, "etc")
                os.makedirs(user_dir)
                os.makedirs(protected)
                victim = os.path.join(protected, "evil.sh")
                self.write(victim, b"x")
                mal = self.write(os.path.join(user_dir, "evil.sh"), EICAR)
                ready = mp.Event()
                p = mp.Process(target=_race_attacker, args=(user_dir, protected, mal, ready))
                p.start()
                ready.wait(5)
                g = MalwareGuard({"malware": {"defender": False, "popup": False}},
                                 os.path.join(base, "state"), log_fn=lambda *a: None,
                                 list_drives_fn=lambda: [], yara_module=None)
                g.judge_file(mal, "local", "")
                p.join(2)
                if p.is_alive():
                    p.kill()
                wins += 0 if os.path.exists(victim) else 1
            finally:
                shutil.rmtree(base, True)
        self.assertEqual(wins, 0)

    def test_dlp_block_move_refuses_links(self):
        dest_dir = os.path.join(self.base, "q")
        os.makedirs(dest_dir)
        link = os.path.join(self.user_dir, "nik.txt")
        os.symlink(self.victim, link)
        with self.assertRaises(safe_fs.UnsafePath):
            safe_fs.move_file(link, os.path.join(dest_dir, "nik.txt"))
        self.assertTrue(os.path.exists(self.victim))
        ok = self.write(os.path.join(self.user_dir, "a.txt"), b"data")
        out = safe_fs.move_file(ok, os.path.join(dest_dir, "a.txt"))
        self.assertFalse(os.path.exists(ok))
        self.assertEqual(open(out, "rb").read(), b"data")
        # swapped parent folder: refused, nothing outside touched
        self.write(os.path.join(self.user_dir, "shadow"), b"s")
        self.swap_dir_for_link(self.user_dir, self.protected)
        with self.assertRaises(safe_fs.UnsafePath):
            safe_fs.move_file(os.path.join(self.user_dir, "shadow"),
                              os.path.join(dest_dir, "shadow"))
        self.assertTrue(os.path.exists(self.victim))

    def test_root_owned_links_in_path_are_followed(self):
        real = os.path.join(self.base, "data_home")
        os.makedirs(real)
        f = self.write(os.path.join(real, "a.txt"), b"ok")
        link = os.path.join(self.base, "home_link")
        os.symlink(real, link)
        with mock.patch.object(safe_fs, "trusted_link_uids", lambda: {0, os.geteuid()}):
            with safe_fs.SafeFile(os.path.join(link, "a.txt")) as sf:
                self.assertEqual(sf.read_all(), b"ok")
        with self.assertRaises(safe_fs.UnsafePath):
            safe_fs.SafeFile(os.path.join(link, "a.txt"))
        self.assertTrue(os.path.exists(f))


def _race_attacker(user_dir, protected, mal, ready):
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.inotify_init()
    libc.inotify_add_watch(fd, mal.encode(), 0x10)      # IN_CLOSE_NOWRITE
    ready.set()
    n = 0
    while True:
        buf = os.read(fd, 4096)
        n += len(buf) // 16
        if n >= 2:
            os.rename(user_dir, user_dir + ".old")
            os.symlink(protected, user_dir)
            return


# ---------------------------------------------------------------------- N2
@unittest.skipUnless(POSIX and HAS_CRYPTO, "POSIX + cryptography")
class N2EncryptTests(Base):
    @classmethod
    def setUpClass(cls):
        priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        pub = priv.public_key()
        pem = pub.public_bytes(serialization.Encoding.PEM,
                               serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        cls.key = {"kid": cakra_encrypt.key_id(pub), "alg": cakra_encrypt.ALG,
                   "tenant": "default", "public_key_pem": pem}
        cls.priv = priv

    def test_poc_b1_a_planted_links_at_container_names(self):
        doc = self.write(os.path.join(self.user_dir, "nik.txt"), b"NIK 3171234567890123\n")
        os.symlink(self.victim, doc + ".cakra.tmp")      # old predictable temp name
        os.symlink(self.victim, doc + ".cakra")          # final name
        before = open(self.victim, "rb").read()
        r = cakra_encrypt.encrypt_file(doc, self.key)
        self.assertTrue(r["ok"], r)
        self.assertEqual(open(self.victim, "rb").read(), before)
        self.assertTrue(r["dest"].endswith("nik.txt-1.cakra"))
        _h, plain = cakra_encrypt.open_bytes(open(r["dest"], "rb").read(), self.priv)
        self.assertEqual(plain, b"NIK 3171234567890123\n")
        self.assertFalse(os.path.lexists(doc))
        leftovers = [n for n in os.listdir(self.user_dir) if n.startswith(".cakra-")]
        self.assertEqual(leftovers, [])

    def test_poc_b1_b_source_is_a_link(self):
        link = os.path.join(self.user_dir, "report.txt")
        os.symlink(self.victim, link)
        before = open(self.victim, "rb").read()
        r = cakra_encrypt.encrypt_file(link, self.key)
        self.assertFalse(r["ok"])
        self.assertEqual(open(self.victim, "rb").read(), before)   # not zeroed
        self.assertTrue(os.path.islink(link))

    def test_parent_swapped_before_encrypt(self):
        doc = self.write(os.path.join(self.user_dir, "shadow"), b"x")
        self.swap_dir_for_link(self.user_dir, self.protected)
        before = open(self.victim, "rb").read()
        r = cakra_encrypt.encrypt_file(doc, self.key)
        self.assertFalse(r["ok"])
        self.assertEqual(open(self.victim, "rb").read(), before)
        self.assertEqual(sorted(os.listdir(self.protected)), ["shadow"])

    def test_hardlinked_file_is_not_zeroed(self):
        doc = self.write(os.path.join(self.user_dir, "a.txt"), b"rahasia")
        other = os.path.join(self.base, "other-link")
        os.link(doc, other)
        r = cakra_encrypt.encrypt_file(doc, self.key)
        self.assertTrue(r["ok"], r)
        self.assertEqual(open(other, "rb").read(), b"rahasia")    # other name keeps content


# ---------------------------------------------------------------------- N3
@unittest.skipUnless(POSIX, "POSIX dir fds")
class N3RestoreTests(Base):
    def _quarantined(self, name="tool.exe", data=b"* * * * * root /home/u/x.sh\n"):
        mal = self.write(os.path.join(self.user_dir, name), data)
        q = Quarantine(os.path.join(self.base, "state"))
        r = q.put(mal, hashlib.sha256(data).hexdigest())
        self.assertTrue(r["done"], r)
        return q, r["id"], mal, data

    def test_poc_c2_planted_restore_link(self):
        q, qid, mal, data = self._quarantined()
        target = os.path.join(self.protected, "pwn")
        os.symlink(target, mal + ".cakra-restore")
        out = q.restore(qid)
        self.assertEqual(out, mal)
        self.assertFalse(os.path.exists(target))                 # nothing written via the link
        self.assertEqual(open(mal, "rb").read(), data)
        self.assertFalse(os.path.islink(mal))

    def test_link_at_target_name_is_refused(self):
        q, qid, mal, _data = self._quarantined()
        os.symlink(os.path.join(self.protected, "pwn"), mal)    # dangling link at the name
        with self.assertRaises(FileExistsError):
            q.restore(qid)
        self.assertFalse(os.path.exists(os.path.join(self.protected, "pwn")))

    def test_folder_swapped_for_link_is_refused(self):
        q, qid, _mal, _data = self._quarantined()
        self.swap_dir_for_link(self.user_dir, self.protected)
        with self.assertRaises(safe_fs.UnsafePath):
            q.restore(qid)
        self.assertEqual(sorted(os.listdir(self.protected)), ["shadow"])
        # the quarantined copy is still there; restore to a chosen folder works
        safe = os.path.join(self.base, "restore-here")
        os.makedirs(safe)
        out = q.restore(qid, to_dir=safe)
        self.assertEqual(os.path.dirname(out), safe)

    def test_owner_and_mode_kept(self):
        q, qid, mal, _data = self._quarantined()
        meta = json.load(open(os.path.join(q.dir, qid + ".json")))
        self.assertEqual(meta["owner_uid"], os.getuid())
        out = q.restore(qid)
        self.assertEqual(os.stat(out).st_uid, os.getuid())
        with self.assertRaises(ValueError):
            q.restore(qid)                                        # only once


# ---------------------------------------------------------------------- N9
class N9ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="c85-arc-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_poc_c3_tgz_member_bomb_is_bounded(self):
        path = os.path.join(self.d, "x.tgz")
        with tarfile.open(path, "w:gz", compresslevel=9) as tf:
            ti = tarfile.TarInfo("a")
            ti.size = 0
            for i in range(60000):
                ti.name = "d/%08d" % i
                tf.addfile(ti, io.BytesIO(b""))
        cand = Candidate.from_path(path, origin="usb")
        t = time.monotonic()
        res = ArchiveDetector(inner_fn=lambda c: {"verdict": "benign"}).inspect(cand)
        dt = time.monotonic() - t
        self.assertLess(dt, 3.0)
        self.assertTrue(res.evidence.get("partial"), res.evidence)
        self.assertLessEqual(res.evidence.get("entries"), 201)

    def test_zip_with_huge_directory_is_not_opened(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a.txt", b"x")
        data = bytearray(buf.getvalue())
        pos = data.rfind(b"PK\x05\x06")
        struct.pack_into("<H", data, pos + 8, 0xFFFE)
        struct.pack_into("<H", data, pos + 10, 0xFFFE)
        struct.pack_into("<I", data, pos + 12, 50 * 1024 * 1024)
        with self.assertRaises(TooManyEntries):
            archive_detector.open_zip_bounded(io.BytesIO(bytes(data)), max_entries=1000)
        path = os.path.join(self.d, "big.zip")
        open(path, "wb").write(bytes(data))
        res = ArchiveDetector().inspect(Candidate.from_path(path, origin="usb"))
        self.assertEqual(res.verdict, "unknown")
        self.assertTrue(res.uninspectable and res.evidence.get("partial"))
        self.assertIn("terlalu banyak", res.reasons[0])

    def test_normal_zip_still_inspected(self):
        path = os.path.join(self.d, "ok.zip")
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("run.js", b"WScript.Shell")
        seen = []
        res = ArchiveDetector(inner_fn=lambda c: seen.append(c.name) or {"verdict": "benign"}) \
            .inspect(Candidate.from_path(path, origin="usb"))
        self.assertEqual(seen, ["run.js"])
        self.assertEqual(res.verdict, "benign")


# ---------------------------------------------------------------------- N10
@unittest.skipUnless(POSIX, "FIFO")
class N10FifoTests(Base):
    def _no_block(self, fn, *a):
        box = {}

        def run():
            try:
                box["r"] = fn(*a)
            except Exception as e:  # noqa: BLE001
                box["e"] = e
        t = threading.Thread(target=run, daemon=True)
        t.start()
        t.join(5)
        self.assertFalse(t.is_alive(), "blocked on a FIFO")
        return box

    def test_fifo_never_blocks(self):
        fifo = os.path.join(self.user_dir, "evil.js")
        os.mkfifo(fifo)
        self.assertIsNone(self._no_block(Candidate.from_path, fifo).get("r"))
        self.assertIsInstance(self._no_block(safe_fs.open_regular, fifo).get("e"),
                              safe_fs.UnsafePath)
        q = Quarantine(os.path.join(self.base, "state"))
        r = self._no_block(q.put, fifo, "")["r"]
        self.assertFalse(r["done"])
        c = Candidate(path=fifo, name="evil.js", size=10)
        self.assertEqual(self._no_block(c.read).get("r"), b"")

    def test_poc_c4_swap_after_hashing(self):
        from malware.scanner import MalwareGuard
        mal = self.write(os.path.join(self.user_dir, "evil.js"), EICAR)
        real = Candidate.from_path.__func__

        def hash_then_swap(cls, path, *a, **k):
            c = real(cls, path, *a, **k)
            os.remove(path)
            os.mkfifo(path)
            return c
        g = MalwareGuard({"malware": {"defender": False, "popup": False}},
                         os.path.join(self.base, "st"), log_fn=lambda *a: None,
                         list_drives_fn=lambda: [], yara_module=None)
        with mock.patch.object(Candidate, "from_path", classmethod(hash_then_swap)):
            box = self._no_block(g.judge_file, mal, "local", "")
        self.assertIn("r", box)

    def test_watchdog_reports_and_restarts(self):
        from malware.scanner import MalwareGuard
        ship = FakeShipper()
        g = MalwareGuard({"malware": {"defender": False, "popup": False}},
                         os.path.join(self.base, "st"), shipper=ship, log_fn=lambda *a: None,
                         list_drives_fn=lambda: [], yara_module=None)
        g.start()
        old = g._thread
        g._busy = ("volume", time.monotonic() - g.stuck_limit() - 5)
        self.assertTrue(g.check_stuck())
        self.assertIsNot(g._thread, old)
        self.assertTrue(g._thread.is_alive())
        evs = [e for e in ship.events if e["kind"] == "agent_health"]
        self.assertEqual(evs[0]["health"]["check"], "malware_worker_stuck")
        self.assertFalse(g.check_stuck())                        # cleared
        g.stop()


class FakeShipper:
    host, user, agent_tag, agent_version = "PC-1", "budi", "ref-py", "2.12.0"

    def __init__(self):
        self.events = []

    def enqueue(self, ev):
        self.events.append(ev)
        return True

    def flush(self):
        return None


# ---------------------------------------------------------------------- N11
class N11ScanLimitTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="c85-usb-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.usb = os.path.join(self.d, "USB")
        os.makedirs(self.usb)

    def guard(self, **local):
        from malware.scanner import MalwareGuard
        cfg = {"malware": dict({"defender": False, "popup": False}, **local)}
        self.ship = FakeShipper()
        return MalwareGuard(cfg, os.path.join(self.d, "st"), shipper=self.ship,
                            log_fn=lambda *a: None, list_drives_fn=lambda: [self.usb],
                            yara_module=None, device_fn=lambda r: "SanDisk")

    def health(self):
        return [e for e in self.ship.events if e.get("kind") == "agent_health"]

    def test_file_limit_and_depth_are_reported(self):
        for i in range(4):
            open(os.path.join(self.usb, "f%d.txt" % i), "w").write("hi")
        deep = self.usb
        for i in range(4):
            deep = os.path.join(deep, "d%d" % i)
            os.makedirs(deep)
        g = self.guard(usb_max_files=2, usb_max_depth=2)
        s = g.scan_volume(self.usb, full=True)
        self.assertTrue(s["partial"])
        ev = self.health()
        self.assertEqual(len(ev), 1)
        h = ev[0]["health"]
        self.assertEqual(h["check"], "malware_scan_partial")
        self.assertEqual(ev[0]["destination_type"], "removable")
        self.assertEqual(ev[0]["destination"], "SanDisk")
        self.assertIn("batas 2 file", h["detail"])

    def test_complete_scan_sends_nothing(self):
        open(os.path.join(self.usb, "a.txt"), "w").write("hi")
        g = self.guard()
        g.scan_volume(self.usb, full=True)
        self.assertEqual(self.health(), [])

    def test_oversize_program_from_usb_is_suspicious(self):
        p = os.path.join(self.usb, "setup.exe")
        with open(p, "wb") as f:
            f.write(b"MZ" + b"\0" * (2 * 1024 * 1024))
        g = self.guard(max_file_mb=1)
        g.scan_volume(self.usb, full=True)
        mal = [e for e in self.ship.events if e.get("kind") == "malware"]
        self.assertEqual(len(mal), 1)
        m = mal[0]["malware"]
        self.assertEqual(m["verdict"], "suspicious")
        self.assertTrue(m["fail_closed"])
        self.assertEqual(m["sha256"], hashlib.sha256(open(p, "rb").read()).hexdigest())
        h = self.health()[0]["health"]
        self.assertEqual(h["too_big"], 1)

    def test_oversize_document_only_counted(self):
        with open(os.path.join(self.usb, "big.txt"), "wb") as f:
            f.write(b"a" * (2 * 1024 * 1024))
        g = self.guard(max_file_mb=1)
        g.scan_volume(self.usb, full=True)
        self.assertEqual([e for e in self.ship.events if e.get("kind") == "malware"], [])
        self.assertIn("lebih besar dari 1 MB", self.health()[0]["health"]["detail"])

    def test_health_event_shape(self):
        ev = agent_health.health_event(FakeShipper(), "watermark_missing", "Watermark layar "
                                       "tidak berjalan", "x", severity="medium", now=1000)
        self.assertEqual((ev["channel"], ev["action"], ev["kind"], ev["data_class"]),
                         ("endpoint", "report", "agent_health", "AGENT_HEALTH"))
        self.assertEqual(len(ev["event_id"]), 64)
        self.assertEqual(ev["host"], "PC-1")


# ---------------------------------------------------------------------- N22
class N22PrescanCacheTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="c85-pre-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.usb = os.path.join(self.d, "USB")
        self.usb2 = os.path.join(self.d, "USB2")
        os.makedirs(self.usb)
        os.makedirs(self.usb2)

    def det(self, found):
        d = defender.DefenderDetector(5, runner=lambda *a, **k: None, mpcmdrun="x")
        d.scan = lambda target: dict(found)
        return d

    def test_only_files_present_at_prescan_count_as_clean(self):
        old = os.path.join(self.usb, "old.exe")
        bad = os.path.join(self.usb, "bad.exe")
        for p in (old, bad):
            open(p, "wb").write(b"MZ")
            os.utime(p, (time.time() - 60, time.time() - 60))
        d = self.det({os.path.normcase(bad): "EICAR"})
        later = time.time() + 30          # files older than the prescan (utime sets ctime)
        with mock.patch.object(defender.time, "time", lambda: later):
            self.assertEqual(d.prescan_root(self.usb), "")
        self.assertEqual(d._cached(old), ("", "prescan"))
        self.assertEqual(d._cached(bad), ("EICAR", "prescan"))
        new = os.path.join(self.usb, "new.exe")
        open(new, "wb").write(b"MZ")
        os.utime(new, (later + 5, later + 5))                    # written after the prescan
        self.assertEqual(d._cached(new), (None, ""))
        other = os.path.join(self.usb2, "x.exe")                 # sibling mount
        open(other, "wb").write(b"MZ")
        self.assertEqual(d._cached(other), (None, ""))

    @unittest.skipUnless(POSIX, "inode ids")
    def test_flagged_file_renamed_after_prescan_still_flagged(self):
        bad = os.path.join(self.usb, "bad.exe")
        open(bad, "wb").write(b"MZ")
        d = self.det({os.path.normcase(bad): "EICAR"})
        d.prescan_root(self.usb)
        moved = os.path.join(self.usb, "laporan.exe")
        os.rename(bad, moved)
        self.assertEqual(d._cached(moved), ("EICAR", "prescan"))


# ---------------------------------------------------------------------- N23
class N23LinuxUserTests(unittest.TestCase):
    def test_user_for_path(self):
        import cakra_platform as cp

        class St:
            def __init__(self, uid):
                self.st_uid = uid
        names = {1000: "ani", 1001: "budi"}
        f = lambda uid: names[uid]  # noqa: E731
        self.assertEqual(cp.user_for_path("/x", lambda p: St(1001), f), "budi")
        self.assertEqual(cp.user_for_path("/x", lambda p: St(0), f), "")
        self.assertEqual(cp.user_for_path("/x", lambda p: St(999), f), "")
        self.assertEqual(cp.user_for_path("/x", lambda p: St(4242), lambda u: 1 / 0), "")

    def test_notify_goes_to_owner_or_falls_back(self):
        import cakra_platform as cp
        calls = []
        runner = lambda cmd, timeout=10: calls.append(cmd) or (0, "", "")  # noqa: E731
        uids = {"ani": 1000, "budi": 1001}
        with mock.patch.object(cp, "active_user", lambda: "ani"):
            ok = cp.notify_user("t", "x", user="budi", runner=runner, uid_fn=uids.__getitem__,
                                exists_fn=lambda p: True)
            self.assertTrue(ok)
            self.assertEqual(calls[-1][2], "budi")
            self.assertIn("/run/user/1001/bus", " ".join(calls[-1]))
            # budi has no graphical session: the person at the PC gets it
            ok = cp.notify_user("t", "x", user="budi", runner=runner, uid_fn=uids.__getitem__,
                                exists_fn=lambda p: "1000" in p)
            self.assertTrue(ok)
            self.assertEqual(calls[-1][2], "ani")
            self.assertFalse(cp.notify_user("t", "x", user="budi", runner=runner,
                                            uid_fn=uids.__getitem__,
                                            exists_fn=lambda p: False))

    def test_scanner_attributes_and_notifies_owner(self):
        from malware import scanner
        d = tempfile.mkdtemp(prefix="c85-own-")
        self.addCleanup(shutil.rmtree, d, True)
        mal = os.path.join(d, "evil.js")
        open(mal, "wb").write(EICAR)
        popups = []
        ship = FakeShipper()
        g = scanner.MalwareGuard({"malware": {"defender": False, "quarantine": False}},
                                 os.path.join(d, "st"), shipper=ship, log_fn=lambda *a: None,
                                 list_drives_fn=lambda: [], yara_module=None,
                                 notify_fn=lambda text, user="": popups.append(user))
        g.hash.set_lists({hashlib.sha256(EICAR).hexdigest(): "EICAR"}, {})
        import cakra_platform
        with mock.patch.object(scanner.sys, "platform", "linux"), \
                mock.patch.object(cakra_platform, "user_for_path", lambda p: "budi"):
            g.judge_file(mal, "local", "")
            g._flush_popups(force=True)
        ev = [e for e in ship.events if e.get("kind") == "malware"][0]
        self.assertEqual(ev["user"], "budi")
        self.assertEqual(popups, ["budi"])


# ---------------------------------------------------------------------- N25
class N25WatermarkGuardTests(unittest.TestCase):
    WM = {"enabled": True, "scope": "all", "template": "{nama} {pc}"}

    def test_guard_states(self):
        import cakra_watermark as cw
        users = {"v": {"ani"}}
        g = cw.OverlayGuard(grace=180, users_fn=lambda: users["v"], windows_only=False)
        self.assertEqual(g.check(self.WM, "PC1", "CORP\\Ani", now=0)["state"], "running")
        users["v"] = set()
        r = g.check(self.WM, "PC1", "ani", now=10)
        self.assertEqual((r["state"], r["report"]), ("missing", False))
        r = g.check(self.WM, "PC1", "ani", now=200)
        self.assertEqual((r["state"], r["report"]), ("missing", True))
        self.assertFalse(g.check(self.WM, "PC1", "ani", now=400)["report"])   # once
        users["v"] = {"ani"}
        self.assertEqual(g.check(self.WM, "PC1", "ani", now=500)["state"], "running")
        self.assertEqual(g.check(dict(self.WM, enabled=False), "PC1", "ani")["state"], "n/a")
        self.assertEqual(g.check(self.WM, "PC1", "SYSTEM")["state"], "n/a")

    def test_overlay_users_parses_processes(self):
        import cakra_watermark as cw

        class P:
            def __init__(self, cmd, user):
                self.info = {"cmdline": cmd, "username": user}
        procs = [P(["pythonw.exe", "C:\\Cakra\\cakra_watermark.py", "--config", "c.json"],
                   "CORP\\Ani"),
                 P(["python.exe", "cakra_watermark.py", "--status"], "CORP\\Budi"),
                 P(["notepad.exe"], "CORP\\Citra")]
        self.assertEqual(cw.overlay_users(procs), {"ani"})

    def test_daemon_tick_sends_event(self):
        import dlp_agent
        agent = dlp_agent.DLPAgent.__new__(dlp_agent.DLPAgent)
        agent.shipper = FakeShipper()
        agent._wm_guard_force = True
        import cakra_watermark as cw
        agent._wm_guard = cw.OverlayGuard(grace=0, users_fn=set, windows_only=False)
        agent.policy_store = mock.Mock(policy={"watermark": self.WM})
        agent.agent_host = lambda: "PC1"
        with mock.patch.object(dlp_agent, "_local_user", lambda: "ani"):
            res = agent._watermark_guard_tick(now=10)
        self.assertTrue(res["report"])
        ev = agent.shipper.events[0]
        self.assertEqual(ev["health"]["check"], "watermark_missing")
        self.assertEqual(ev["severity"], "medium")


# ---------------------------------------------------------------------- Windows (fake WinApi)
class FakeWinApi:
    """safe_fs Windows layer backed by the real filesystem: symlinks look like
    name-surrogate reparse points, paths in `cloud` like OneDrive placeholders,
    final_path resolves links like GetFinalPathNameByHandleW."""

    def __init__(self):
        self.calls = []
        self.handles = {}
        self.n = 0
        self.cloud = set()
        self.after_probe = None

    def open(self, path, access, share, disposition, flags):
        self.calls.append(("open", path, access, share, disposition, flags))
        raw = bool(flags & safe_fs.FILE_FLAG_OPEN_REPARSE_POINT)
        if disposition == safe_fs.CREATE_NEW:
            if os.path.lexists(path):
                e = OSError(None, "exists")
                e.winerror = 80
                raise e
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            link = False
        else:
            if not os.path.lexists(path):
                e = OSError(None, "missing")
                e.winerror = 2
                raise e
            link = os.path.islink(path) and raw       # the link itself
            if link or access == safe_fs.FILE_READ_ATTRIBUTES or os.path.isdir(path):
                fd = None
            else:
                fd = os.open(path, os.O_RDONLY if not access & safe_fs.GENERIC_WRITE
                             else os.O_RDWR)
        self.n += 1
        st = os.lstat(path) if link or (raw and os.path.islink(path)) else os.stat(path)
        self.handles[self.n] = {"path": path, "fd": fd, "delete": False, "st": st,
                                "link": stat.S_ISLNK(st.st_mode)}
        if access == safe_fs.FILE_READ_ATTRIBUTES and self.after_probe:
            hook, self.after_probe = self.after_probe, None
            hook()
        return self.n

    def _reparse(self, h):
        x = self.handles[h]
        if x["link"]:
            return 0xA000000C                                 # IO_REPARSE_TAG_SYMLINK
        if os.path.realpath(x["path"]) in self.cloud:
            return 0x9000001A                                 # cloud file
        return 0

    def tag(self, h):
        return self._reparse(h)

    def info(self, h):
        x = self.handles[h]
        st = x["st"]
        attrs = safe_fs.FILE_ATTRIBUTE_REPARSE_POINT if self._reparse(h) else 0
        if stat.S_ISDIR(st.st_mode):
            attrs |= safe_fs.FILE_ATTRIBUTE_DIRECTORY
        return attrs, safe_fs.FILE_TYPE_DISK, st.st_nlink, st.st_size, (st.st_dev, 0, st.st_ino)

    def final_path(self, h):
        return "\\\\?\\" + os.path.realpath(self.handles[h]["path"])

    def set_delete(self, h):
        self.calls.append(("delete", h))
        self.handles[h]["delete"] = True

    def rename(self, h, dest):
        self.calls.append(("rename", h, dest))
        if os.path.lexists(dest):
            e = OSError(None, "exists")
            e.winerror = 183
            raise e
        os.rename(self.handles[h]["path"], dest)
        self.handles[h]["path"] = dest

    def read(self, h, n):
        return os.read(self.handles[h]["fd"], n)

    def write(self, h, data):
        os.write(self.handles[h]["fd"], data)

    def seek0(self, h):
        os.lseek(self.handles[h]["fd"], 0, 0)

    def flush(self, h):
        pass

    def close(self, h):
        x = self.handles.pop(h)
        if x["fd"] is not None:
            os.close(x["fd"])
        if x["delete"]:
            os.remove(x["path"])


# Linux only: the fake WinApi checks every folder of the temp path for links, and
# macOS temp folders live under /var -> /private/var (a link) - a fixture limit,
# not a product path (the Windows code never runs on macOS).
@unittest.skipUnless(LINUX, "fake WinApi uses POSIX links")
class WindowsPathTests(Base):
    def setUp(self):
        super().setUp()
        self.api = FakeWinApi()
        p = mock.patch.object(safe_fs, "_ncase", lambda p: os.path.normpath(p).rstrip("/"))
        p.start()
        self.addCleanup(p.stop)

    def test_reparse_point_file_is_refused(self):
        link = os.path.join(self.user_dir, "evil.exe")
        os.symlink(self.victim, link)
        with self.assertRaises(safe_fs.UnsafePath):
            safe_fs.SafeFile(link, delete=True, api=self.api)
        self.assertTrue(os.path.exists(self.victim))
        self.assertEqual(self.api.handles, {})                   # handle closed

    def test_junction_in_parent_is_refused(self):
        self.write(os.path.join(self.user_dir, "shadow"), b"s")
        self.swap_dir_for_link(self.user_dir, self.protected)
        with self.assertRaises(safe_fs.UnsafePath):
            safe_fs.SafeFile(os.path.join(self.user_dir, "shadow"), delete=True, api=self.api)
        self.assertTrue(os.path.exists(self.victim))

    def test_delete_goes_through_the_handle_and_share_read_only(self):
        f = self.write(os.path.join(self.user_dir, "a.exe"), b"MZ")
        with safe_fs.SafeFile(f, delete=True, api=self.api) as sf:
            self.assertEqual(sf.read_all(), b"MZ")
            sf.delete()
        opened = [c for c in self.api.calls if c[0] == "open"][1]     # [0] = probe
        self.assertEqual(opened[3], safe_fs.FILE_SHARE_READ)
        self.assertTrue(opened[2] & safe_fs.DELETE)
        self.assertIn(("delete", 2), self.api.calls)                 # the real handle, not the probe
        self.assertFalse(os.path.exists(f))

    def test_new_files_use_create_new_and_never_replace(self):
        d = safe_fs.SafeDir(self.user_dir, api=self.api)
        os.symlink(self.victim, os.path.join(self.user_dir, "x.cakra"))
        nf = d.create_temp(".cakra")
        self.assertEqual([c for c in self.api.calls if c[0] == "open"][-1][4],
                         safe_fs.CREATE_NEW)
        nf.write(b"blob")
        with self.assertRaises(FileExistsError):
            nf.commit("x.cakra")
        self.assertEqual(open(self.victim).read(), "root:$6$hash:...\n")
        out = nf.commit("y.cakra")
        self.assertEqual(open(out, "rb").read(), b"blob")

    def test_restore_dir_with_junction_refused(self):
        self.swap_dir_for_link(self.user_dir, self.protected)
        with self.assertRaises(safe_fs.UnsafePath):
            safe_fs.SafeDir(self.user_dir, api=self.api)

    def test_cloud_file_is_allowed_and_read_through_filter(self):
        f = self.write(os.path.join(self.user_dir, "laporan.xlsx"), b"isi")
        self.api.cloud.add(os.path.realpath(f))
        with safe_fs.SafeFile(f, write=True, delete=True, api=self.api) as sf:
            self.assertEqual(sf.read_all(), b"isi")
            sf.delete(wipe=True)
        real_open = [c for c in self.api.calls if c[0] == "open"][1]
        self.assertEqual(real_open[5] & safe_fs.FILE_FLAG_OPEN_REPARSE_POINT, 0)
        self.assertFalse(os.path.exists(f))

    def test_swap_between_probe_and_open_is_refused(self):
        f = self.write(os.path.join(self.user_dir, "shadow"), b"s")
        test = self

        def swap():
            os.remove(f)
            os.symlink(test.victim, f)
        self.api.after_probe = swap
        with self.assertRaises((safe_fs.UnsafePath, safe_fs.FileChanged)):
            safe_fs.SafeFile(f, delete=True, api=self.api)
        self.assertTrue(os.path.exists(self.victim))
        self.assertEqual(self.api.handles, {})

    def test_move_file_windows(self):
        f = self.write(os.path.join(self.user_dir, "nik.txt"), b"data")
        qdir = os.path.join(self.base, "q")
        os.makedirs(qdir)
        out = safe_fs.move_file(f, os.path.join(qdir, "nik.txt"), api=self.api)
        self.assertEqual(open(out, "rb").read(), b"data")
        self.assertFalse(os.path.exists(f))


# ---------------------------------------------------------------------- N12 / N24
class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.src = open(os.path.join(ROOT, "install-linux.sh"), encoding="utf-8").read()

    def test_python_isolated_everywhere(self):
        for line in self.src.splitlines():
            s = line.strip()
            if s.startswith("#"):
                continue
            if ('"$SYS_PY" -c' in s or '"$p" -c' in s or '-m pip' in s or '-m venv' in s
                    or '"$SYS_PY" -E -s -' in s):
                self.assertIn(" -I ", s, s)

    def test_unit_sandbox(self):
        for key in ("NoNewPrivileges=yes", "PrivateTmp=yes", "ProtectSystem=strict",
                    "ReadWritePaths=$RW_PATHS", "ProtectKernelModules=yes",
                    "CapabilityBoundingSet=", "RestrictSUIDSGID=yes"):
            self.assertIn(key, self.src)
        self.assertNotIn("ProtectHome=", self.src)       # quarantine works in /home
        self.assertNotIn("PrivateDevices=", self.src)    # blockdev --setro /dev/sdX

    @unittest.skipUnless(LINUX and shutil.which("bash"), "bash")
    def test_prefix_install_writes_verifiable_unit(self):
        tmp = tempfile.mkdtemp(prefix="c85-inst-")
        self.addCleanup(shutil.rmtree, tmp, True)
        env = dict(os.environ, CAKRA_DLP_TOKEN="dummytoken0123456789")
        p = subprocess.run(["bash", os.path.join(ROOT, "install-linux.sh"), "--prefix", tmp,
                            "--panel-url", "https://panel.example", "--skip-deps",
                            "--skip-panel-check", "--no-venv", "--python", sys.executable,
                            "--watch-path", "/srv/data"],
                           capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        unit = os.path.join(tmp, "etc/systemd/system/cakra-dlp.service")
        text = open(unit).read()
        self.assertIn("ReadWritePaths=%s/var/lib/cakra-dlp -/etc/udev/rules.d" % tmp, text)
        self.assertIn(" -/srv/data", text)
        self.assertTrue(os.path.exists(os.path.join(tmp, "opt/cakra-dlp/integrity.json")))
        if shutil.which("systemd-analyze"):
            v = subprocess.run(["systemd-analyze", "verify", "--man=no", unit],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(v.returncode, 0, v.stdout + v.stderr)


class PackagingTests(unittest.TestCase):
    """New modules imported by dlp_agent must ship in every install path."""

    def test_new_modules_are_installed_and_tracked(self):
        ps = open(os.path.join(ROOT, "Install-PythonAgent.ps1"), encoding="utf-8-sig").read()
        req = ps[ps.index("$required = @("):ps.index("$requiredDirs")]
        tracked = ps[ps.index("$tracked = @("):]
        integ = open(os.path.join(ROOT, "cakra_integrity.py"), encoding="utf-8").read()
        build = open(os.path.join(os.path.dirname(os.path.dirname(ROOT)), "deploy",
                                  "build-python-agent-bundle.py"), encoding="utf-8").read()
        for name in ("safe_fs.py", "agent_health.py"):
            q = '"%s"' % name
            self.assertIn(q, req)
            self.assertIn(q, tracked[:tracked.index(")")])
            self.assertIn(q, integ)
            self.assertIn(q, build)


if __name__ == "__main__":
    unittest.main()
