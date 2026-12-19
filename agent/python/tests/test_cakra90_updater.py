#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAKRA-90: automatic agent update (cakra_updater.py + installers' upgrade mode).

- signed entry: accepted only with the trusted (pinned) key, for this tenant + PC, newer
  or equal seq, not expired; forged / tampered / replayed / foreign / TOFU refused;
- never a downgrade without action=rollback;
- maintenance window and jitter;
- archives: path traversal, absolute paths, symlinks, hardlinks, devices, size bombs;
- download: resume (Range), size + SHA-256 check, partial download, oversize, disk full;
- job: update + healthy = ok; installer failure / no health in time = rollback, result
  reported; a failed seq is not retried;
- full simulation on Linux under a temp prefix with the real install-linux.sh:
  install, update to a newer package (config + token kept, integrity OK), then an
  update whose agent never reports healthy is rolled back.
"""
from __future__ import annotations

import base64
import errno
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402

import cakra_updater as cu  # noqa: E402
from agent_policy import PolicyRejected  # noqa: E402

HOST = "PC-IT-01"


def _b64int(v):
    return base64.b64encode(v.to_bytes((v.bit_length() + 7) // 8, "big")).decode()


class Signer:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nums = self.key.public_key().public_numbers()
        self.pub = {"n": _b64int(nums.n), "e": _b64int(nums.e)}
        self.fp = hashlib.sha256(("%s.%s" % (self.pub["n"], self.pub["e"])).encode()).hexdigest()

    def body(self, version="2.14.1", seq=5, action="update", host=HOST, tenant="default",
             packages=None, window=None, issued=None, expires=None, **extra):
        now = int(time.time())
        b = {"schema": 1, "kind": "agent_update", "tenant": tenant, "host": host, "seq": seq,
             "rollout_id": 3, "action": action, "version": version,
             "packages": packages or {"linux": {"file": "cakra-dlp-linux-%s.tar.gz" % version,
                                                "sha256": "a" * 64, "size": 1000}},
             "window": window or {"mode": "now", "start": "19:00", "end": "06:00",
                                  "weekends": True, "jitter_minutes": 0, "max_kbps": 0},
             "issued_at": now - 60 if issued is None else issued,
             "expires_at": now + 86400 if expires is None else expires,
             "key_sha256": self.fp}
        b.update(extra)
        return b

    def sign(self, body, tamper=False):
        raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        sig = self.key.sign(raw, padding.PKCS1v15(), hashes.SHA256())
        if tamper:
            raw = raw.replace(b'"seq":', b'"seq": ')
        return {"update_payload": base64.b64encode(raw).decode(),
                "update_signature": base64.b64encode(sig).decode(),
                "update_pubkey": dict(self.pub), "update_key_sha256": self.fp,
                "tenant": body.get("tenant")}


SIGNER = Signer()
OTHER = Signer()


class EntryTests(unittest.TestCase):
    def ok(self, scfg, pin=None, min_seq=0, tenant="default", host=HOST):
        return cu.verify_entry(scfg, SIGNER.fp if pin is None else pin, tenant, host, min_seq)

    def bad(self, scfg, needle, **kw):
        with self.assertRaises(PolicyRejected) as ctx:
            self.ok(scfg, **kw)
        self.assertIn(needle, str(ctx.exception))

    def test_valid(self):
        b = self.ok(SIGNER.sign(SIGNER.body()))
        self.assertEqual(b["version"], "2.14.1")

    def test_host_canonical(self):
        self.ok(SIGNER.sign(SIGNER.body(host="pc-it-01")), host="PC-IT-01.corp.local")

    def test_no_trusted_key_no_tofu(self):
        self.bad(SIGNER.sign(SIGNER.body()), "kunci panel terpercaya", pin="")

    def test_foreign_key(self):
        self.bad(OTHER.sign(dict(OTHER.body())), "di-pin")

    def test_tampered_payload(self):
        self.bad(SIGNER.sign(SIGNER.body(), tamper=True), "tanda tangan")

    def test_unsigned(self):
        s = SIGNER.sign(SIGNER.body())
        s.pop("update_signature")
        self.bad(s, "tidak bertanda tangan")

    def test_other_tenant_and_host(self):
        self.bad(SIGNER.sign(SIGNER.body(tenant="lain")), "tenant lain")
        self.bad(SIGNER.sign(SIGNER.body(host="PC-LAIN")), "PC lain")

    def test_replay_old_seq(self):
        self.bad(SIGNER.sign(SIGNER.body(seq=4)), "entri update lama", min_seq=5)
        self.ok(SIGNER.sign(SIGNER.body(seq=5)), min_seq=5)   # same entry again is fine

    def test_expired_and_future(self):
        self.bad(SIGNER.sign(SIGNER.body(expires=int(time.time()) - 1)), "kedaluwarsa")
        self.bad(SIGNER.sign(SIGNER.body(issued=int(time.time()) + 3600)), "masa depan")

    def test_other_kind_replayed(self):
        """A signed agent policy / malware list cannot be replayed as an update entry."""
        self.bad(SIGNER.sign(SIGNER.body(kind="malware_hashes")), "bukan entri update")
        self.bad(SIGNER.sign({"schema": 1, "tenant": "default", "version": 9, "policy": {}}),
                 "bukan entri update")

    def test_bad_packages(self):
        for pk, needle in (
                ({"linux": {"file": "../../etc/passwd", "sha256": "a" * 64, "size": 10}}, "nama paket"),
                ({"linux": {"file": "cakra-dlp-linux-2.14.0.tar.gz", "sha256": "a" * 64, "size": 10}},
                 "nama paket"),   # version differs from the entry
                ({"linux": {"file": "cakra-dlp-linux-2.14.1.tar.gz", "sha256": "xyz", "size": 10}},
                 "sha256"),
                ({"linux": {"file": "cakra-dlp-linux-2.14.1.tar.gz", "sha256": "a" * 64,
                            "size": 10 ** 10}}, "ukuran"),
                ({"windows": {"file": "cakra-dlp-linux-2.14.1.tar.gz", "sha256": "a" * 64,
                              "size": 10}}, "nama paket"),
                ({"solaris": {}}, "daftar paket")):
            self.bad(SIGNER.sign(SIGNER.body(packages=pk)), needle)

    def test_entry_key_must_match(self):
        self.bad(SIGNER.sign(SIGNER.body(key_sha256="b" * 64)), "kunci lain")


class DecideWindowTests(unittest.TestCase):
    def test_decide(self):
        b = SIGNER.body(version="2.14.1")
        self.assertEqual(cu.decide(b, "2.14.0", "linux")[0], "update")
        self.assertEqual(cu.decide(b, "2.14.1", "linux")[0], "")
        self.assertEqual(cu.decide(b, "2.15.0", "linux")[0], "")       # no downgrade
        self.assertEqual(cu.decide(b, "2.14.0", "windows")[0], "")     # no package for this OS
        rb = SIGNER.body(version="2.14.1", action="rollback")
        self.assertEqual(cu.decide(rb, "2.15.0", "linux")[0], "rollback")
        self.assertEqual(cu.decide(rb, "2.14.0", "linux")[0], "")      # rollback never goes up

    def test_window(self):
        w = {"mode": "window", "start": "19:00", "end": "06:00", "weekends": False,
             "jitter_minutes": 0, "max_kbps": 0}
        def at(h, m=0, wday_date="2026-12-16"):   # Wednesday
            return time.mktime(time.strptime("%s %02d:%02d" % (wday_date, h, m), "%Y-%m-%d %H:%M"))
        self.assertFalse(cu.window_open(w, at(10)))
        self.assertTrue(cu.window_open(w, at(20)))
        self.assertTrue(cu.window_open(w, at(3)))
        self.assertFalse(cu.window_open(w, at(6)))
        self.assertFalse(cu.window_open(w, at(10, 0, "2026-12-19")))   # Saturday, weekends off
        self.assertTrue(cu.window_open(dict(w, weekends=True), at(10, 0, "2026-12-19")))
        self.assertTrue(cu.window_open(dict(w, mode="now"), at(10)))
        day = dict(w, start="12:00", end="13:00")
        self.assertTrue(cu.window_open(day, at(12, 30)))
        self.assertFalse(cu.window_open(day, at(13, 0)))


def _tar(path, members):
    with tarfile.open(path, "w:gz") as t:
        for m, data in members:
            t.addfile(m, io.BytesIO(data) if data is not None else None)


def _ti(name, kind=tarfile.REGTYPE, data=b"x", link=""):
    ti = tarfile.TarInfo(name)
    ti.type = kind
    ti.size = len(data) if kind == tarfile.REGTYPE else 0
    ti.linkname = link
    return ti, (data if kind == tarfile.REGTYPE else None)


class ExtractTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="c90-x-")
        self.out = os.path.join(self.d, "out")
        os.mkdir(self.out)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def tar_refused(self, members, needle):
        p = os.path.join(self.d, "p.tar.gz")
        _tar(p, members)
        with self.assertRaises(cu.UpdateFailed) as ctx:
            cu.safe_extract(p, self.out)
        self.assertIn(needle, str(ctx.exception))
        self.assertFalse(os.path.exists(os.path.join(self.d, "evil")))

    def test_tar_traversal_absolute_links_devices(self):
        self.tar_refused([_ti("pkg/../../evil")], "tidak aman")
        self.tar_refused([_ti("/tmp/evil")], "tidak aman")
        self.tar_refused([_ti("pkg/a.py", tarfile.SYMTYPE, link="/etc/passwd")], "link")
        self.tar_refused([_ti("pkg/a.py", tarfile.LNKTYPE, link="pkg/b.py")], "link")
        self.tar_refused([_ti("pkg/dev", tarfile.CHRTYPE)], "link")
        self.tar_refused([_ti("pkg/fifo", tarfile.FIFOTYPE)], "link")

    def test_tar_symlink_dir_then_file(self):
        """A symlinked folder planted by an earlier member is refused before use."""
        self.tar_refused([_ti("pkg/lib", tarfile.SYMTYPE, link="/etc"), _ti("pkg/lib/x")], "link")

    def test_tar_size_bomb(self):
        p = os.path.join(self.d, "p.tar.gz")
        _tar(p, [_ti("pkg/big", data=b"\0" * 5000)])
        with self.assertRaises(cu.UpdateFailed):
            cu.safe_extract(p, self.out, max_bytes=1000)
        o2 = os.path.join(self.d, "o2")
        os.mkdir(o2)
        with self.assertRaises(cu.UpdateFailed):
            cu.safe_extract(p, o2, max_members=0)

    def test_zip_traversal_and_symlink(self):
        p = os.path.join(self.d, "p.zip")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("../evil", b"x")
        with self.assertRaises(cu.UpdateFailed):
            cu.safe_extract(p, self.out)
        with zipfile.ZipFile(p, "w") as z:
            zi = zipfile.ZipInfo("link.py")
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(zi, "/etc/passwd")
        with self.assertRaises(cu.UpdateFailed) as ctx:
            cu.safe_extract(p, self.out)
        self.assertIn("link", str(ctx.exception))
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("C:/Windows/evil.py", b"x")
        with self.assertRaises(cu.UpdateFailed):
            cu.safe_extract(p, self.out)

    def test_good_archives_root(self):
        p = os.path.join(self.d, "p.tar.gz")
        _tar(p, [_ti("cakra-dlp-linux-2.14.1/dlp_agent.py"), _ti("cakra-dlp-linux-2.14.1/m/x.py")])
        root = cu.safe_extract(p, self.out)
        self.assertTrue(root.endswith("cakra-dlp-linux-2.14.1"))
        z = os.path.join(self.d, "p.zip")
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("dlp_agent.py", b"x")
            zf.writestr("malware/a.py", b"y")
        out2 = os.path.join(self.d, "out2")
        os.mkdir(out2)
        self.assertEqual(cu.safe_extract(z, out2), out2)

    def test_check_package(self):
        root = os.path.join(self.d, "pkg")
        os.mkdir(root)
        for f in cu.REQUIRED + ("install-linux.sh",):
            with open(os.path.join(root, f), "w") as fh:
                fh.write("{}" if f.endswith(".json") else "x")
        with open(os.path.join(root, "dlp_config.json"), "w") as fh:
            json.dump({"agent_version": "2.14.0"}, fh)
        with self.assertRaises(cu.UpdateFailed):     # version inside differs from the entry
            cu.check_package(root, "2.14.1", "linux")
        cu.check_package(root, "2.14.0", "linux")
        os.unlink(os.path.join(root, "uninstall_guard.py"))
        with self.assertRaises(cu.UpdateFailed):     # never a package without the guard
            cu.check_package(root, "2.14.0", "linux")


class _Resp:
    def __init__(self, status, data):
        self.status, self._b = status, io.BytesIO(data)

    def read(self, n=-1):
        return self._b.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeOpener:
    def __init__(self, blob, honour_range=True, status=None):
        self.blob, self.honour, self.status, self.calls = blob, honour_range, status, []

    def open(self, req, timeout=None):
        rng = req.headers.get("Range") or req.get_header("Range")
        self.calls.append(rng)
        if self.status:
            raise urllib.error.HTTPError(req.full_url, self.status, "x", {}, None)
        if rng and self.honour:
            start = int(rng.split("=")[1].rstrip("-"))
            if start >= len(self.blob):
                raise urllib.error.HTTPError(req.full_url, 416, "x", {}, None)
            return _Resp(206, self.blob[start:])
        return _Resp(200, self.blob)


class FakeShipper:
    panel_url = "https://panel.contoh.id"
    token = "t"

    def status_headers(self):
        return {"X-Cakra-Host": HOST}

    def _opener(self):
        raise AssertionError("tests pass an opener")


def _updater(state_root, **kw):
    sd = os.path.join(state_root, "state")
    os.makedirs(sd, exist_ok=True)
    kw.setdefault("osk", "linux")
    kw.setdefault("host", HOST)
    kw.setdefault("background", False)
    kw.setdefault("log_fn", lambda *a: None)
    return cu.Updater({"agent_version": "2.14.0", "policy_key_sha256": SIGNER.fp}, sd,
                      shipper=FakeShipper(), tenant_fn=lambda: "default", **kw)


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="c90-dl-")
        self.blob = os.urandom(300000)
        self.pkg = {"file": "cakra-dlp-linux-2.14.1.tar.gz", "size": len(self.blob),
                    "sha256": hashlib.sha256(self.blob).hexdigest()}
        self.u = _updater(self.d)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_full_and_dir_private(self):
        path = self.u.download(self.pkg, opener=FakeOpener(self.blob))
        with open(path, "rb") as f:
            self.assertEqual(f.read(), self.blob)
        self.assertEqual(stat.S_IMODE(os.stat(self.u.dir).st_mode), 0o700)

    def test_resume_partial_download(self):
        with open(os.path.join(self.u.dir, self.pkg["file"] + ".part"), "wb") as f:
            f.write(self.blob[:100000])
        op = FakeOpener(self.blob)
        self.u.download(self.pkg, opener=op)
        self.assertEqual(op.calls, ["bytes=100000-"])

    def test_server_ignores_range(self):
        with open(os.path.join(self.u.dir, self.pkg["file"] + ".part"), "wb") as f:
            f.write(b"garbage")
        path = self.u.download(self.pkg, opener=FakeOpener(self.blob, honour_range=False))
        self.assertEqual(cu.sha256_file(path), self.pkg["sha256"])

    def test_sha_mismatch_removes_part(self):
        bad = bytearray(self.blob)
        bad[5] ^= 1
        with self.assertRaises(cu.UpdateFailed) as ctx:
            self.u.download(self.pkg, opener=FakeOpener(bytes(bad)))
        self.assertIn("SHA-256", str(ctx.exception))
        self.assertEqual([f for f in os.listdir(self.u.dir) if f.endswith(".part")], [])

    def test_short_and_oversize(self):
        with self.assertRaises(cu.UpdateFailed) as ctx:
            self.u.download(self.pkg, opener=FakeOpener(self.blob[:-10]))
        self.assertIn("tidak lengkap", str(ctx.exception))
        os.unlink(os.path.join(self.u.dir, self.pkg["file"] + ".part"))
        with self.assertRaises(cu.UpdateFailed) as ctx:
            self.u.download(self.pkg, opener=FakeOpener(self.blob + b"x" * 70000))
        self.assertIn("lebih besar", str(ctx.exception))

    def test_disk_full(self):
        real = shutil.disk_usage
        shutil.disk_usage = lambda p: real(p)._replace(free=1000)
        try:
            with self.assertRaises(cu.UpdateFailed) as ctx:
                self.u.download(self.pkg, opener=FakeOpener(self.blob))
            self.assertIn("ruang disk", str(ctx.exception))
        finally:
            shutil.disk_usage = real

    def test_enospc_while_writing(self):
        real = os.fdopen

        class Full:
            def __init__(self, f):
                self.f = f

            def write(self, b):
                raise OSError(errno.ENOSPC, "No space left on device")

            def __enter__(self):
                return self

            def __exit__(self, *a):
                self.f.close()
                return False

        os.fdopen = lambda fd, mode="r", *a, **k: Full(real(fd, mode, *a, **k)) \
            if "b" in mode and "w" in mode or mode == "ab" else real(fd, mode, *a, **k)
        try:
            with self.assertRaises(cu.UpdateFailed) as ctx:
                self.u.download(self.pkg, opener=FakeOpener(self.blob))
            self.assertIn("disk penuh", str(ctx.exception))
        finally:
            os.fdopen = real

    def test_http_error(self):
        with self.assertRaises(cu.UpdateFailed):
            self.u.download(self.pkg, opener=FakeOpener(self.blob, status=404))


class UpdaterFlowTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="c90-flow-")
        self.blob = os.urandom(5000)
        self.pk = {"linux": {"file": "cakra-dlp-linux-2.14.1.tar.gz", "size": len(self.blob),
                             "sha256": hashlib.sha256(self.blob).hexdigest()}}
        self.triggered = []
        self.u = _updater(self.d, trigger_fn=lambda: self.triggered.append(1))
        self.u.download = lambda pkg, kbps=0, opener=None: cu.Updater.download(
            self.u, pkg, kbps, FakeOpener(self.blob))

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_flow_window_jitter_download_request(self):
        win = {"mode": "window", "start": "19:00", "end": "06:00", "weekends": False,
               "jitter_minutes": 10, "max_kbps": 0}
        noon = time.mktime(time.strptime("2026-12-16 12:00", "%Y-%m-%d %H:%M"))
        scfg = SIGNER.sign(SIGNER.body(packages=self.pk, window=win, issued=int(noon) - 60,
                                       expires=int(noon) + 30 * 86400))
        self.assertEqual(self.u.on_config(scfg, now=noon), "waiting")
        self.assertIn("jendela", self.u.headers()["X-Cakra-Update-Detail"])
        ev = noon + 8 * 3600
        self.u.st["jitter"] = 300
        self.assertEqual(self.u.on_config(scfg, now=ev), "waiting")      # jitter not over
        self.assertEqual(self.u.on_config(scfg, now=ev + 301), "applying")
        self.assertEqual(self.triggered, [1])
        req = json.load(open(os.path.join(self.u.dir, "request.json")))
        self.assertEqual(req["entry"]["version"], "2.14.1")
        self.assertTrue(os.path.isfile(req["archive"]))
        h = self.u.headers()["X-Cakra-Update"]
        self.assertIn("state=applying", h)
        self.assertIn("target=2.14.1", h)
        self.assertIn("seq=5", h)

    def test_refused_entry_reported(self):
        self.assertEqual(self.u.on_config(OTHER.sign(OTHER.body(packages=self.pk))), "refused")
        self.assertIn("state=refused", self.u.headers()["X-Cakra-Update"])

    def test_replay_after_newer_seq(self):
        self.u.on_config(SIGNER.sign(SIGNER.body(packages=self.pk, seq=9)))
        os.unlink(os.path.join(self.u.dir, "request.json"))
        self.u.st = {"state": "idle"}
        self.assertEqual(self.u.on_config(SIGNER.sign(SIGNER.body(packages=self.pk, seq=8))),
                         "refused")
        self.assertIn("lama", self.u.st["detail"])

    def test_result_failed_not_retried(self):
        scfg = SIGNER.sign(SIGNER.body(packages=self.pk))
        self.u.on_config(scfg)
        with open(os.path.join(self.u.dir, "result.json"), "w") as f:
            json.dump({"result": "rolled_back", "detail": "tidak sehat", "target": "2.14.1",
                       "rollout_id": 3, "seq": 5}, f)
        self.assertEqual(self.u.on_config(scfg), "rolled_back")
        self.assertEqual(self.u.on_config(scfg), "rolled_back")        # same seq: no retry
        self.assertEqual(self.triggered, [1])
        self.assertIn("state=rolled_back", self.u.headers()["X-Cakra-Update"])
        # the admin changes the rollout (new seq): tried again
        self.assertEqual(self.u.on_config(SIGNER.sign(SIGNER.body(packages=self.pk, seq=6))),
                         "applying")

    def test_rollout_stopped_cleans_waiting(self):
        win = {"mode": "window", "start": "19:00", "end": "06:00", "weekends": False,
               "jitter_minutes": 0, "max_kbps": 0}
        noon = time.mktime(time.strptime("2026-12-16 12:00", "%Y-%m-%d %H:%M"))
        self.u.on_config(SIGNER.sign(SIGNER.body(packages=self.pk, window=win,
                                                 issued=int(noon) - 60)), now=noon)
        self.assertEqual(self.u.on_config({}), "idle")

    def test_downgrade_entry_ignored(self):
        self.u.cfg["agent_version"] = "2.15.0"
        self.assertEqual(self.u.on_config(SIGNER.sign(SIGNER.body(packages=self.pk))), "idle")
        self.assertEqual(self.triggered, [])

    def test_download_retry_then_failed(self):
        self.u.download = lambda pkg, kbps=0, opener=None: (_ for _ in ()).throw(
            cu.UpdateFailed("panel tidak terjangkau"))
        scfg = SIGNER.sign(SIGNER.body(packages=self.pk))
        self.u.on_config(scfg)
        self.assertEqual(self.u.st["attempts"], 1)
        for _ in range(3):
            self.u.st["retry_at"] = 0
            self.u.on_config(scfg)
        self.assertEqual(self.u.st["state"], "failed")
        self.assertEqual(self.u.st["failed_seq"], 5)

    def test_mark_healthy_only_while_pending(self):
        self.assertFalse(self.u.mark_healthy())
        with open(os.path.join(self.u.dir, "pending.json"), "w") as f:
            json.dump({"target": "2.14.0"}, f)
        self.assertTrue(self.u.mark_healthy())
        self.assertEqual(json.load(open(os.path.join(self.u.dir, "health.json")))["version"],
                         "2.14.0")


# ── job + full simulation on Linux ─────────────────────────────────────────────
def _make_package(work, version, marker, broken_agent=False):
    """Copy of agent/python as a release package <version> (tar.gz) in `work`."""
    name = "cakra-dlp-linux-%s" % version
    src = os.path.join(work, name)
    if os.path.exists(src):
        shutil.rmtree(src)
    shutil.copytree(ROOT, src, ignore=shutil.ignore_patterns("tests", "tests_golden", "__pycache__",
                                                             "*.pyc", "state", "macos", "*.ps1"))
    cfgp = os.path.join(src, "dlp_config.json")
    cfg = json.load(open(cfgp, encoding="utf-8-sig"))
    cfg["agent_version"] = version
    with open(cfgp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    with open(os.path.join(src, "release_marker.txt"), "w") as f:
        f.write(marker)
    if broken_agent:
        with open(os.path.join(src, "dlp_agent.py"), "a") as f:
            f.write("\nraise SystemExit('rusak')\n")
    tgz = os.path.join(work, name + ".tar.gz")
    with tarfile.open(tgz, "w:gz") as t:
        t.add(src, arcname=name)
    shutil.rmtree(src)
    data = open(tgz, "rb").read()
    return tgz, {"file": os.path.basename(tgz), "size": len(data),
                 "sha256": hashlib.sha256(data).hexdigest()}


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("bash"), "Linux only")
class LinuxSimulationTests(unittest.TestCase):
    """Real install-linux.sh under a temp prefix: install, update, rollback."""

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="c90-sim-")
        self.prefix = os.path.join(self.work, "root")
        self.app = os.path.join(self.prefix, "opt", "cakra-dlp")
        self.cfg = os.path.join(self.prefix, "etc", "cakra-dlp", "dlp_config.json")
        # "installed" agent = this tree as version 2.14.0
        base = os.path.join(self.work, "base")
        shutil.copytree(ROOT, base, ignore=shutil.ignore_patterns("tests", "tests_golden",
                                                                  "__pycache__", "macos"))
        c = json.load(open(os.path.join(base, "dlp_config.json"), encoding="utf-8-sig"))
        c["agent_version"] = "2.14.0"
        json.dump(c, open(os.path.join(base, "dlp_config.json"), "w"), indent=2)
        env = dict(os.environ, CAKRA_DLP_TOKEN="cakra_dlp_TESTTOKEN_abcdefghijkl")
        r = subprocess.run(["bash", os.path.join(base, "install-linux.sh"), "--prefix", self.prefix,
                            "--panel-url", "https://panel.contoh.id", "--skip-panel-check",
                            "--skip-deps", "--no-venv", "--no-session",
                            "--policy-key-pin", SIGNER.fp],
                           capture_output=True, text=True, env=env, timeout=300)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(os.path.isfile(os.path.join(self.prefix, "etc", "systemd", "system",
                                                    "cakra-dlp-update.service")))
        self.state = os.path.join(self.prefix, "var", "lib", "cakra-dlp", "state")

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def _daemon_stage(self, version, marker, seq, broken=False):
        """Daemon side: signed entry -> download -> request.json (the trigger is a no-op)."""
        tgz, pkg = _make_package(self.work, version, marker, broken)
        blob = open(tgz, "rb").read()
        cfg = json.load(open(self.cfg))
        u = cu.Updater(cfg, self.state, shipper=FakeShipper(), host=HOST, osk="linux",
                       tenant_fn=lambda: "default", background=False, log_fn=lambda *a: None,
                       trigger_fn=lambda: None)
        u.download = lambda p, kbps=0, opener=None: cu.Updater.download(u, p, kbps,
                                                                        FakeOpener(blob))
        st = u.on_config(SIGNER.sign(SIGNER.body(version=version, seq=seq,
                                                 packages={"linux": pkg})))
        self.assertEqual(st, "applying", u.st)
        return u

    def _job(self, health_seconds, healthy):
        """Root job with the real installer; `healthy` simulates the new daemon writing
        its health mark after a good config pull."""
        job = cu.Job(self.cfg, app_dir=self.app, osk="linux", restart_fn=lambda: None,
                     health_seconds=health_seconds, log_fn=lambda *a: None,
                     sleep=lambda s: time.sleep(0.05))
        stop = threading.Event()

        def new_daemon():
            while not stop.is_set():
                pend = os.path.join(job.dir, "pending.json")
                c = json.load(open(self.cfg))
                # the new daemon exists only after the installer switched the version
                if healthy and os.path.exists(pend) and \
                        c["agent_version"] == json.load(open(pend))["target"]:
                    u = cu.Updater(c, self.state, host=HOST, osk="linux", background=False,
                                   log_fn=lambda *a: None)
                    u.mark_healthy()
                    return
                time.sleep(0.05)
        t = threading.Thread(target=new_daemon, daemon=True)
        t.start()
        try:
            return job.run()
        finally:
            stop.set()
            t.join(5)

    def test_update_then_rollback(self):
        token_before = json.load(open(self.cfg))["dlp_token"]
        # 1) update 2.14.0 -> 2.14.1, healthy
        u = self._daemon_stage("2.14.1", "v1", seq=1)
        self.assertEqual(self._job(30, healthy=True), "ok")
        cfg = json.load(open(self.cfg))
        self.assertEqual(cfg["agent_version"], "2.14.1")
        self.assertEqual(cfg["dlp_token"], token_before)          # token + pin kept
        self.assertEqual(cfg["policy_key_sha256"], SIGNER.fp)
        self.assertEqual(open(os.path.join(self.app, "release_marker.txt")).read(), "v1")
        sys.path.insert(0, self.app)
        import cakra_integrity
        ok, issues = cakra_integrity.verify_manifest(self.app)
        self.assertTrue(ok, issues)
        self.assertEqual(stat.S_IMODE(os.stat(self.cfg).st_mode), 0o600)
        u2 = cu.Updater(cfg, self.state, host=HOST, osk="linux", background=False,
                        log_fn=lambda *a: None)
        self.assertEqual(u2.st["state"], "ok")
        self.assertIn("state=ok", u2.headers()["X-Cakra-Update"])
        # 2) update 2.14.1 -> 2.14.2 whose agent never reports healthy: rolled back
        self._daemon_stage("2.14.2", "v2", seq=2, broken=True)
        self.assertEqual(self._job(0, healthy=False), "rolled_back")
        cfg = json.load(open(self.cfg))
        self.assertEqual(cfg["agent_version"], "2.14.1")
        self.assertEqual(cfg["dlp_token"], token_before)
        self.assertEqual(open(os.path.join(self.app, "release_marker.txt")).read(), "v1")
        ok, issues = cakra_integrity.verify_manifest(self.app)
        self.assertTrue(ok, issues)
        u3 = cu.Updater(cfg, self.state, host=HOST, osk="linux", background=False,
                        log_fn=lambda *a: None)
        self.assertEqual(u3.st["state"], "rolled_back")
        self.assertEqual(u3.st["failed_seq"], 2)
        self.assertIn("2.14.1", u3.st["detail"])
        # 3) the same entry is not tried again
        st = u3.on_config(SIGNER.sign(SIGNER.body(version="2.14.2", seq=2, packages={
            "linux": {"file": "cakra-dlp-linux-2.14.2.tar.gz", "sha256": "a" * 64, "size": 10}})))
        self.assertEqual(st, "rolled_back")

    def test_installer_failure_rolls_back(self):
        self._daemon_stage("2.14.1", "v1", seq=1)
        job = cu.Job(self.cfg, app_dir=self.app, osk="linux", restart_fn=lambda: None,
                     runner=lambda cmd: (5, "pip install gagal"), log_fn=lambda *a: None)
        self.assertEqual(job.run(), "rolled_back")
        self.assertEqual(json.load(open(self.cfg))["agent_version"], "2.14.0")

    def test_tampered_staged_package_refused(self):
        self._daemon_stage("2.14.1", "v1", seq=1)
        req = json.load(open(os.path.join(self.prefix, "var", "lib", "cakra-dlp", "update",
                                          "request.json")))
        with open(req["archive"], "ab") as f:      # changed after the daemon checked it
            f.write(b"x")
        job = cu.Job(self.cfg, app_dir=self.app, osk="linux", restart_fn=lambda: None,
                     log_fn=lambda *a: None)
        self.assertEqual(job.run(), "failed")
        self.assertFalse(os.path.exists(os.path.join(self.app, "release_marker.txt")))

    def test_request_outside_update_dir_refused(self):
        self._daemon_stage("2.14.1", "v1", seq=1)
        upd = os.path.join(self.prefix, "var", "lib", "cakra-dlp", "update")
        req = json.load(open(os.path.join(upd, "request.json")))
        other = os.path.join(self.work, os.path.basename(req["archive"]))
        shutil.copy(req["archive"], other)
        req["archive"] = other
        json.dump(req, open(os.path.join(upd, "request.json"), "w"))
        job = cu.Job(self.cfg, app_dir=self.app, osk="linux", restart_fn=lambda: None,
                     log_fn=lambda *a: None)
        self.assertEqual(job.run(), "failed")

    def test_upgrade_mode_never_uninstalls(self):
        inst = os.path.join(self.app, "install-linux.sh")
        r = subprocess.run(["bash", inst, "--prefix", self.prefix, "--upgrade", "--uninstall"],
                           capture_output=True, text=True, timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--upgrade tidak bisa digabung", r.stderr)
        self.assertTrue(os.path.isfile(self.cfg))
        empty = os.path.join(self.work, "empty")
        r = subprocess.run(["bash", inst, "--prefix", empty, "--upgrade"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 4, r.stdout + r.stderr)
        # plain --uninstall still needs the panel code
        r = subprocess.run(["bash", inst, "--prefix", self.prefix, "--uninstall"],
                           capture_output=True, text=True, timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.isdir(self.app))


class StaticChecks(unittest.TestCase):
    def read(self, name):
        with open(os.path.join(ROOT, name), encoding="utf-8") as f:
            return f.read()

    def test_installers_have_upgrade_block(self):
        for name, flag in (("install-linux.sh", "--upgrade"), ("install-macos.sh", "--upgrade"),
                           ("Install-PythonAgent.ps1", "$Upgrade")):
            s = self.read(name)
            self.assertIn("CAKRA-90: MODE UPGRADE", s, name)
            self.assertIn(flag, s, name)
            self.assertIn("cakra_updater.py", s, name)
        ps = self.read("Install-PythonAgent.ps1")
        blk = ps[ps.index("if ($Upgrade) {"):ps.index("# UNINSTALL\n")]
        self.assertIn("-Upgrade tidak bisa digabung dengan -Uninstall", blk)
        self.assertNotIn("Remove-Item $TargetDir", blk)
        self.assertNotIn("Test-UninstallCode", blk)
        self.assertIn('"D:P(A;;FA;;;SY)(A;;FA;;;BA)"', ps)   # update task: admins only
        for sh in ("install-linux.sh", "install-macos.sh"):
            s = self.read(sh)
            blk = s[s.index('if [ "$UPGRADE" -eq 1 ]; then'):s.index("# UNINSTALL (CAKRA-66")]
            self.assertNotIn('rm -rf "$APP_DIR" "$ETC_DIR"', blk, sh)
            self.assertNotIn("uninstall_guard.py\" --config", blk, sh)

    def test_tracked_and_bundled(self):
        import cakra_integrity
        self.assertIn("cakra_updater.py", cakra_integrity.TRACKED_FILES)
        bundle = open(os.path.join(ROOT, "..", "..", "deploy", "build-python-agent-bundle.py"),
                      encoding="utf-8").read()
        self.assertIn('"cakra_updater.py"', bundle)

    def test_daemon_only_and_headers(self):
        s = self.read("dlp_agent.py")
        self.assertIn("_is_privileged()", s)
        self.assertIn("self.updater.mark_healthy()", s)
        self.assertIn("self.updater.headers()", s)


if __name__ == "__main__":
    unittest.main()
