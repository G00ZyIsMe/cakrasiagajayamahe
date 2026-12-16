#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAKRA-71: security fixes from the review of the merged 2.7.0/2.8.0 agent code."""
from __future__ import annotations

import base64
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    HAS_CRYPTO = True
except Exception:  # pragma: no cover
    HAS_CRYPTO = False

import activity_shipper
import agent_policy
import browser_guard
import dlp_fingerprint
import endpoint_visibility
import visibility_agent
from endpoint_visibility import VisibilityStore, redact_cmdline
from native import fs_guard


def _b64int(v):
    return base64.b64encode(v.to_bytes((v.bit_length() + 7) // 8, "big")).decode()


class Key:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nums = self.key.public_key().public_numbers()
        self.pub = {"n": _b64int(nums.n), "e": _b64int(nums.e)}
        self.fp = agent_policy.key_fingerprint(self.pub)

    def sign(self, raw):
        return base64.b64encode(self.key.sign(raw, padding.PKCS1v15(), hashes.SHA256())).decode()

    def policy_fields(self, version, tenant="default"):
        pol = {"channels": {c: True for c in agent_policy.CHANNELS},
               "watch_paths": [], "allowed_paths": [], "cloud_paths": [], "network_paths": [],
               "file_types": [".txt"], "max_file_mb": 10, "scan_interval": 60,
               "prevent_destinations": [], "report_destinations": ["removable"]}
        body = json.dumps({"schema": agent_policy.SCHEMA, "version": version, "tenant": tenant,
                           "policy": pol}).encode()
        return {"policy_version": version, "policy_payload": base64.b64encode(body).decode(),
                "policy_signature": self.sign(body), "policy_pubkey": dict(self.pub),
                "policy_key_sha256": self.fp, "tenant": tenant}

    def playbook_fields(self, playbooks):
        raw = json.dumps({"playbooks": playbooks}).encode()
        return {"playbook_payload": base64.b64encode(raw).decode(),
                "playbook_signature": self.sign(raw), "playbook_pubkey": dict(self.pub)}


@unittest.skipUnless(HAS_CRYPTO, "cryptography tidak terpasang")
class PolicyFloorTests(unittest.TestCase):
    """state/policy.json at start: same pin and floor as the config pull."""

    @classmethod
    def setUpClass(cls):
        cls.real = Key()
        cls.fake = Key()

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="cakra71-pol-")
        self.tmp = os.path.join(self.root, "state")   # high-water file sits next to it
        os.makedirs(self.tmp)
        self.cfg = {"panel_url": "https://panel.test", "policy_key_sha256": ""}

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_self_signed_saved_policy_rejected_at_start(self):
        st = agent_policy.PolicyStore(self.tmp, self.cfg, log_fn=lambda *a: None)
        self.assertTrue(st.offer(self.real.policy_fields(3)))
        self.assertEqual(st.trusted_key(), self.real.fp)
        # someone with write access to state/ swaps in a policy signed by another key
        f = self.fake.policy_fields(9)
        with open(os.path.join(self.tmp, "policy.json"), "w") as fh:
            json.dump({"version": 9, "tenant": "default", "key_sha256": self.fake.fp,
                       "payload": f["policy_payload"], "signature": f["policy_signature"],
                       "pubkey": f["policy_pubkey"]}, fh)
        st2 = agent_policy.PolicyStore(self.tmp, self.cfg, log_fn=lambda *a: None)
        self.assertIsNone(st2.current)
        self.assertEqual(st2.trusted_key(), self.real.fp)   # pin comes from the floor

    def test_older_saved_policy_rejected_at_start(self):
        st = agent_policy.PolicyStore(self.tmp, self.cfg, log_fn=lambda *a: None)
        self.assertTrue(st.offer(self.real.policy_fields(2)))
        with open(os.path.join(self.tmp, "policy.json")) as fh:
            old = json.load(fh)
        self.assertTrue(st.offer(self.real.policy_fields(5)))
        with open(os.path.join(self.tmp, "policy.json"), "w") as fh:
            json.dump(old, fh)                                # roll back to version 2
        st2 = agent_policy.PolicyStore(self.tmp, self.cfg, log_fn=lambda *a: None)
        self.assertIsNone(st2.current)
        # the current version itself still loads after a restart
        self.assertTrue(st2.offer(self.real.policy_fields(6)))
        st3 = agent_policy.PolicyStore(self.tmp, self.cfg, log_fn=lambda *a: None)
        self.assertEqual(st3.version, 6)


@unittest.skipUnless(HAS_CRYPTO, "cryptography tidak terpasang")
class PlaybookPinTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.real = Key()
        cls.fake = Key()

    def setUp(self):
        import dlp_agent
        self.dlp_agent = dlp_agent
        self.tmp = tempfile.mkdtemp(prefix="cakra71-pb-")
        with open(os.path.join(ROOT, "dlp_config.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)
        cfg["chain"]["enabled"] = False
        cfg["agent_state_dir"] = os.path.join(self.tmp, "state")
        for k, v in (("log_db_path", "a.db"), ("quarantine_dir", "q"),
                     ("encrypted_dir", "enc"), ("report_dir", "rep")):
            cfg["actions_config"][k] = os.path.join(self.tmp, v)
        cfg["panel_url"] = "https://panel.test"
        cfg["dlp_token"] = "dlp_x"
        cfg["policy_key_sha256"] = self.real.fp
        self.cfg_path = os.path.join(self.tmp, "cfg.json")
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _sync(self, key):
        import cakra_shipper
        a = self.dlp_agent.DLPAgent(self.cfg_path)
        scfg = dict(key.playbook_fields([{"id": "pb-1", "name": "x"}]))
        shipper = a.shipper
        shipper.fetch_agent_config = lambda headers=None: dict(scfg)
        a.shipper.fetch_playbooks = lambda headers=None: cakra_shipper.CakraShipper.fetch_playbooks(
            shipper, headers)
        return a, a.apply_server_config()

    def test_playbooks_signed_by_unpinned_key_rejected(self):
        a, info = self._sync(self.fake)
        self.assertFalse(info["verified"])
        self.assertNotEqual(getattr(a, "playbooks", None), [{"id": "pb-1", "name": "x"}])

    def test_playbooks_signed_by_pinned_key_accepted(self):
        a, info = self._sync(self.real)
        self.assertTrue(info["verified"])
        self.assertEqual(a.playbooks, [{"id": "pb-1", "name": "x"}])


class VisibilityPrivacyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra71-vis-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_cmdline_secrets_masked(self):
        cases = {
            r"net use \\srv\x /user:dom\a P@ss1 /persistent:no": "P@ss1",
            "mysql -uroot -pSecret db": "Secret",
            'curl -H "Authorization: Bearer abcdef123456" https://x.id/a?token=zz': "abcdef123456",
            "python app.py --password hunter2": "hunter2",
            "tool --token=abc123": "abc123",
            "git clone https://u:ghp_secret@github.com/r": "ghp_secret",
            "app.exe https://x.id/cb?code=XYZ987&state=1": "XYZ987",
            "x.exe eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.abcdefgh": "eyJzdWIiOiIxMjM0NTYifQ",
        }
        for cmd, secret in cases.items():
            self.assertNotIn(secret, redact_cmdline(cmd), cmd)
        plain = r"C:\Windows\notepad.exe C:\Users\a\doc.txt"
        self.assertEqual(redact_cmdline(plain), plain)

    def test_old_clipboard_hash_wiped_and_not_shipped(self):
        db = os.path.join(self.tmp, "visibility.db")
        st = VisibilityStore(db)
        st.emit("clipboard.change", path="clipboard://current", source="clipboard",
                sha256="ab" * 32, detail="formats=CF_TEXT files=0 image=0")
        st.emit("file.create", path="C:\\a.txt", sha256="cd" * 32)
        st.conn.close()
        st = VisibilityStore(db)        # restart = 2.8.1 migration
        rows = {r["event_type"]: r for r in st.conn.execute("SELECT * FROM visibility_events")}
        self.assertFalse(rows["clipboard.change"]["sha256"])
        self.assertEqual(rows["file.create"]["sha256"], "cd" * 32)
        # rows written by 2.8.0 that are still queued: the shipper drops the hash too
        st.conn.execute("UPDATE visibility_events SET sha256=? WHERE event_type='clipboard.change'",
                        ("ab" * 32,))
        row = st.conn.execute("SELECT * FROM visibility_events WHERE event_type='clipboard.change'").fetchone()
        ev = activity_shipper.ActivityShipper.to_event(row, "PC-A")
        self.assertNotIn("sha256", ev)

    def test_clipboard_collector_stores_no_hash(self):
        st = VisibilityStore(os.path.join(self.tmp, "v.db"))
        col = endpoint_visibility.ClipboardCollector.__new__(endpoint_visibility.ClipboardCollector)
        col.store, col.name, col._last_hash, col._had_content = st, "clipboard", "", False
        col._owner = lambda: (1, "notepad.exe")
        col._emit_change("3201234567890123", [], ["CF_UNICODETEXT"], False)
        row = st.conn.execute("SELECT * FROM visibility_events").fetchone()
        self.assertEqual(row["event_type"], "clipboard.change")
        self.assertFalse(row["sha256"])
        self.assertNotIn("3201234567890123", json.dumps(dict(row)))

    def test_prune_keeps_unshipped_rows_and_marks_overflow(self):
        st = VisibilityStore(os.path.join(self.tmp, "p.db"), log=lambda *a: None)
        st.max_events = 10      # the constructor keeps at least 1000
        for i in range(8):
            st.emit("file.create", path="C:\\old%d" % i)
        st.set_state("activity_ship_cursor", 8)              # first 8 already at the panel
        for i in range(8):
            st.emit("file.create", path="C:\\new%d" % i)
        st.prune()
        paths = [r["path"] for r in st.conn.execute(
            "SELECT path FROM visibility_events WHERE event_type='file.create' ORDER BY id")]
        self.assertEqual(paths, ["C:\\old6", "C:\\old7"] + ["C:\\new%d" % i for i in range(8)])
        self.assertEqual(st.conn.execute(
            "SELECT COUNT(*) FROM visibility_events WHERE event_type='visibility.overflow'"
        ).fetchone()[0], 0)
        # flood past the cap with nothing shipped: unshipped rows go, with a marker
        for i in range(5):
            st.emit("file.create", path="C:\\flood%d" % i)
        st.prune()
        marker = st.conn.execute(
            "SELECT * FROM visibility_events WHERE event_type='visibility.overflow'").fetchone()
        self.assertIsNotNone(marker)
        self.assertEqual(json.loads(marker["raw_json"])["dropped"], 3)

    def test_visibility_log_rotates(self):
        old = visibility_agent.LOG_MAX_BYTES
        visibility_agent.LOG_MAX_BYTES = 200
        try:
            log, path = visibility_agent._logger(self.tmp, echo=False)
            for i in range(60):
                log("baris %03d %s" % (i, "x" * 40))
            self.assertLessEqual(os.path.getsize(path), 400)
            self.assertTrue(os.path.exists(path + ".1"))
            self.assertFalse(os.path.exists(path + ".%d" % visibility_agent.LOG_KEEP))
        finally:
            visibility_agent.LOG_MAX_BYTES = old


class GuardTests(unittest.TestCase):
    def test_extension_permissions_minimal(self):
        with open(os.path.join(ROOT, "extension", "manifest.json")) as fh:
            man = json.load(fh)
        self.assertEqual(man["permissions"], ["nativeMessaging"])
        self.assertNotIn("host_permissions", man)

    def test_content_script_marker_not_in_dom(self):
        with open(os.path.join(ROOT, "extension", "content.js"), encoding="utf-8") as fh:
            js = fh.read()
        self.assertNotIn("dataset.cakraChecked", js)
        self.assertIn("new WeakSet()", js)

    def test_browser_origin_from_argv_and_normalized(self):
        argv = ["browser_guard.py", "--config", "c.json", "chrome-extension://abcdefgh/"]
        self.assertEqual(browser_guard.caller_origin_from_argv(argv), "chrome-extension://abcdefgh/")
        g = browser_guard.BrowserGuard(config_path=os.path.join(ROOT, "nope.json"))
        g.enabled = True
        g.allowed_extension_ids = {"ABCDEFGH"}
        g.caller_origin = "chrome-extension://evil/"
        req = {"event": "before_upload", "origin": "chrome-extension://abcdefgh/",
               "file": {"name": "a.txt"}}
        self.assertEqual(g.decide(req)["reason"], "extension_not_allowlisted")
        g.caller_origin = ""
        self.assertEqual(g.decide(dict(req, origin=""))["reason"], "extension_not_allowlisted")
        g.caller_origin = "chrome-extension://abcdefgh"
        self.assertNotEqual(g.decide(req)["reason"], "extension_not_allowlisted")

    @unittest.skipIf(os.name == "nt", "symlink butuh hak khusus di Windows")
    def test_fs_guard_skips_links_and_never_deletes_through_them(self):
        tmp = tempfile.mkdtemp(prefix="cakra71-fs-")
        try:
            outside = os.path.join(tmp, "outside")
            watched = os.path.join(tmp, "watched")
            os.makedirs(outside)
            os.makedirs(watched)
            victim = os.path.join(outside, "system.dll")
            open(victim, "w").close()
            os.symlink(outside, os.path.join(watched, "link"))
            os.symlink(victim, os.path.join(watched, "file-link.dll"))
            g = fs_guard.FileAccessWatchdog()
            self.assertEqual(g._snapshot(watched), {})
            self.assertEqual(g._default_quarantine(os.path.join(watched, "file-link.dll")),
                             "remove_skipped: reparse point")
            self.assertTrue(os.path.exists(victim))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_simhash_bounded(self):
        tmp = tempfile.mkdtemp(prefix="cakra71-sh-")
        try:
            old = dlp_fingerprint.SIMHASH_MAX_BYTES
            cap = dlp_fingerprint.CHUNK * 64
            dlp_fingerprint.SIMHASH_MAX_BYTES = cap
            p = os.path.join(tmp, "big.bin")
            with open(p, "wb") as fh:
                fh.write(os.urandom(cap) + b"A" * (2 * 1024 * 1024))
            big = dlp_fingerprint.simhash_file(p)
            with open(p, "rb") as fh:
                head = fh.read(cap)
            q = os.path.join(tmp, "head.bin")
            with open(q, "wb") as fh:
                fh.write(head)
            # only the first block(s) under the cap count; the 2 MB tail is never hashed
            self.assertEqual(big, dlp_fingerprint.simhash_file(q))
        finally:
            dlp_fingerprint.SIMHASH_MAX_BYTES = old
            shutil.rmtree(tmp, ignore_errors=True)


class StaticChecks(unittest.TestCase):
    def _read(self, name):
        with open(os.path.join(ROOT, name), encoding="utf-8-sig") as fh:
            return fh.read()

    def test_no_crash_log_env_override(self):
        self.assertNotIn('os.environ.get("CAKRA_DLP_LOG")', self._read("dlp_agent.py"))

    def test_installer_fixes(self):
        ps = self._read("Install-PythonAgent.ps1")
        self.assertIn('$systemDir = Join-Path $TargetDir "state"', ps)
        self.assertLess(ps.index("$systemDir ="), ps.index("Join-Path $systemDir"))
        self.assertNotIn("remote_incident_db", ps)
        self.assertNotIn("$env:ProgramData", ps.split("VISIBILITY WATCHDOG")[1])
        self.assertIn("/setowner *S-1-5-32-544", ps)
        self.assertIn('$visArgs = "-E -s " + $visArgs', ps)
        self.assertIn("$env:CAKRA_DLP_TOKEN", ps)

    def test_setup_keeps_tokens_off_the_command_line(self):
        ps = self._read("Setup-CakraDlp.ps1")
        self.assertNotIn("'-Token', $DlpToken", ps)
        self.assertNotIn("'-RemoteToken', $RemoteToken", ps)
        self.assertIn("$env:CAKRA_DLP_TOKEN = $DlpToken", ps)

    def test_deploy_visibility_checks_acl_and_keeps_baseline(self):
        ps = self._read("Deploy-PythonVisibility.ps1")
        self.assertIn("Get-NonAdminWriters", ps)
        self.assertIn('-RunLevel $runLevel', ps)
        self.assertIn('"-E -s " + $visArgs', ps)
        self.assertNotIn("ProgramData", ps)
        self.assertNotIn('$tracked = @(', ps)

    def test_watchdog_refuses_links(self):
        ps = self._read("VisibilityWatchdog.ps1")
        self.assertNotIn("ProgramData", ps)
        self.assertIn("ReparsePoint", ps)

    def test_state_report_redacts_raw_config(self):
        ps = self._read("Get-DlpEndpointState.ps1")
        self.assertIn("$raw = Hide-Secrets $raw", ps)

    def test_outlook_pipe_hardening(self):
        py = self._read("outlook_guard.py")
        self.assertIn("FILE_FLAG_FIRST_PIPE_INSTANCE", py)
        self.assertIn("TokenUser", py)
        self.assertNotIn("LookupAccountName(", py)
        cs = self._read(os.path.join("outlook-addin", "CakraOutlookAddin.cs"))
        self.assertIn("c < 0x20", cs)


if __name__ == "__main__":
    unittest.main()
