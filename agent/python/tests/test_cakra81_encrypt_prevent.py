#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAKRA-81: encrypt as a panel policy action, prevent copy (clipboard) and print."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import agent_policy
import cakra_encrypt
import dlp_agent
import user_notice
from endpoint_vectors import PrintScanner

NIK_TEXT = "NIK 3201011505900001"
DOC_XML = ("<w:document xmlns:w='http://schemas.openxmlformats.org/wordprocessingml/2006/main'>"
           "<w:body><w:p><w:r><w:t>%s</w:t></w:r></w:p></w:body></w:document>" % NIK_TEXT)


_KEYS = {}


def make_tenant_key(tenant="default"):
    if tenant not in _KEYS:   # RSA-3072 generation is slow; one key per tenant name
        _KEYS[tenant] = _make_tenant_key(tenant)
    return _KEYS[tenant]


def _make_tenant_key(tenant):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    info = {"kid": cakra_encrypt.key_id(priv.public_key()), "alg": cakra_encrypt.ALG,
            "tenant": tenant, "public_key_pem": pem}
    return priv, info


def b64int(v):
    return base64.b64encode(v.to_bytes((v.bit_length() + 7) // 8, "big")).decode()


class Panel:
    """Signs a policy like the server does (RS256 over the payload bytes)."""

    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nums = self.key.public_key().public_numbers()
        self.pub = {"n": b64int(nums.n), "e": b64int(nums.e)}

    def offer(self, version, policy, encryption=None, tenant="default"):
        body = {"schema": 1, "tenant": tenant, "version": version, "policy": policy,
                "issued_at": 1}
        if encryption is not None:
            body["encryption"] = encryption
        raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        sig = self.key.sign(raw, padding.PKCS1v15(), hashes.SHA256())
        return {"policy_version": version, "tenant": tenant,
                "policy_payload": base64.b64encode(raw).decode(),
                "policy_signature": base64.b64encode(sig).decode(),
                "policy_pubkey": self.pub,
                "policy_key_sha256": agent_policy.key_fingerprint(self.pub)}


def base_policy(**over):
    pol = {"channels": {c: True for c in agent_policy.CHANNELS},
           "watch_paths": [], "allowed_paths": [], "cloud_paths": [], "network_paths": [],
           "file_types": [".txt", ".docx"], "max_file_mb": 8, "scan_interval": 60,
           "prevent_destinations": ["clipboard", "print"],
           "report_destinations": ["network", "cloud", "local", "removable"]}
    pol.update(over)
    return pol


class FakeShipper:
    host = "PC-TEST"
    panel_url = ""

    def __init__(self):
        self.events = []

    def build_event(self, finding, **kw):
        return {"action": kw.get("action"), "dest_type": kw.get("dest_type"),
                "path": kw.get("path"), **(kw.get("extra") or {})}

    def enqueue(self, ev):
        self.events.append(ev)

    def flush(self):
        return True

    def queue_size(self):
        return 0

    def set_decision_stats(self, stats):
        pass


class FakeClipboard:
    def __init__(self, text):
        self.text, self.cleared = text, 0

    def candidates(self):
        if not self.text:
            return []
        return [{"path": "clipboard://text", "text": self.text, "dest_type": "clipboard",
                 "destination": "clipboard", "policy": "endpoint-clipboard-text"}]

    def clear(self):
        self.cleared += 1
        self.text = ""
        return True


class FakePrint:
    def __init__(self, doc, job_id=7, printer="HP"):
        self.job = {"printer": printer, "job_id": job_id, "document": doc, "owner": "u",
                    "status": 0}
        self.text = doc

    def available(self):
        return True

    def jobs(self):
        return [dict(self.job)]

    def candidates(self):
        return [{"path": "printjob://%d" % self.job["job_id"], "text": self.text,
                 "dest_type": "print", "destination": self.job["printer"],
                 "policy": "endpoint-print-spool", "printer": self.job["printer"],
                 "job_id": self.job["job_id"], "document": self.job["document"]}]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra-81-")
        self.cloud = os.path.join(self.tmp, "CloudSync")
        os.makedirs(self.cloud)
        with open(os.path.join(ROOT, "dlp_config.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)
        cfg["mode"] = "prevent"
        cfg["cloud_paths"] = [self.cloud]
        cfg["scan_unknown_high_risk"] = True
        cfg["chain"]["enabled"] = False
        cfg["agent_state_dir"] = os.path.join(self.tmp, "state")
        ac = cfg["actions_config"]
        ac["log_db_path"] = os.path.join(self.tmp, "a.db")
        ac["quarantine_dir"] = os.path.join(self.tmp, "q")
        ac["encrypted_dir"] = os.path.join(self.tmp, "enc")
        ac["report_dir"] = os.path.join(self.tmp, "rep")
        self.cfg = cfg
        self.cfg_path = os.path.join(self.tmp, "cfg.json")
        self.notices = []
        self._sender = user_notice.sender
        user_notice.sender = lambda title, text, timeout: self.notices.append(text) or True
        user_notice._last.clear()
        self.priv, self.keyinfo = make_tenant_key()

    def tearDown(self):
        user_notice.sender = self._sender
        shutil.rmtree(self.tmp, ignore_errors=True)

    def agent(self, **over):
        cfg = dict(self.cfg, **over)
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)
        a = dlp_agent.DLPAgent(self.cfg_path)
        a.shipper = FakeShipper()
        return a

    def doc(self, name="gaji.docx"):
        path = os.path.join(self.cloud, name)
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("word/document.xml", DOC_XML)
        return path

    def apply_policy(self, agent, **pol_over):
        panel = Panel()
        agent.policy_store.pin = ""
        offer = panel.offer(1, base_policy(**pol_over), self.keyinfo)
        self.assertTrue(agent.policy_store.offer(offer), agent.policy_store.error)
        agent.apply_policy(offer) if False else None
        agent.config = agent_policy.apply_to_config(
            agent.config, agent.local_config, agent.policy_store.policy,
            agent.policy_store.encryption)
        agent._build_detector()
        agent._build_vectors()

    def log_row(self, agent, like):
        return agent.conn.execute(
            "SELECT action_taken, detail FROM activity_log WHERE file_path LIKE ? "
            "ORDER BY id DESC LIMIT 1", (like,)).fetchone()


class EncryptModuleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra-81-enc-")
        self.priv, self.info = make_tenant_key()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_round_trip_and_no_clear_copy(self):
        p = os.path.join(self.tmp, "gaji.xlsx")
        data = os.urandom(5000) + NIK_TEXT.encode()
        with open(p, "wb") as f:
            f.write(data)
        res = cakra_encrypt.encrypt_file(p, self.info, host="PC1")
        self.assertTrue(res["ok"], res)
        self.assertEqual(sorted(os.listdir(self.tmp)), ["gaji.xlsx.cakra"])
        blob = open(res["dest"], "rb").read()
        self.assertNotIn(NIK_TEXT.encode(), blob)
        header, plain = cakra_encrypt.open_bytes(blob, self.priv)
        self.assertEqual(plain, data)
        self.assertEqual((header["name"], header["host"], header["kid"]),
                         ("gaji.xlsx", "PC1", self.info["kid"]))

    def test_no_key_material_in_container_or_detail(self):
        p = os.path.join(self.tmp, "a.txt")
        open(p, "wb").write(b"rahasia")
        res = cakra_encrypt.encrypt_file(p, self.info)
        blob = open(res["dest"], "rb").read()
        header, _aad, _ct = cakra_encrypt.read_header(blob)
        self.assertEqual(set(header), {"v", "alg", "kid", "tenant", "wk", "nonce", "name",
                                       "size", "host", "ts"})
        self.assertNotIn("PRIVATE", res["detail"])

    def test_tampered_header_or_body_is_refused(self):
        p = os.path.join(self.tmp, "a.txt")
        open(p, "wb").write(b"rahasia")
        blob = bytearray(open(cakra_encrypt.encrypt_file(p, self.info)["dest"], "rb").read())
        bad = bytes(blob[:-1]) + bytes([blob[-1] ^ 1])
        with self.assertRaises(cakra_encrypt.EncryptError):
            cakra_encrypt.open_bytes(bad, self.priv)
        other, _ = make_tenant_key("someone-else")
        with self.assertRaises(cakra_encrypt.EncryptError):
            cakra_encrypt.open_bytes(bytes(blob), other)

    def test_weak_or_wrong_key_is_refused(self):
        weak = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        pem = weak.public_bytes(serialization.Encoding.PEM,
                                serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        with self.assertRaises(cakra_encrypt.EncryptError):
            cakra_encrypt.check_key_info({"kid": cakra_encrypt.key_id(weak), "public_key_pem": pem})
        bad = dict(self.info, kid="0" * 32)
        with self.assertRaises(cakra_encrypt.EncryptError):
            cakra_encrypt.check_key_info(bad)
        p = os.path.join(self.tmp, "a.txt")
        open(p, "wb").write(b"x")
        res = cakra_encrypt.encrypt_file(p, bad)
        self.assertFalse(res["ok"])
        self.assertTrue(os.path.exists(p))   # the file is left alone

    def test_undeletable_clear_copy_leaves_no_second_copy(self):
        p = os.path.join(self.tmp, "a.txt")
        open(p, "wb").write(b"rahasia")
        real = os.replace

        def fail_for_source(src, dst):
            if src == p:
                raise PermissionError("locked")
            return real(src, dst)
        cakra_encrypt.time.sleep, orig_sleep = (lambda s: None), cakra_encrypt.time.sleep
        os.replace = fail_for_source
        try:
            res = cakra_encrypt.encrypt_file(p, self.info)
        finally:
            os.replace = real
            cakra_encrypt.time.sleep = orig_sleep
        self.assertFalse(res["ok"])
        self.assertEqual(os.listdir(self.tmp), ["a.txt"])   # clear file only, no container

    def test_name_collision_gets_a_new_name(self):
        for _ in range(2):
            p = os.path.join(self.tmp, "a.txt")
            open(p, "wb").write(b"x")
            self.assertTrue(cakra_encrypt.encrypt_file(p, self.info)["ok"])
        self.assertEqual(sorted(os.listdir(self.tmp)), ["a.txt-1.cakra", "a.txt.cakra"])

    def test_too_large_file_is_skipped(self):
        p = os.path.join(self.tmp, "a.txt")
        open(p, "wb").write(b"x" * 100)
        res = cakra_encrypt.encrypt_file(p, self.info, max_bytes=10)
        self.assertFalse(res["ok"])
        self.assertEqual(os.listdir(self.tmp), ["a.txt"])


class PolicyValidationTests(unittest.TestCase):
    def test_encrypt_keys_are_checked(self):
        agent_policy.check_policy(base_policy(encrypt_destinations=["removable"],
                                              encrypt_labels=["Rahasia"]))
        for bad in ({"encrypt_destinations": ["clipboard"]},
                    {"encrypt_destinations": "removable"},
                    {"encrypt_destinations": ["prevent"]},
                    {"encrypt_labels": ["<script>"]},
                    {"encrypt_labels": "Rahasia"},
                    {"encrypt_destinations": ["print"], "prevent_destinations": ["print"]}):
            with self.assertRaises(agent_policy.PolicyRejected, msg=str(bad)):
                agent_policy.check_policy(base_policy(**bad))
        with self.assertRaises(agent_policy.PolicyRejected):   # blocked and encrypted
            agent_policy.check_policy(base_policy(prevent_destinations=["removable"],
                                                  encrypt_destinations=["removable"]))

    def test_old_policy_without_encrypt_keys_still_valid(self):
        agent_policy.check_policy(base_policy())

    def test_key_only_from_signed_policy_and_same_tenant(self):
        _p, info = make_tenant_key()
        store_dir = tempfile.mkdtemp(prefix="cakra-81-pol-")
        try:
            os.makedirs(os.path.join(store_dir, "state"))   # high-water file sits next to it
            store = agent_policy.PolicyStore(os.path.join(store_dir, "state"), {},
                                             log_fn=lambda *a: None)
            panel = Panel()
            pol = base_policy(encrypt_destinations=["removable"])
            self.assertTrue(store.offer(panel.offer(1, pol, info)))
            self.assertEqual(store.encryption["kid"], info["kid"])
            # a key of another tenant makes the whole version refused
            _q, other = make_tenant_key("evil")
            self.assertFalse(store.offer(panel.offer(2, pol, other)))
            self.assertEqual(store.state, "rejected")
            self.assertEqual(store.version, 1)
            # a local config file cannot carry a key in
            cfg = agent_policy.apply_to_config({}, {"encryption_key": info}, store.policy, None)
            self.assertNotIn("encryption_key", cfg)
        finally:
            shutil.rmtree(store_dir, ignore_errors=True)


class EncryptActionTests(Base):
    def run_encrypt(self, mode="prevent", apply_prevent=True, **pol):
        agent = self.agent(mode=mode)
        self.apply_policy(agent, encrypt_destinations=["cloud"], encrypt_labels=["Rahasia"],
                          report_destinations=["network", "local", "removable", "cloud"], **pol)
        agent.config["mode"] = mode
        path = self.doc()
        summary = agent.run_endpoint(ship=True, vectors=["cloud"], apply_prevent=apply_prevent)
        return agent, path, summary

    def test_policy_maps_to_encrypt_action_and_no_clear_copy(self):
        agent, path, summary = self.run_encrypt()
        self.assertEqual(summary["hits"], 1)
        self.assertFalse(os.path.exists(path))
        self.assertTrue(os.path.exists(path + ".cakra"))
        ev = agent.shipper.events
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["action"], "encrypt")
        self.assertEqual(ev[0]["encrypted_as"], "gaji.docx.cakra")
        self.assertEqual(ev[0]["encrypt_kid"], self.keyinfo["kid"])
        row = self.log_row(agent, "%gaji.docx")
        self.assertEqual(row[0], "encrypt")
        blob = open(path + ".cakra", "rb").read()
        _h, plain = cakra_encrypt.open_bytes(blob, self.priv)
        self.assertIn(NIK_TEXT.encode(), zipfile.ZipFile(
            __import__("io").BytesIO(plain)).read("word/document.xml"))
        self.assertEqual(len(self.notices), 1)
        self.assertIn("dienkripsi", self.notices[0])

    def test_no_secret_in_event_or_log(self):
        agent, path, _s = self.run_encrypt()
        dump = json.dumps(agent.shipper.events) + str(self.log_row(agent, "%gaji.docx"))
        self.assertNotIn("PRIVATE", dump)
        self.assertNotIn(self.keyinfo["public_key_pem"], dump)
        self.assertNotIn(NIK_TEXT, dump)

    def test_detect_mode_never_encrypts(self):
        agent, path, summary = self.run_encrypt(mode="detect")
        self.assertTrue(os.path.exists(path))
        self.assertFalse(os.path.exists(path + ".cakra"))
        self.assertEqual(agent.shipper.events[0]["action"], "report")

    def test_without_enable_prevent_only_reports(self):
        agent, path, _s = self.run_encrypt(apply_prevent=False)
        self.assertFalse(os.path.exists(path + ".cakra"))
        self.assertIn("not-enabled", self.log_row(agent, "%gaji.docx")[1])

    def test_audit_mode_never_encrypts(self):
        agent = self.agent()
        self.apply_policy(agent, encrypt_destinations=["cloud"], audit_mode=True,
                          report_destinations=["network", "local", "removable", "cloud"])
        path = self.doc()
        agent.run_endpoint(ship=True, vectors=["cloud"], apply_prevent=True)
        self.assertTrue(os.path.exists(path))

    def test_other_label_is_not_encrypted(self):
        agent = self.agent()
        self.apply_policy(agent, encrypt_destinations=["cloud"], encrypt_labels=["Internal"],
                          report_destinations=["network", "local", "removable", "cloud"])
        path = self.doc()
        agent.run_endpoint(ship=True, vectors=["cloud"], apply_prevent=True)
        self.assertFalse(os.path.exists(path + ".cakra"))

    def test_missing_key_fails_closed_to_report(self):
        agent = self.agent()
        panel = Panel()
        offer = panel.offer(1, base_policy(encrypt_destinations=["cloud"],
                                           report_destinations=["network", "local", "removable",
                                                                "cloud"]), None)
        self.assertTrue(agent.policy_store.offer(offer))
        agent.config = agent_policy.apply_to_config(
            agent.config, agent.local_config, agent.policy_store.policy, None)
        path = self.doc()
        agent.run_endpoint(ship=True, vectors=["cloud"], apply_prevent=True)
        self.assertFalse(os.path.exists(path + ".cakra"))   # nothing half-encrypted
        self.assertNotEqual(agent.shipper.events[0]["action"], "encrypt")
        self.assertIn("kunci enkripsi", self.log_row(agent, "%gaji.docx")[1])

    def test_cakra_files_are_not_encrypted_again(self):
        agent, path, _s = self.run_encrypt()
        n = len(os.listdir(self.cloud))
        agent.run_endpoint(ship=True, vectors=["cloud"], apply_prevent=True)
        self.assertEqual(len(os.listdir(self.cloud)), n)


class ClipboardPreventTests(Base):
    def setUp(self):
        super().setUp()
        self.agent_ = self.agent()
        self.apply_policy(self.agent_)
        self.agent_.config["mode"] = "prevent"
        self.clip = FakeClipboard("Data pelanggan " + NIK_TEXT)
        self.agent_.vectors["clipboard"] = self.clip

    def run_clip(self, apply_prevent=True):
        return self.agent_.run_endpoint(ship=True, vectors=["clipboard"],
                                        apply_prevent=apply_prevent)

    def test_sensitive_copy_is_cleared_with_popup_and_block_event(self):
        s = self.run_clip()
        self.assertEqual(s["hits"], 1)
        self.assertEqual(self.clip.cleared, 1)
        self.assertEqual(self.agent_.shipper.events[0]["action"], "block")
        self.assertEqual(self.agent_.shipper.events[0]["dest_type"], "clipboard")
        self.assertEqual(len(self.notices), 1)
        self.assertIn("Salinan diblokir", self.notices[0])
        self.assertIn("NIK", self.notices[0])
        self.assertNotIn("3201011505900001", self.notices[0])

    def test_same_data_copied_again_is_cleared_again(self):
        self.run_clip()
        self.clip.text = "Data pelanggan " + NIK_TEXT
        user_notice._last.clear()
        self.run_clip()
        self.assertEqual(self.clip.cleared, 2)          # prevented again
        self.assertEqual(len(self.agent_.shipper.events), 1)   # reported once (dedup)

    def test_detect_mode_only_reports(self):
        self.agent_.config["mode"] = "detect"
        self.run_clip()
        self.assertEqual(self.clip.cleared, 0)
        self.assertEqual(self.agent_.shipper.events[0]["action"], "report")
        self.assertEqual(self.notices, [])

    def test_clipboard_allowed_by_policy_is_not_cleared(self):
        self.agent_.config["server_prevent_destinations"] = ["print"]
        self.run_clip()
        self.assertEqual(self.clip.cleared, 0)

    def test_without_enable_prevent_nothing_is_cleared(self):
        self.run_clip(apply_prevent=False)
        self.assertEqual(self.clip.cleared, 0)

    def test_clean_text_is_left_alone(self):
        self.clip.text = "rapat jam 10 di ruang biru"
        s = self.run_clip()
        self.assertEqual((s["hits"], self.clip.cleared), (0, 0))


class PrintPreventTests(Base):
    def setUp(self):
        super().setUp()
        self.calls = []
        self._orig = (PrintScanner.pause, PrintScanner.resume, PrintScanner.cancel)
        PrintScanner.pause = classmethod(lambda c, p, j: self.calls.append(("pause", j)) or True)
        PrintScanner.resume = classmethod(lambda c, p, j: self.calls.append(("resume", j)) or True)
        PrintScanner.cancel = classmethod(lambda c, p, j: self.calls.append(("cancel", j)) or True)
        self.a = self.agent()
        self.apply_policy(self.a)
        self.a.config["mode"] = "prevent"

    def tearDown(self):
        PrintScanner.pause, PrintScanner.resume, PrintScanner.cancel = self._orig
        super().tearDown()

    def test_sensitive_job_is_paused_then_cancelled_with_popup_and_event(self):
        self.a.vectors["print"] = FakePrint("Daftar gaji " + NIK_TEXT)
        self.assertEqual(self.a._print_tick(True, now=100.0), 1)
        self.assertEqual(self.calls, [("pause", 7), ("cancel", 7)])   # never resumed
        self.assertEqual(self.a.shipper.events[0]["action"], "block")
        self.assertEqual(self.a.shipper.events[0]["dest_type"], "print")
        self.assertIn("Cetak dibatalkan", self.notices[0])
        self.assertIn("Daftar gaji", self.notices[0])
        self.assertNotIn("3201011505900001", self.notices[0])

    def test_clean_job_is_paused_then_resumed(self):
        self.a.vectors["print"] = FakePrint("Notulen rapat")
        self.assertEqual(self.a._print_tick(True, now=100.0), 1)
        self.assertEqual(self.calls, [("pause", 7), ("resume", 7)])
        self.assertEqual(self.notices, [])

    def test_job_still_spooling_waits_up_to_15_seconds(self):
        fp = FakePrint("Notulen rapat")
        fp.job["status"] = PrintScanner.JOB_STATUS_SPOOLING
        self.a.vectors["print"] = fp
        self.assertEqual(self.a._print_tick(True, now=100.0), 0)
        self.assertEqual(self.a._print_tick(True, now=105.0), 0)
        self.assertEqual(self.a._print_tick(True, now=116.0), 1)

    def test_guard_is_off_without_prevent(self):
        self.a.vectors["print"] = FakePrint("Daftar gaji " + NIK_TEXT)
        self.a.config["mode"] = "detect"
        self.assertEqual(self.a._print_tick(True, now=1.0), 0)
        self.a.config["mode"] = "prevent"
        self.assertEqual(self.a._print_tick(False, now=1.0), 0)
        self.a.config["server_prevent_destinations"] = ["clipboard"]
        self.assertEqual(self.a._print_tick(True, now=1.0), 0)
        self.assertEqual(self.calls, [])   # printing is never touched

    def test_paused_jobs_are_released_when_guard_turns_off(self):
        self.a.vectors["print"] = FakePrint("Notulen")
        fp = self.a.vectors["print"]
        fp.job["status"] = PrintScanner.JOB_STATUS_SPOOLING
        self.a._print_tick(True, now=1.0)
        self.a.config["mode"] = "detect"
        self.a._print_tick(True, now=2.0)
        self.assertEqual(self.calls[-1], ("resume", 7))

    def test_spool_file_names_and_xps_text(self):
        d = tempfile.mkdtemp(prefix="cakra-81-spool-")
        try:
            open(os.path.join(d, "00012.SPL"), "wb").write(b"x")
            self.assertTrue(PrintScanner.spool_file(d, 12).endswith("00012.SPL"))
            xps = os.path.join(d, "FP1.SPL")
            with zipfile.ZipFile(xps, "w") as z:
                z.writestr("Documents/1/Pages/1.fpage",
                           '<Glyphs UnicodeString="NIK 3201011505900001"/>')
            self.assertIn("3201011505900001", PrintScanner.spool_text(xps))
            os.remove(os.path.join(d, "00012.SPL"))
            self.assertEqual(PrintScanner.spool_file(d, 99, active_jobs=2), "")
            self.assertTrue(PrintScanner.spool_file(d, 99, active_jobs=1).endswith("FP1.SPL"))
        finally:
            shutil.rmtree(d, ignore_errors=True)


class NoticeTests(unittest.TestCase):
    def test_same_notice_is_not_repeated_and_text_has_no_data(self):
        seen = []
        orig = user_notice.sender
        user_notice.sender = lambda t, x, to: seen.append(x) or True
        user_notice._last.clear()
        try:
            self.assertTrue(user_notice.notify("clipboard", what="NIK", now=100.0))
            self.assertFalse(user_notice.notify("clipboard", what="NIK", now=103.0))
            self.assertTrue(user_notice.notify("clipboard", what="NIK", now=120.0))
            self.assertFalse(user_notice.notify("unknown", now=1.0))
        finally:
            user_notice.sender = orig
        self.assertEqual(len(seen), 2)


if __name__ == "__main__":
    unittest.main()
