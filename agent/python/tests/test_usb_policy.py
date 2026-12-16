#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAKRA-63: signed USB policy set from the panel -> device control."""
from __future__ import annotations

import base64
import hashlib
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

import usb_policy
from policy_engine import canonical_json

HOST = "PC-KEU-01"


def _b64int(v):
    return base64.b64encode(v.to_bytes((v.bit_length() + 7) // 8, "big")).decode()


class Signer:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nums = self.key.public_key().public_numbers()
        self.pub = {"n": _b64int(nums.n), "e": _b64int(nums.e)}
        self.fp = hashlib.sha256(("%s.%s" % (self.pub["n"], self.pub["e"])).encode()).hexdigest()

    def policy(self, version, action="block", tenant="default", scope="tenant", prio=None):
        return {"policy_id": "usb-%s-%s" % (action, scope), "name": "x", "version": version,
                "priority": prio if prio is not None else (31 if action == "block" else 30),
                "match": {"vector": ["removable"]}, "action": action,
                "device_control": {"removable": "block_write" if action == "block" else "allow"},
                "scope": {"kind": scope, "tenant": tenant}}

    def make(self, version, policies, tenant="default", host=None):
        host = HOST if host is None else host
        body = canonical_json({"policies": policies, "version": version})
        sig = self.key.sign(body, padding.PKCS1v15(), hashes.SHA256())
        out = {"schema": 1, "version": version, "alg": "RS256", "tenant": tenant,
               "host": host, "issued_at": 1797347400, "policies": policies,
               "signature": base64.b64encode(sig).decode(), "pubkey": dict(self.pub),
               "key_sha256": self.fp}
        return self.sign_v2(out)

    def sign_v2(self, out):
        sig2 = self.key.sign(canonical_json(usb_policy.envelope_v2(out)),
                             padding.PKCS1v15(), hashes.SHA256())
        out["signature_v2"] = base64.b64encode(sig2).decode()
        return out


class FakeBackend:
    def __init__(self):
        self.devices_list = []
        self.read_only = set()
        self.registry = None      # None = value missing
        self.calls = []
        self.fail_native = False

    def supported(self):
        return True

    def devices(self):
        return [dict(d) for d in self.devices_list]

    def set_read_only(self, letter, on):
        self.calls.append(("ro", letter, on))
        if self.fail_native:
            return {"status": "error", "detail": "IOCTL gagal"}
        (self.read_only.add if on else self.read_only.discard)(letter)
        return {"status": "ok", "detail": "ok"}

    def global_set(self, block):
        self.calls.append(("reg", block))
        self.registry = bool(block)
        return {"status": "ok", "detail": "ok"}

    def global_get(self):
        return self.registry


@unittest.skipUnless(HAS_CRYPTO, "cryptography tidak terpasang")
class PolicySetStoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.signer = Signer()
        cls.other = Signer()

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra-usbpol-")
        self.state = os.path.join(self.tmp, "state")
        os.makedirs(self.state)
        self.cfg = {"panel_url": "https://panel.test", "policy_key_sha256": ""}
        self.logs = []

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def store(self, **kw):
        cfg = dict(self.cfg, **kw)
        return usb_policy.PolicySetStore(self.state, cfg, log_fn=self.logs.append, host=HOST)

    def test_valid_set_accepted_and_saved(self):
        st = self.store()
        ps = self.signer.make(8, [self.signer.policy(8)])
        self.assertTrue(st.offer(ps, "default"))
        self.assertEqual(st.version, 8)
        self.assertEqual(usb_policy.device_decision(st.current), "block_write")
        with open(os.path.join(self.state, "policy_set.json")) as f:
            self.assertEqual(json.load(f)["signature"], ps["signature"])
        eng = st.engine_config({"enabled": False, "policies": [{"x": 1}],
                                "allow_unsigned_local": True})
        self.assertTrue(eng["enabled"])
        self.assertNotIn("policies", eng)
        self.assertFalse(eng["allow_unsigned_local"])
        self.assertEqual(eng["min_version"], 8)
        self.assertEqual(eng["pubkey"], self.signer.pub)

    def test_tampered_signature_rejected_keeps_last_good(self):
        st = self.store()
        self.assertTrue(st.offer(self.signer.make(3, [self.signer.policy(3)])))
        bad = self.signer.make(4, [])
        bad["policies"] = [self.signer.policy(4, action="allow")]  # isi diubah sesudah tanda tangan
        self.assertFalse(st.offer(bad))
        self.assertEqual(st.state, "rejected")
        self.assertIn("tanda tangan", st.error)
        self.assertEqual(st.version, 3)
        self.assertEqual(usb_policy.device_decision(st.current), "block_write")

    def test_key_pin_enforced(self):
        st = self.store(policy_key_sha256=self.signer.fp)
        self.assertFalse(st.offer(self.other.make(1, [])))
        self.assertIn("di-pin", st.error)
        self.assertTrue(st.offer(self.signer.make(1, [])))

    def test_cakra35_key_used_as_pin(self):
        st = usb_policy.PolicySetStore(self.state, self.cfg, pin_fn=lambda: self.signer.fp,
                                       log_fn=self.logs.append, host=HOST)
        self.assertFalse(st.offer(self.other.make(1, [])))
        self.assertTrue(st.offer(self.signer.make(1, [])))

    def test_first_key_trusted_then_pinned(self):
        st = self.store()
        self.assertTrue(st.offer(self.signer.make(1, [])))
        self.assertFalse(st.offer(self.other.make(2, [])))
        self.assertIn("di-pin", st.error)

    def test_key_fingerprint_must_match_pubkey(self):
        st = self.store()
        ps = self.signer.make(1, [])
        ps["key_sha256"] = self.other.fp
        self.assertFalse(st.offer(ps))
        self.assertIn("sidik", st.error)

    def test_version_high_water_survives_state_loss(self):
        st = self.store()
        self.assertTrue(st.offer(self.signer.make(5, [self.signer.policy(5)])))
        self.assertFalse(st.offer(self.signer.make(5, [self.signer.policy(5)])))  # sama: tidak berubah
        self.assertEqual(st.state, "applied")
        self.assertFalse(st.offer(self.signer.make(4, [])))
        self.assertIn("lebih lama", st.error)
        os.remove(os.path.join(self.state, "policy_set.json"))
        st2 = self.store()
        self.assertIsNone(st2.current)
        self.assertFalse(st2.offer(self.signer.make(4, [])))   # replay versi lama
        self.assertFalse(st2.offer(self.other.make(6, [])))    # tanda tertinggi mengikat kunci
        self.assertTrue(st2.offer(self.signer.make(5, [self.signer.policy(5)])))

    def test_high_water_of_other_panel_ignored(self):
        st = self.store()
        self.assertTrue(st.offer(self.signer.make(9, [])))
        os.remove(os.path.join(self.state, "policy_set.json"))
        st2 = self.store(panel_url="https://panel-baru.test")
        self.assertTrue(st2.offer(self.other.make(1, [])))

    def test_tenant_and_host_checked(self):
        st = usb_policy.PolicySetStore(self.state, self.cfg, tenant_fn=lambda: "acme",
                                       log_fn=self.logs.append, host=HOST)
        self.assertFalse(st.offer(self.signer.make(1, [], tenant="default")))
        self.assertIn("tenant", st.error)
        mixed = self.signer.make(2, [self.signer.policy(2, tenant="lain")], tenant="acme")
        self.assertFalse(st.offer(mixed))
        self.assertIn("tenant lain", st.error)
        self.assertFalse(st.offer(self.signer.make(3, [], tenant="acme", host="PC-LAIN")))
        self.assertIn("PC lain", st.error)
        ok = self.signer.make(4, [self.signer.policy(4, tenant="acme")], tenant="acme",
                              host="pc-keu-01.corp.local")
        self.assertTrue(st.offer(ok))

    def test_cakra71_signature_v2_required(self):
        st = self.store()
        ps = self.signer.make(5, [self.signer.policy(5)])
        del ps["signature_v2"]          # set 2.8.0 / v2 dibuang di jalan
        self.assertFalse(st.offer(ps))
        self.assertIn("v2", st.error)

    def test_cakra71_host_and_tenant_are_signed(self):
        # set PC lain (host diganti / dikosongkan sesudah tanda tangan) ditolak
        st = self.store()
        other_pc = self.signer.make(6, [self.signer.policy(6, action="allow")], host="PC-LAIN")
        for forged_host in (HOST, ""):
            forged = dict(other_pc, host=forged_host)
            self.assertFalse(st.offer(forged))
            self.assertIn("v2", st.error)
        forged = dict(self.signer.make(6, []), tenant="tenant-lain")
        self.assertFalse(st.offer(forged, "tenant-lain"))
        self.assertIsNone(st.current)

    def test_cakra71_policy_scope_host_checked(self):
        st = self.store()
        pol = self.signer.policy(7, action="allow", scope="host")
        pol["scope"]["host"] = "PC-LAIN"
        self.assertFalse(st.offer(self.signer.make(7, [pol])))
        self.assertIn("PC lain", st.error)
        pol["scope"]["host"] = HOST.lower()
        self.assertTrue(st.offer(self.signer.make(7, [pol])))

    def test_saved_set_reverified_at_start(self):
        st = self.store()
        self.assertTrue(st.offer(self.signer.make(2, [self.signer.policy(2)])))
        self.assertEqual(self.store().version, 2)
        path = os.path.join(self.state, "policy_set.json")
        with open(path) as f:
            saved = json.load(f)
        saved["policies"] = []           # coba buka USB dengan mengedit file state
        with open(path, "w") as f:
            json.dump(saved, f)
        st3 = self.store()
        self.assertIsNone(st3.current)

    def test_decision_priority(self):
        allow_host = self.signer.policy(7, action="allow", scope="host", prio=10)
        block_all = self.signer.policy(7, action="block", scope="tenant", prio=31)
        self.assertEqual(usb_policy.device_decision({"policies": [block_all, allow_host]}),
                         "allow")
        self.assertEqual(usb_policy.device_decision({"policies": [block_all]}), "block_write")
        self.assertEqual(usb_policy.device_decision({"policies": []}), "none")


class UsbEnforcerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra-usbenf-")
        self.be = FakeBackend()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def enf(self):
        return usb_policy.UsbEnforcer(self.tmp, self.be, log_fn=lambda *a: None)

    def test_block_without_native_uses_registry_and_lift_removes_it(self):
        e = self.enf()
        state, detail = e.apply("block_write", native_usb=False)
        self.assertEqual(state, "blocked")
        self.assertIn("registry", detail)
        self.assertTrue(self.be.registry)
        state, detail = self.enf().apply("none")   # restart agent: kepemilikan dari file
        self.assertEqual(state, "none")
        self.assertFalse(self.be.registry)

    def test_native_read_only_per_device_and_new_device(self):
        self.be.devices_list = [{"device_id": "USBSTOR\\A", "letters": ["E:"]}]
        e = self.enf()
        state, detail = e.apply("block_write", native_usb=True)
        self.assertEqual(state, "blocked")
        self.assertIn("native read_only E:", detail)
        self.assertEqual(self.be.read_only, {"E:"})
        self.be.devices_list.append({"device_id": "volume:F:", "letters": ["F:\\"]})
        e.apply("block_write", native_usb=True)
        self.assertEqual(self.be.read_only, {"E:", "F:"})
        n_calls = len(self.be.calls)
        e.apply("block_write", native_usb=True)   # idempoten
        self.assertEqual(len(self.be.calls), n_calls)
        state, detail = e.apply("allow")
        self.assertEqual(state, "allowed")
        self.assertEqual(self.be.read_only, set())
        self.assertFalse(self.be.registry)

    def test_native_failure_still_blocks_with_registry(self):
        self.be.devices_list = [{"device_id": "x", "letters": ["E:"]}]
        self.be.fail_native = True
        state, detail = self.enf().apply("block_write", native_usb=True)
        self.assertEqual(state, "blocked")
        self.assertTrue(self.be.registry)
        self.assertIn("gagal", detail)

    def test_foreign_registry_block_is_not_lifted(self):
        self.be.registry = True      # GPO / admin lain
        e = self.enf()
        state, detail = e.apply("block_write")
        self.assertEqual(state, "blocked")
        self.assertIn("dari luar agen", detail)
        e.apply("allow")
        self.assertTrue(self.be.registry)

    def test_registry_cleared_by_someone_is_reapplied(self):
        e = self.enf()
        e.apply("block_write")
        self.be.registry = False
        e.apply("block_write")
        self.assertTrue(self.be.registry)

    def test_audit_mode_switch(self):
        self.assertTrue(usb_policy.PANEL_USB_BLOCK_IN_AUDIT_MODE)
        self.assertTrue(usb_policy.block_in_audit_mode({}))
        self.assertFalse(usb_policy.block_in_audit_mode(
            {"usb_policy": {"block_in_audit_mode": False}}))
        e = self.enf()
        state, _ = e.apply("block_write", audit=True, block_in_audit=True)
        self.assertEqual(state, "blocked")
        state, detail = e.apply("block_write", audit=True, block_in_audit=False)
        self.assertEqual(state, "none")
        self.assertIn("audit", detail)
        self.assertFalse(self.be.registry)

    def test_not_windows_reports_error(self):
        class Linux(FakeBackend):
            def supported(self):
                return False
        e = usb_policy.UsbEnforcer(self.tmp, Linux(), log_fn=lambda *a: None)
        self.assertEqual(e.apply("block_write")[0], "error")


@unittest.skipUnless(HAS_CRYPTO, "cryptography tidak terpasang")
class AgentWiringTests(unittest.TestCase):
    """dlp_agent: config pull -> policy_set -> policy_engine + device control + headers."""

    @classmethod
    def setUpClass(cls):
        cls.signer = Signer()

    def make(self, version, policies):
        import socket
        return self.signer.make(version, policies, host=socket.gethostname())

    def setUp(self):
        import dlp_agent
        self.dlp_agent = dlp_agent
        self.tmp = tempfile.mkdtemp(prefix="cakra-usbwire-")
        with open(os.path.join(ROOT, "dlp_config.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)
        cfg["chain"]["enabled"] = False
        cfg["agent_state_dir"] = os.path.join(self.tmp, "state")
        for k, v in (("log_db_path", "a.db"), ("quarantine_dir", "q"),
                     ("encrypted_dir", "enc"), ("report_dir", "rep")):
            cfg["actions_config"][k] = os.path.join(self.tmp, v)
        cfg["panel_url"] = "https://panel.test"
        cfg["dlp_token"] = "dlp_x"
        cfg["audit_mode"] = True          # blokir panel tetap berlaku (keputusan CAKRA-63)
        self.cfg_path = os.path.join(self.tmp, "cfg.json")
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def agent(self, response):
        a = self.dlp_agent.DLPAgent(self.cfg_path)
        a.usb_policy.enforcer.backend = self.be
        sent = []

        def fetch(headers=None):
            sent.append(dict(headers or {}))
            return {"config": dict(response[0]), "verified": False, "playbooks": []}
        a.shipper.fetch_playbooks = fetch
        return a, sent

    def test_config_pull_applies_block_then_lifts(self):
        self.be = FakeBackend()
        resp = [{"mode": "detect", "tenant": "default", "policy_version": 0,
                 "policy_set": self.make(8, [self.signer.policy(8)])}]
        a, sent = self.agent(resp)
        self.assertNotIn("X-Cakra-Usb-State", sent[0] if sent else {})
        info = a.apply_server_config()
        self.assertEqual(info["usb_state"][0], "blocked")
        self.assertTrue(self.be.registry)
        self.assertTrue(a.config["policy_engine"]["enabled"])
        self.assertIsNotNone(a.policy_engine)
        a.apply_server_config()
        self.assertEqual(sent[-1]["X-Cakra-Policyset-Version"], "8")
        self.assertEqual(sent[-1]["X-Cakra-Usb-State"], "blocked")
        self.assertIn("registry", sent[-1]["X-Cakra-Usb-Detail"])
        # panel down: tidak ada yang dicabut
        a.shipper.fetch_playbooks = lambda headers=None: None
        self.assertIsNone(a.apply_server_config())
        self.assertTrue(self.be.registry)
        a.close()
        # restart: set tersimpan langsung berlaku lagi
        b, sent = self.agent([{"mode": "detect", "tenant": "default", "policy_version": 0,
                               "policy_set": self.make(9, [])}])
        self.assertEqual(b.usb_policy.store.version, 8)
        self.assertEqual(b.usb_policy.decision(), "block_write")
        self.assertIsNotNone(b.policy_engine)
        b._usb_policy_tick()                # loop daemon: tetap diblokir
        self.assertEqual(b.usb_policy.enforcer.state, "blocked")
        info = b.apply_server_config()      # semua mati: policies [] -> cabut
        self.assertEqual(info["usb_state"][0], "none")
        self.assertFalse(self.be.registry)
        b.apply_server_config()
        self.assertEqual(sent[-1]["X-Cakra-Policyset-Version"], "9")
        self.assertEqual(sent[-1]["X-Cakra-Usb-State"], "none")
        b.close()

    def test_forged_set_is_reported_and_ignored(self):
        self.be = FakeBackend()
        forged = self.make(3, [])
        forged["signature"] = base64.b64encode(b"\x01" * 256).decode()
        a, sent = self.agent([{"mode": "detect", "tenant": "default", "policy_set": forged}])
        a.apply_server_config()
        a.apply_server_config()
        self.assertEqual(sent[-1]["X-Cakra-Policyset-Version"], "0")
        self.assertIn("ditolak", sent[-1]["X-Cakra-Usb-Detail"])
        self.assertIsNone(self.be.registry)
        a.close()


if __name__ == "__main__":
    unittest.main()
