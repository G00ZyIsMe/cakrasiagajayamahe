#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Release-gate checks on the shipped config and module imports."""
from __future__ import annotations

import importlib
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


class ConfigContractTests(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "dlp_config.json"), encoding="utf-8") as fh:
            self.cfg = json.load(fh)
        # 2.7.0: dlp_config.json is the only template (the copy is gone).
        self.tpl = self.cfg

    def test_scoring_block_present(self):
        for cfg in (self.cfg, self.tpl):
            scoring = cfg["scoring"]
            self.assertEqual(set(scoring["weights"]), {"S", "J", "P", "W"})
            for key in ("monitor", "warn", "justify", "block"):
                self.assertIn(key, scoring["thresholds"])
            self.assertIn("incident_min_score", scoring)

    def test_tls_fails_closed(self):
        self.assertTrue(self.cfg["verify_tls"])
        self.assertTrue(self.tpl["verify_tls"])
        self.assertIn("tls_ca_file", self.cfg)
        self.assertIn("tls_pin_sha256", self.cfg)

    def test_remote_gating_defaults(self):
        # 2.7.0: consent stays with remote_agent.py + the panel (CAKRA-36/38);
        # the local config carries no consent or incident-gate override.
        for key in ("remote_consent", "remote_require_incident",
                    "remote_allow_legacy", "remote_min_incident_score"):
            self.assertNotIn(key, self.cfg)

    def test_document_extensions_cover_office(self):
        # 2.7.0 keeps dev's shipped scope (= server DEFAULT_POLICY file_types);
        # .odt/.rtf/.zip/.eml are readable but opt-in via the panel policy.
        wanted = {".docx", ".xlsx", ".pptx", ".pdf"}
        self.assertTrue(wanted.issubset(set(self.cfg["file_extensions_to_scan"])))
        self.assertTrue(wanted.issubset(set(self.tpl["file_extensions_to_scan"])))

    def test_241_chain_canary_defaults(self):
        for cfg in (self.cfg, self.tpl):
            self.assertEqual(cfg["agent_version"], "2.11.0")
            self.assertEqual(cfg.get("schema"), 2)
            for key in ("browser_guard", "outlook_guard", "features"):
                self.assertIn(key, cfg)
            self.assertIn("enabled", cfg["browser_guard"])
            self.assertIn("shadow", cfg["browser_guard"])
            self.assertIn("enabled", cfg["outlook_guard"])
            self.assertIn("block_external_only", cfg["outlook_guard"])
            self.assertIn("hash_scan", cfg["canary"])
            self.assertIn("repeat_hours", cfg["canary"])
            self.assertIn("rotate_days", cfg["canary"])
            self.assertIn("max_files", cfg["canary"])
            self.assertIn("include_direct", cfg["chain"])
            self.assertFalse(cfg["chain"]["include_direct"])
            for key in ("max_activity_events", "max_visibility_events",
                        "max_sensitive_events", "cloud_titles"):
                self.assertIn(key, cfg["chain"])
            self.assertTrue(cfg["activity_hash_chain"])
            self.assertFalse(cfg["block_encrypted_docs"])

    def test_270_new_features_default_off(self):
        cfg = self.cfg
        for key in ("visibility", "canary", "chain", "browser_guard",
                    "outlook_guard", "policy_engine"):
            self.assertFalse(cfg[key]["enabled"], key)
        self.assertEqual(set(cfg["features"].values()), {"off"})
        self.assertFalse(cfg["policy_engine"]["allow_unsigned_local"])
        self.assertEqual(cfg["panel_url"], "")
        self.assertEqual(cfg["dlp_token"], "")

    def test_deploy_scripts_include_new_modules(self):
        for name in ("Deploy-PythonVisibility.ps1",):
            with open(os.path.join(ROOT, name), encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("cakra_canary.py", text)
            self.assertIn("cakra_chain.py", text)

    def test_25_merge_modules_present(self):
        for name in ("policy_engine.py", "browser_guard.py", "outlook_guard.py",
                     "dlp_discovery.py", "dlp_fingerprint.py", "panel_api.py"):
            self.assertTrue(os.path.isfile(os.path.join(ROOT, name)), name)
        for name in ("native/usb_devices.py", "native/print_guard.py",
                     "native/fs_guard.py", "native/screen_guard.py",
                     "extension/com.cakra.dlp.json",
                     "outlook-addin/CakraOutlookAddin.cs"):
            self.assertTrue(os.path.isfile(os.path.join(ROOT, name)), name)
        with open(os.path.join(ROOT, "Install-PythonAgent.ps1"),
                  encoding="utf-8") as fh:
            text = fh.read()
        for needle in ("policy_engine.py", "browser_guard.py",
                       "outlook_guard.py", "extension", "native", "outlook-addin"):
            self.assertIn(needle, text)
        with open(os.path.join(ROOT, "dlp_agent.py"), encoding="utf-8") as fh:
            agent = fh.read()
        self.assertIn("HAS_POLICY_ENGINE", agent)
        self.assertIn("_policy_decision", agent)
        self.assertIn("policy_extra", agent)
        self.assertIn("HAS_NATIVE_USB", agent)

    def test_precision_flags(self):
        for cfg in (self.cfg, self.tpl):
            self.assertIn("remote_incident_db", cfg)
            self.assertFalse(cfg["scan_unknown_high_risk"])
            self.assertTrue(cfg["log_uninspectable"])
            self.assertFalse(cfg["integrity_enforce"])
            self.assertGreaterEqual(int(cfg["activity_retention_days"]), 30)
            self.assertTrue(cfg["nik_require_context"])
            self.assertTrue(cfg["npwp_require_context"])
            self.assertTrue(cfg["card_require_context"])
            self.assertTrue(cfg["dedup_content_only"])
            self.assertEqual(cfg["block_action"], "move")
            self.assertFalse(cfg["queue_encrypt"])  # 2.7.0: opt-in


class ImportTests(unittest.TestCase):
    def test_core_modules_import(self):
        for name in ("cakra_crypto", "cakra_scoring", "cakra_integrity",
                     "cakra_shipper", "cakra_canary", "cakra_chain",
                     "dlp_document", "endpoint_vectors",
                     "endpoint_visibility"):
            module = importlib.import_module(name)
            self.assertIsNotNone(module)


if __name__ == "__main__":
    unittest.main()
