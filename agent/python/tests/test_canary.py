#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Canary Mesh: synthetic sensitive file is caught before normal inspection."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import dlp_agent
from cakra_canary import CanaryRegistry, generate_canaries


class CanaryMeshTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra-canary-")
        self.watch = os.path.join(self.tmp, "watch")
        os.makedirs(self.watch)
        with open(os.path.join(ROOT, "dlp_config.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)
        cfg["agent_version"] = "2.4.1"
        cfg["mode"] = "detect"
        cfg["scan_paths"] = [self.watch]
        cfg["watch_paths"] = [self.watch]
        cfg["agent_state_dir"] = os.path.join(self.tmp, "state")
        cfg["actions_config"]["log_db_path"] = os.path.join(self.tmp, "activity.db")
        cfg["canary"]["enabled"] = True
        cfg["scan_unknown_high_risk"] = True   # off in the shipped 2.7.0 config
        cfg["canary"]["directory"] = os.path.join(self.tmp, "canary")
        cfg["canary"]["registry_path"] = "canary_registry.json"
        cfg["chain"]["enabled"] = False
        self.cfg_path = os.path.join(self.tmp, "cfg.json")
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)
        self.generated = generate_canaries(self.cfg_path, count=1)
        self.canary = self.generated["created"][0]

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_canary_is_forced_incident(self):
        agent = dlp_agent.DLPAgent(self.cfg_path)
        summary = agent.run_endpoint(ship=False, vectors=["local"])
        self.assertEqual(summary["canaries"], 1)
        self.assertGreaterEqual(summary["hits"], 1)
        self.assertGreaterEqual(summary["incidents"], 1)
        row = agent.conn.execute(
            "SELECT file_path,label,detected_types,channel,action_taken,"
            "risk_score,incident,content_hash FROM activity_log"
        ).fetchone()
        self.assertEqual(row[0], os.path.abspath(self.canary["path"]))
        self.assertEqual(row[1], "Sangat Rahasia")
        self.assertIn("canary", row[2])
        self.assertEqual(row[3], "simpan_lokal")
        self.assertEqual(row[4], "report")
        self.assertEqual(row[5], 100)
        self.assertEqual(row[6], 1)
        self.assertEqual(len(row[7]), 64)

    def test_canary_dedup_second_run(self):
        agent = dlp_agent.DLPAgent(self.cfg_path)
        first = agent.run_endpoint(ship=False, vectors=["local"])
        second = agent.run_endpoint(ship=False, vectors=["local"])
        self.assertEqual(first["canaries"], 1)
        self.assertEqual(second["canaries"], 0)

    def test_canary_count_above_four(self):
        result = generate_canaries(self.cfg_path, count=6)
        self.assertEqual(len(result["created"]), 6)
        paths = [item["path"] for item in result["created"]]
        self.assertEqual(len(paths), len(set(paths)))
        with open(self.cfg_path, encoding="utf-8") as fh:
            cfg = json.load(fh)
        registry = CanaryRegistry(cfg, self.cfg_path)
        self.assertEqual(registry.health()["entries"], 7)
        self.assertEqual(registry.health()["state"], "ok")

    def test_custom_token_prefix_matches_and_legacy_still_works(self):
        with open(self.cfg_path, encoding="utf-8") as fh:
            cfg = json.load(fh)
        cfg["canary"]["token_prefix"] = "FIN-"
        cfg["canary"]["files"] = [
            {"token": "FIN-ABCDEF012345", "path": os.path.join(self.tmp, "a.csv")},
            {"token": "CAKRA-CANARY-012345ABCDEF", "path": os.path.join(self.tmp, "b.csv")},
        ]
        registry = CanaryRegistry(cfg, self.cfg_path)
        hit = registry.match(text="lihat FIN-ABCDEF012345 sekarang")
        self.assertIsNotNone(hit)
        self.assertEqual(hit["token"], "FIN-ABCDEF012345")
        legacy = registry.match(text="token CAKRA-CANARY-012345ABCDEF")
        self.assertIsNotNone(legacy)

    def test_generated_content_is_not_marked_canary(self):
        from cakra_canary import _canary_content
        content = _canary_content("Payroll_2026.csv", "FIN-ABCDEF012345", "Rahasia")
        self.assertIn("FIN-ABCDEF012345", content)
        self.assertNotIn("CANARY", content.upper().replace("CAKRA-CANARY", ""))
        self.assertNotIn("synthetic decoy", content.lower())

    def test_old_config_without_canary_section_stays_disabled(self):
        with open(self.cfg_path, encoding="utf-8") as fh:
            cfg = json.load(fh)
        cfg.pop("canary", None)
        registry = CanaryRegistry(cfg, self.cfg_path)
        self.assertFalse(registry.enabled)
        self.assertEqual(registry.health()["state"], "disabled")

    def test_renamed_canary_still_detected(self):
        renamed = os.path.join(self.tmp, "canary", "payroll.dat")
        os.replace(self.canary["path"], renamed)
        agent = dlp_agent.DLPAgent(self.cfg_path)
        summary = agent.run_endpoint(ship=False, vectors=["local"])
        self.assertEqual(summary["canaries"], 1)
        row = agent.conn.execute(
            "SELECT file_path,detected_types FROM activity_log").fetchone()
        self.assertEqual(row[0], os.path.abspath(renamed))
        self.assertIn("canary", row[1])

    def test_expired_registry_entries_are_ignored(self):
        reg_path = self.generated["registry"]
        with open(reg_path, encoding="utf-8") as fh:
            registry = json.load(fh)
        registry["files"][0]["expires_at"] = "2000-01-01T00:00:00"
        with open(reg_path, "w", encoding="utf-8") as fh:
            json.dump(registry, fh)
        with open(self.cfg_path, encoding="utf-8") as fh:
            cfg = json.load(fh)
        health = CanaryRegistry(cfg, self.cfg_path).health()
        self.assertEqual(health["expired"], 1)
        self.assertEqual(health["entries"], 0)

    def test_missing_registry_is_reported(self):
        with open(self.cfg_path, encoding="utf-8") as fh:
            cfg = json.load(fh)
        cfg["canary"] = dict(cfg["canary"])
        cfg["canary"]["registry_path"] = "missing_registry.json"
        registry = CanaryRegistry(cfg, self.cfg_path)
        self.assertEqual(registry.health()["state"], "missing")
        self.assertEqual(registry.health()["error"], "registry_not_found")


if __name__ == "__main__":
    unittest.main()
