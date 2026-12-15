#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dlp_agent wiring: signed/local policy engine is consulted before legacy."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import dlp_agent


class PolicyEngineWiringTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra-pe-wire-")
        self.cloud = os.path.join(self.tmp, "CloudSync")
        os.makedirs(self.cloud)
        with open(os.path.join(ROOT, "dlp_config.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)
        cfg["mode"] = "prevent"
        cfg["cloud_paths"] = [self.cloud]
        cfg["server_prevent_destinations"] = ["cloud"]
        cfg["scan_unknown_high_risk"] = True
        cfg["chain"]["enabled"] = False
        cfg["agent_state_dir"] = os.path.join(self.tmp, "state")
        cfg["actions_config"]["log_db_path"] = os.path.join(self.tmp, "a.db")
        cfg["actions_config"]["quarantine_dir"] = os.path.join(self.tmp, "q")
        cfg["actions_config"]["encrypted_dir"] = os.path.join(self.tmp, "enc")
        cfg["actions_config"]["report_dir"] = os.path.join(self.tmp, "rep")
        cfg["policy_engine"] = {
            "enabled": True,
            "allow_unsigned_local": True,
            "default_action": "report",
            "min_version": 0,
            "policies": [{
                "policy_id": "pe-cloud-block", "version": 1, "priority": 1,
                "action": "block",
                "match": {"label": ["Rahasia"], "vector": ["cloud"]},
            }],
        }
        self.cfg_path = os.path.join(self.tmp, "cfg.json")
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)
        self.file = os.path.join(self.cloud, "renamed.bin")
        with zipfile.ZipFile(self.file, "w") as zf:
            zf.writestr("word/document.xml",
                        "<w:document xmlns:w='http://schemas.openxmlformats.org/"
                        "wordprocessingml/2006/main'><w:body><w:p><w:r><w:t>"
                        "NIK 3201011505900001</w:t></w:r></w:p></w:body></w:document>")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_policy_engine_block_is_used(self):
        agent = dlp_agent.DLPAgent(self.cfg_path)
        self.assertIsNotNone(agent.policy_engine)
        summary = agent.run_endpoint(ship=False, vectors=["cloud"],
                                     apply_prevent=True)
        self.assertEqual(summary["hits"], 1)
        self.assertFalse(os.path.exists(self.file))
        row = agent.conn.execute(
            "SELECT action_taken, detail, incident FROM activity_log "
            "WHERE file_path LIKE '%renamed.bin' ORDER BY id DESC LIMIT 1").fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row[0], "block")
        self.assertIn("policy:pe-cloud-block", row[1])
        self.assertEqual(row[2], 1)


if __name__ == "__main__":
    unittest.main()
