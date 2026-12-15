#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cloud/network prevent: renamed document is found and quarantined."""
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


class CloudPreventTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra-cloud-")
        self.cloud = os.path.join(self.tmp, "CloudSync")
        os.makedirs(self.cloud)
        with open(os.path.join(ROOT, "dlp_config.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)
        cfg["mode"] = "prevent"
        cfg["cloud_paths"] = [self.cloud]
        cfg["server_prevent_destinations"] = ["cloud"]
        cfg["scan_unknown_high_risk"] = True
        cfg["block_encrypted_docs"] = True   # off in the shipped 2.7.0 config
        cfg["chain"]["enabled"] = False
        cfg["agent_state_dir"] = os.path.join(self.tmp, "state")
        cfg["actions_config"]["log_db_path"] = os.path.join(self.tmp, "a.db")
        cfg["actions_config"]["quarantine_dir"] = os.path.join(self.tmp, "q")
        cfg["actions_config"]["encrypted_dir"] = os.path.join(self.tmp, "enc")
        cfg["actions_config"]["report_dir"] = os.path.join(self.tmp, "rep")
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

    def test_encrypted_ooxml_is_blocked_fail_closed(self):
        encrypted = os.path.join(self.cloud, "payroll.docx")
        with open(encrypted, "wb") as fh:
            fh.write(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 512)
        agent = dlp_agent.DLPAgent(self.cfg_path)
        summary = agent.run_endpoint(ship=False, vectors=["cloud"],
                                     apply_prevent=True)
        self.assertGreaterEqual(summary["uninspectable"], 1)
        self.assertFalse(os.path.exists(encrypted))
        row = agent.conn.execute(
            "SELECT action_taken, detail, incident FROM activity_log "
            "WHERE file_path LIKE '%payroll.docx' ORDER BY id DESC LIMIT 1").fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row[0], "block")
        self.assertIn("encrypted_or_error", row[1])
        self.assertEqual(row[2], 1)

    def test_cloud_prevent_moves_file(self):
        agent = dlp_agent.DLPAgent(self.cfg_path)
        summary = agent.run_endpoint(ship=False, vectors=["cloud"],
                                     apply_prevent=True)
        self.assertEqual(summary["scanned"], 1)
        self.assertEqual(summary["hits"], 1)
        self.assertEqual(summary["incidents"], 1)
        self.assertFalse(os.path.exists(self.file))
        self.assertTrue(os.listdir(os.path.join(self.tmp, "q")))
        row = agent.conn.execute(
            "SELECT channel, action_taken, incident FROM activity_log").fetchone()
        self.assertEqual(row[0], "upload_web")
        self.assertEqual(row[1], "block")
        self.assertEqual(row[2], 1)


if __name__ == "__main__":
    unittest.main()
