#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Action handler: quarantine move/copy semantics + scored log rows."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import dlp_agent


class ActionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra-action-")
        self.db = os.path.join(self.tmp, "act.db")
        self.conn = dlp_agent.init_db(self.db)
        self.config = {
            "actions_config": {
                "quarantine_dir": os.path.join(self.tmp, "quarantine"),
                "encrypted_dir": os.path.join(self.tmp, "encrypted"),
                "log_db_path": self.db,
                "report_dir": os.path.join(self.tmp, "reports"),
            },
            "block_action": "move",
        }
        self.handler = dlp_agent.ActionHandler(self.config, self.conn)

    def tearDown(self):
        self.conn.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _sample(self, name="secret.txt"):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("NIK 3201011505900001")
        return path

    def test_block_move_removes_source(self):
        path = self._sample()
        scoring = {"score": 82, "incident": True,
                   "incident_id": "INC-20261213-220000-aaaaaaaa"}
        detail = self.handler.execute("block", "budi", path, "Rahasia", ["nik"],
                                      "usb", "unit", scoring=scoring)
        self.assertFalse(os.path.exists(path))
        self.assertTrue(os.path.exists(
            os.path.join(self.tmp, "quarantine", "secret.txt")))
        self.assertIn("dipindahkan", detail)
        row = self.conn.execute(
            "SELECT risk_score, incident, incident_id FROM activity_log").fetchone()
        self.assertEqual(row, (82.0, 1, "INC-20261213-220000-aaaaaaaa"))

    def test_simulation_copy_keeps_source(self):
        path = self._sample()
        self.handler.execute("block", "budi", path, "Rahasia", ["nik"],
                            "email_eksternal", "unit", block_mode="copy")
        self.assertTrue(os.path.exists(path))
        self.assertTrue(os.path.exists(
            os.path.join(self.tmp, "quarantine", "secret.txt")))

    def test_collision_gets_unique_name(self):
        first = self._sample("same.txt")
        self.handler.execute("block", "u", first, "Rahasia", ["nik"], "usb", "r")
        second = self._sample("same.txt")
        self.handler.execute("block", "u", second, "Rahasia", ["nik"], "usb", "r")
        names = os.listdir(os.path.join(self.tmp, "quarantine"))
        self.assertEqual(len(names), 2)


if __name__ == "__main__":
    unittest.main()
