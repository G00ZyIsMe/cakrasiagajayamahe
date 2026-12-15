#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Queue-at-rest tests for cakra_shipper (Fernet, with plaintext fallback)."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cakra_shipper import CakraShipper

try:
    import cryptography  # noqa: F401
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra-shipper-")
        self.cfg = {"panel_url": "", "dlp_token": "", "queue_encrypt": True}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_enqueue_encrypts_then_decodes(self):
        if not HAS_CRYPTO:
            self.skipTest("cryptography tidak terpasang")
        ship = CakraShipper(self.cfg, self.tmp, log_fn=lambda *_: None)
        event = {"channel": "endpoint", "path": "C:/data/rahasia.xlsx",
                 "risk_score": 82}
        ship.enqueue(event)
        with open(ship.queue_path, "r", encoding="utf-8") as fh:
            line = fh.readline().strip()
        self.assertTrue(line.startswith("enc:"))
        self.assertNotIn("rahasia", line)
        decoded = ship._decode_queue_line(line)
        for key, value in event.items():
            self.assertEqual(decoded[key], value)
        self.assertIn("event_id", decoded)

    def test_plain_line_still_readable(self):
        ship = CakraShipper(self.cfg, self.tmp, log_fn=lambda *_: None)
        event = {"channel": "endpoint", "path": "legacy"}
        self.assertEqual(ship._decode_queue_line(json.dumps(event)), event)

    def test_queue_encrypt_disabled_writes_plain(self):
        cfg = dict(self.cfg, queue_encrypt=False)
        ship = CakraShipper(cfg, self.tmp, log_fn=lambda *_: None)
        ship.enqueue({"ok": True})
        with open(ship.queue_path, "r", encoding="utf-8") as fh:
            line = fh.readline().strip()
        self.assertFalse(line.startswith("enc:"))


if __name__ == "__main__":
    unittest.main()
