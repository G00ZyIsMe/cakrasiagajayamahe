#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PolicyEngine 2.5 merge tests: priority, exception, threshold, cumulative."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from policy_engine import PolicyEngine


class PolicyEngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra-policy-")
        self.db = os.path.join(self.tmp, "cumulative.db")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_priority_first_match_wins(self):
        engine = PolicyEngine([
            {"policy_id": "allow", "priority": 5, "action": "report",
             "match": {"label": ["Rahasia"]}},
            {"policy_id": "block", "priority": 10, "action": "block",
             "match": {"label": ["Rahasia"]}},
        ], db_path=self.db)
        d = engine.evaluate({"label": "Rahasia", "vector": "removable"})
        self.assertEqual(d.policy_id, "allow")
        self.assertEqual(d.action, "report")
        engine.close()

    def test_exception_turns_match_into_report(self):
        engine = PolicyEngine([
            {"policy_id": "usb-block", "priority": 1, "action": "block",
             "match": {"vector": ["removable"]},
             "exceptions": {"user": ["budi"]}},
        ], db_path=self.db)
        d = engine.evaluate({"label": "Rahasia", "vector": "removable",
                             "user": "budi"})
        self.assertEqual(d.action, "report")
        self.assertEqual(d.reason, "exception")
        engine.close()

    def test_threshold_blocks_until_confidence_met(self):
        engine = PolicyEngine([
            {"policy_id": "strong", "priority": 1, "action": "block",
             "threshold": {"confidence": 0.97},
             "match": {"label": ["Rahasia"]}},
        ], db_path=self.db)
        low = engine.evaluate({"label": "Rahasia", "confidence": 0.90})
        self.assertEqual(low.reason, "below_threshold")
        high = engine.evaluate({"label": "Rahasia", "confidence": 0.99})
        self.assertEqual(high.action, "block")
        engine.close()

    def test_cumulative_window_requires_hits(self):
        engine = PolicyEngine([
            {"policy_id": "drip", "priority": 1, "action": "block",
             "window": {"seconds": 60, "hits": 2},
             "match": {"vector": ["cloud"]}},
        ], db_path=self.db)
        ctx = {"label": "Internal", "vector": "cloud", "user": "budi"}
        first = engine.evaluate(ctx)
        self.assertEqual(first.reason, "cumulative_below_window")
        second = engine.evaluate(ctx)
        self.assertEqual(second.action, "block")
        self.assertEqual(second.cumulative_hits, 2)
        engine.close()


if __name__ == "__main__":
    unittest.main()
