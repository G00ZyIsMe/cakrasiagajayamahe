#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for the Skor Siaga engine and incident gating helpers."""
from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cakra_scoring import (ScoringEngine, verify_incident, lookup_incident,
                           new_incident_id, load_activity_db_path)


def _make_db(path, rows):
    conn = sqlite3.connect(path)
    conn.execute("""
        CREATE TABLE activity_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT, user TEXT, file_path TEXT, label TEXT,
            detected_types TEXT, channel TEXT, action_taken TEXT, detail TEXT,
            risk_score REAL DEFAULT 0, incident INTEGER DEFAULT 0,
            incident_id TEXT
        )
    """)
    for row in rows:
        conn.execute(
            "INSERT INTO activity_log (timestamp, user, file_path, label, "
            "detected_types, channel, action_taken, risk_score, incident, incident_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", row)
    conn.commit()
    conn.close()


class ScoringTests(unittest.TestCase):
    def test_weekend_usb_rahasia_nik(self):
        engine = ScoringEngine({"scoring": {}})
        out = engine.evaluate(user="budi", label="Rahasia", channel="usb",
                              validators=["nik"],
                              now=datetime(2026, 12, 13, 22, 0))  # Sunday
        self.assertEqual((out["S"], out["J"], out["P"], out["W"]), (80, 80, 0, 80))
        self.assertEqual(out["score"], 64)
        self.assertEqual(out["recommended_action"], "minta_justifikasi")
        self.assertTrue(out["incident"])
        self.assertTrue(out["incident_id"].startswith("INC-"))

    def test_work_hours_internal_local(self):
        engine = ScoringEngine({"scoring": {}})
        out = engine.evaluate(user="budi", label="Internal", channel="local",
                              now=datetime(2026, 12, 14, 10, 0))  # Monday
        self.assertEqual(out["score"], 16)
        self.assertEqual(out["recommended_action"], "pantau")
        self.assertFalse(out["incident"])
        self.assertEqual(out["incident_id"], "")

    def test_profile_override_reaches_block(self):
        engine = ScoringEngine({"scoring": {"profile_overrides": {"budi": 100}}})
        out = engine.evaluate(user="budi", label="Sangat Rahasia", channel="usb",
                              validators=["nik"],
                              now=datetime(2026, 12, 13, 22, 0))
        self.assertEqual(out["score"], 92)
        self.assertEqual(out["recommended_action"], "block")
        self.assertTrue(out["incident"])

    def test_incident_threshold_is_configurable(self):
        cfg = {"scoring": {"incident_min_score": 65}}
        engine = ScoringEngine(cfg)
        out = engine.evaluate(user="budi", label="Rahasia", channel="usb",
                              validators=["nik"],
                              now=datetime(2026, 12, 13, 22, 0))
        self.assertEqual(out["score"], 64)
        self.assertFalse(out["incident"])

    def test_pii_bonus_is_capped(self):
        engine = ScoringEngine({"scoring": {}})
        out = engine.evaluate(user="x", label="Sangat Rahasia", channel="local",
                              validators=["nik", "npwp", "kartu_kredit"],
                              now=datetime(2026, 12, 14, 10, 0))
        self.assertEqual(out["S"], 100)

    def test_new_incident_id_shape(self):
        value = new_incident_id(1765634400)
        self.assertRegex(value, r"^INC-\d{8}-\d{6}-[0-9a-f]{8}$")


class IncidentLookupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra-scoring-")
        self.db = os.path.join(self.tmp, "activity.db")
        _make_db(self.db, [
            ("2026-12-13T22:00:00", "budi", "C:/data/x.xlsx", "Rahasia",
             "nik", "usb", "report", 82.0, 1, "INC-20261213-220000-aaaaaaaa"),
            ("2026-12-13T22:10:00", "budi", "C:/data/y.xlsx", "Internal",
             "email", "local", "report", 40.0, 0, ""),
        ])

    def tearDown(self):
        for name in os.listdir(self.tmp):
            os.remove(os.path.join(self.tmp, name))
        os.rmdir(self.tmp)

    def test_lookup_found(self):
        row = lookup_incident(self.db, "INC-20261213-220000-aaaaaaaa")
        self.assertIsNotNone(row)
        self.assertEqual(row["score"], 82.0)
        self.assertEqual(row["incident"], 1)

    def test_lookup_unknown(self):
        self.assertIsNone(lookup_incident(self.db, "INC-nope"))

    def test_verify_success(self):
        ok, code, row = verify_incident(self.db, "INC-20261213-220000-aaaaaaaa", 70)
        self.assertTrue(ok)
        self.assertEqual(code, "")
        self.assertEqual(row["risk_score"], 82.0)

    def test_verify_score_low(self):
        ok, code, _ = verify_incident(self.db, "INC-20261213-220000-aaaaaaaa", 90)
        self.assertFalse(ok)
        self.assertEqual(code, "incident_score_low")

    def test_verify_not_found(self):
        ok, code, _ = verify_incident(self.db, "INC-missing", 70)
        self.assertFalse(ok)
        self.assertEqual(code, "incident_not_found")

    def test_verify_not_flagged(self):
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE activity_log SET incident=0 WHERE id=1")
        conn.commit()
        conn.close()
        ok, code, _ = verify_incident(self.db, "INC-20261213-220000-aaaaaaaa", 0)
        self.assertFalse(ok)
        self.assertEqual(code, "incident_not_flagged")


class DbPathTests(unittest.TestCase):
    def test_default_from_actions(self):
        path = load_activity_db_path(
            {"actions_config": {"log_db_path": "./dlp_activity.db"}}, "/base")
        self.assertEqual(path, "/base/dlp_activity.db")

    def test_explicit_override(self):
        explicit = os.path.join(tempfile.gettempdir(), "act.db")
        path = load_activity_db_path(
            {"remote_incident_db": explicit,
             "actions_config": {"log_db_path": "./x.db"}}, "/base")
        self.assertEqual(path, os.path.abspath(explicit))


if __name__ == "__main__":
    unittest.main()
