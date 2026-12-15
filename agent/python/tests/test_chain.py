#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Exfil storyline: sensitive touch -> archive staging -> external destination."""
from __future__ import annotations

import datetime
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import dlp_agent
from cakra_chain import ChainDetector
from endpoint_visibility import VisibilityStore


class ChainStorylineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra-chain-")
        self.watch = os.path.join(self.tmp, "watch")
        os.makedirs(self.watch)
        with open(os.path.join(ROOT, "dlp_config.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)
        cfg["agent_version"] = "2.4.1"
        cfg["scan_paths"] = [self.watch]
        cfg["watch_paths"] = [self.watch]
        cfg["agent_state_dir"] = os.path.join(self.tmp, "state")
        cfg["actions_config"]["log_db_path"] = os.path.join(self.tmp, "activity.db")
        cfg["canary"]["enabled"] = False
        cfg["chain"]["enabled"] = True
        cfg["chain"]["window_seconds"] = 900
        cfg["visibility"]["db_path"] = "visibility.db"
        self.cfg_path = os.path.join(self.tmp, "cfg.json")
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)
        self.agent = dlp_agent.DLPAgent(self.cfg_path)
        self.base = time.time() - 120
        self.hash = "a" * 64
        self.source_path = r"C:\Data\Payroll_2026.csv"
        self.archive_path = r"C:\Data\Payroll_2026.zip"
        self.dest_path = r"C:\Data\Payroll_2026.csv"

    def tearDown(self):
        try:
            self.agent.conn.close()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def add_activity(self, ts, user="alice", channel="document_open",
                     action="report", score=70, incident=0,
                     path=None, incident_id=""):
        stamp = datetime.datetime.fromtimestamp(ts).isoformat(timespec="seconds")
        self.agent.conn.execute(
            "INSERT INTO activity_log (timestamp,user,file_path,label,"
            "detected_types,channel,action_taken,detail,risk_score,incident,"
            "incident_id,content_hash,chain_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (stamp, user, path or self.source_path, "Rahasia", "nik", channel,
             action, "test", score, incident, incident_id, self.hash, ""))
        self.agent.conn.commit()

    def add_staging(self, ts, user="alice", path=None, detail=None):
        db = os.path.join(self.tmp, "state", "visibility.db")
        store = VisibilityStore(db, retention_days=1, max_events=1000)
        store.emit(
            "process.start", ts=ts, user=user, process_name="7z.exe",
            path=path or self.archive_path,
            detail=detail or "7z a Payroll_2026.zip Payroll_2026.csv",
            raw={"source": "test"})
        store.close()

    def test_staged_chain_is_recorded_and_deduped(self):
        self.add_activity(self.base)
        self.add_staging(self.base + 10)
        self.add_activity(self.base + 20, channel="usb", score=90)
        detector = ChainDetector(self.agent.config, self.agent.conn,
                                 self.cfg_path)
        chains = detector.detect(user="alice", now=self.base + 30)
        self.assertEqual(len(chains), 1)
        item = chains[0]
        self.assertEqual(item["chain_id"][:6], "CHAIN-")
        self.assertEqual([s["stage"] for s in item["stages"]],
                         ["sensitive", "staging", "destination"])
        row = self.agent.conn.execute(
            "SELECT channel,detected_types,chain_id,incident FROM activity_log "
            "WHERE chain_id=?", (item["chain_id"],)).fetchone()
        self.assertEqual(row[0], "chain")
        self.assertEqual(row[1], "chain")
        self.assertEqual(row[2], item["chain_id"])
        self.assertEqual(row[3], 1)
        self.assertEqual(detector.detect(user="alice", now=self.base + 30), [])

    def add_cloud_window(self, ts, user="alice", title="Gmail - Inbox"):
        db = os.path.join(self.tmp, "state", "visibility.db")
        store = VisibilityStore(db, retention_days=1, max_events=1000)
        store.emit(
            "user.activity", ts=ts, user=user, process_name="chrome.exe",
            path="window://1", destination="desktop",
            detail=json.dumps({"title": title}),
            raw={"title": title})
        store.close()

    def test_cloud_window_title_becomes_upload_destination(self):
        self.add_activity(self.base)
        self.add_staging(self.base + 10)
        self.add_cloud_window(self.base + 20)
        detector = ChainDetector(self.agent.config, self.agent.conn,
                                 self.cfg_path)
        chains = detector.detect(user="alice", now=self.base + 30)
        self.assertEqual(len(chains), 1)
        stages = chains[0]["stages"]
        self.assertEqual([s["stage"] for s in stages],
                         ["sensitive", "staging", "destination"])
        self.assertEqual(stages[-1]["channel"], "upload_web")

    def test_no_chain_without_staging(self):
        self.add_activity(self.base)
        self.add_activity(self.base + 20, channel="usb", score=90)
        detector = ChainDetector(self.agent.config, self.agent.conn,
                                 self.cfg_path)
        self.assertEqual(detector.detect(user="alice", now=self.base + 30), [])

    def test_staged_chain_reuses_parent_incident(self):
        self.add_activity(self.base, incident=1, incident_id="INC-PARENT")
        self.add_staging(self.base + 10)
        self.add_activity(self.base + 20, channel="usb", score=90,
                          incident=1, incident_id="INC-PARENT")
        detector = ChainDetector(self.agent.config, self.agent.conn,
                                 self.cfg_path)
        chains = detector.detect(user="alice", now=self.base + 30)
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0]["incident_id"], "INC-PARENT")
        self.assertEqual(chains[0]["parent_incident_id"], "INC-PARENT")
        row = self.agent.conn.execute(
            "SELECT incident_id,channel FROM activity_log WHERE chain_id=?",
            (chains[0]["chain_id"],)).fetchone()
        self.assertEqual(row, ("INC-PARENT", "chain"))

    def test_direct_chain_reuses_existing_incident(self):
        self.cfg_path = os.path.join(self.tmp, "cfg.json")
        cfg = dict(self.agent.config)
        cfg["chain"] = dict(cfg["chain"])
        cfg["chain"]["include_direct"] = True
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)
        self.add_activity(self.base, channel="usb", score=90,
                          incident=1, incident_id="INC-DIRECT")
        detector = ChainDetector(cfg, self.agent.conn, self.cfg_path)
        chains = detector.detect(user="alice", now=self.base + 30)
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0]["incident_id"], "INC-DIRECT")
        self.assertEqual([s["stage"] for s in chains[0]["stages"]],
                         ["sensitive", "destination"])

    def test_chain_health_missing_visibility(self):
        self.add_activity(self.base)
        detector = ChainDetector(self.agent.config, self.agent.conn,
                                 self.cfg_path)
        detector.detect(user="alice", now=self.base + 30)
        self.assertEqual(detector.last_status["visibility"], "missing")
        self.assertEqual(detector.last_status["state"], "degraded")
        self.assertTrue(detector.last_status["degraded"])

    def test_same_directory_archive_matches_without_stem(self):
        self.add_activity(self.base)
        self.add_staging(self.base + 10, path=r"C:\Data\arsip_2026.zip",
                         detail="7z a arsip_2026.zip *")
        self.add_activity(self.base + 20, channel="usb", score=90)
        detector = ChainDetector(self.agent.config, self.agent.conn,
                                 self.cfg_path)
        chains = detector.detect(user="alice", now=self.base + 30)
        self.assertEqual(len(chains), 1)
        self.assertEqual(len(chains[0]["stages"]), 3)

    def test_old_config_without_chain_section_stays_disabled(self):
        cfg = dict(self.agent.config)
        cfg.pop("chain", None)
        detector = ChainDetector(cfg, self.agent.conn, self.cfg_path)
        self.assertFalse(detector.cfg["enabled"])
        self.assertEqual(detector.detect(user="alice", now=self.base + 30), [])
        self.assertEqual(detector.last_status["state"], "disabled")

    def test_run_endpoint_records_telemetry_gap(self):
        summary = self.agent.run_endpoint(ship=False, vectors=["none"])
        self.assertEqual(summary["chain_status"]["visibility"], "missing")
        self.assertGreaterEqual(summary["telemetry_gaps"], 1)
        row = self.agent.conn.execute(
            "SELECT channel,action_taken,incident FROM activity_log "
            "WHERE action_taken='telemetry_gap'").fetchone()
        self.assertEqual(row, ("visibility", "telemetry_gap", 0))

    def test_no_chain_across_users(self):
        self.add_activity(self.base, user="alice")
        self.add_staging(self.base + 10, user="bob")
        self.add_activity(self.base + 20, user="bob", channel="usb", score=90)
        detector = ChainDetector(self.agent.config, self.agent.conn,
                                 self.cfg_path)
        self.assertEqual(detector.detect(user="alice", now=self.base + 30), [])


if __name__ == "__main__":
    unittest.main()
