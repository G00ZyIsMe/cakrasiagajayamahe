#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAKRA-64: visibility.db -> POST /api/dlp/activity/ingest in batches with a cursor."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import activity_shipper
from endpoint_visibility import VisibilityManager, VisibilityStore


class Clock:
    def __init__(self):
        self.t = 1797119796.0

    def __call__(self):
        return self.t


class FakePanel:
    """Answers like server/core/endpoint_activity_api.py."""

    def __init__(self):
        self.status = 200
        self.retry_after = None
        self.bodies = []
        self.seen = set()
        self.reject_ids = set()

    def __call__(self, body, timeout):
        payload = json.loads(body.decode("utf-8"))
        self.bodies.append(payload)
        if self.status != 200:
            return self.status, '{"detail":"x"}', self.retry_after
        evs = payload["events"]
        rejected, accepted = [], 0
        for i, ev in enumerate(evs):
            if ev["event_id"] in self.reject_ids:
                rejected.append({"index": i, "event_id": ev["event_id"], "error": "ts tidak valid"})
            elif ev["event_id"] not in self.seen:
                self.seen.add(ev["event_id"])
                accepted += 1
        return 200, json.dumps({"ok": True, "received": len(evs), "accepted": accepted,
                                "duplicates": len(evs) - accepted - len(rejected),
                                "rejected": rejected, "host": "PC-KEU-01"}), None


class ActivityShipperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra-act-")
        self.store = VisibilityStore(os.path.join(self.tmp, "visibility.db"))
        self.panel = FakePanel()
        self.clock = Clock()
        self.cfg = {"panel_url": "https://panel.test", "dlp_token": "x", "agent_version": "2.8.0",
                    "visibility": {"ship_to_server": True}}

    def tearDown(self):
        self.store.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def shipper(self, **vis):
        cfg = dict(self.cfg, visibility=dict(self.cfg["visibility"], **vis))
        return activity_shipper.ActivityShipper(self.store, cfg, log_fn=lambda *a: None,
                                                post_fn=self.panel, now=self.clock,
                                                sleep_fn=lambda s: None, host="PC-KEU-01")

    def emit(self, n, etype="process.start"):
        ids = []
        for i in range(n):
            ids.append(self.store.emit(etype, ts=self.clock.t - 100 + i, pid=4000 + i,
                                       process_name="EXCEL.EXE", path="C:\\x\\EXCEL.EXE",
                                       source="process", raw={"publisher": "Microsoft"}))
        return ids

    def test_contract_and_cursor(self):
        ids = self.emit(3)
        sh = self.shipper()
        self.assertEqual(sh.ship_once(), 3)
        ev = self.panel.bodies[0]["events"][0]
        self.assertEqual(ev["event_id"], ids[0])
        self.assertEqual(ev["event_type"], "process.start")
        self.assertEqual(ev["host"], "PC-KEU-01")
        self.assertEqual(ev["raw"], {"publisher": "Microsoft"})
        self.assertEqual(ev["pid"], 4000)
        self.assertNotIn("raw_json", ev)
        self.assertNotIn("id", ev)
        self.assertIsInstance(ev["ts"], float)
        self.assertEqual(sh.pending(), 0)
        self.assertEqual(sh.ship_once(), 0)
        self.assertEqual(len(self.panel.bodies), 1)
        # restart: kursor dari visibility.db, tidak ada yang dikirim ulang
        sh2 = self.shipper()
        self.emit(1)
        self.assertEqual(sh2.ship_once(), 1)
        self.assertEqual(len(self.panel.bodies[-1]["events"]), 1)
        self.assertEqual(sh2.stats["accepted"], 4)

    def test_batches_of_at_most_500(self):
        self.emit(620)
        sh = self.shipper()
        self.assertEqual(sh.run_until_idle(), 620)
        self.assertEqual([len(b["events"]) for b in self.panel.bodies], [500, 120])
        ids = [e["event_id"] for b in self.panel.bodies for e in b["events"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_offline_keeps_cursor_and_backs_off(self):
        self.emit(5)
        self.panel.status = 0
        sh = self.shipper()
        self.assertIsNone(sh.ship_once())
        self.assertEqual(sh.cursor(), 0)
        self.assertGreater(sh.backoff_remaining(), 0)
        self.assertIsNone(sh.ship_once())          # masih backoff: tidak ada request
        self.assertEqual(len(self.panel.bodies), 1)
        self.clock.t += 1000
        self.panel.status = 200
        self.assertEqual(sh.ship_once(), 5)
        self.assertEqual(sh.pending(), 0)

    def test_retry_after_is_respected(self):
        self.emit(2)
        self.panel.status, self.panel.retry_after = 429, 120.0
        sh = self.shipper()
        sh.ship_once()
        self.assertGreaterEqual(sh.backoff_remaining(), 120.0)
        self.assertEqual(sh.cursor(), 0)

    def test_token_refused_keeps_events(self):
        self.emit(4)
        for status in (401, 403, 500, 503):
            self.panel.status = status
            sh = self.shipper()
            self.assertIsNone(sh.ship_once())
            self.assertEqual(sh.cursor(), 0)
            self.assertEqual(sh.pending(), 4)

    def test_rejected_events_are_done(self):
        ids = self.emit(3)
        self.panel.reject_ids = {ids[1]}
        sh = self.shipper()
        self.assertEqual(sh.ship_once(), 3)
        self.assertEqual(sh.stats["rejected"], 1)
        self.assertEqual(sh.stats["accepted"], 2)
        self.assertEqual(sh.pending(), 0)

    def test_413_halves_batch_then_single_bad_event_is_skipped(self):
        self.emit(4)
        sh = self.shipper()

        def picky(body, timeout):
            n = len(json.loads(body)["events"])
            if n > 1:
                return 413, "terlalu besar", None
            return self.panel(body, timeout)
        sh.post = picky
        self.assertEqual(sh.run_until_idle(), 4)
        self.assertEqual(sh.pending(), 0)
        sh.post = lambda body, timeout: (400, "rusak", None)
        self.emit(1)
        self.assertEqual(sh.ship_once(), 1)          # satu event ditolak permanen: dilewati
        self.assertEqual(sh.stats["skipped"], 1)
        self.assertEqual(sh.pending(), 0)

    def test_byte_limit_splits_batch(self):
        for i in range(10):
            self.store.emit("file.modify", ts=self.clock.t, path="C:\\" + "a" * 1000,
                            detail="d" * 1000)
        sh = self.shipper(ship_max_bytes=65536)
        sh.s["max_bytes"] = 6000                   # di bawah batas minimum config, khusus test
        sh.run_until_idle()
        self.assertTrue(all(len(json.dumps(b)) <= 6000 for b in self.panel.bodies))
        self.assertGreater(len(self.panel.bodies), 1)
        self.assertEqual(sh.pending(), 0)

    def test_client_side_rate_limit(self):
        sh = self.shipper(ship_events_per_minute=100, ship_batch_size=60)
        self.emit(200)
        self.assertEqual(sh.ship_once(), 60)
        self.assertGreater(sh._rate_wait(), 0)      # 60 + 60 > 100 per menit
        self.clock.t += 61
        self.assertEqual(sh._rate_wait(), 0)

    def test_settings_are_clamped_to_server_limits(self):
        s = activity_shipper.settings({"visibility": {
            "ship_batch_size": 5000, "ship_requests_per_minute": 100,
            "ship_events_per_minute": 99999, "ship_max_bytes": 10 ** 9}})
        self.assertEqual(s["batch"], 500)
        self.assertLess(s["rpm"], 30)
        self.assertLess(s["epm"], 6000)
        self.assertLess(s["max_bytes"], 2 * 1024 * 1024)
        self.assertTrue(s["enabled"])

    def test_clipboard_event_has_no_text(self):
        self.store.emit("clipboard.change", ts=self.clock.t, source="clipboard",
                        detail="formats=CF_UNICODETEXT files=0 image=False",
                        raw={"formats": "CF_UNICODETEXT", "text_chars": 12})
        sh = self.shipper()
        sh.ship_once()
        ev = self.panel.bodies[0]["events"][0]
        self.assertTrue(ev["detail"].startswith("formats="))
        self.assertNotIn("text", json.dumps(ev).replace("text_chars", "").replace("TEXT", ""))


class ManagerWiringTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra-act-mgr-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def manager(self, **cfg):
        base = {"agent_state_dir": os.path.join(self.tmp, "state"),
                "visibility": {"enabled": True, "collectors": [], "watch_paths": [self.tmp]}}
        base.update(cfg)
        return VisibilityManager(os.path.join(self.tmp, "cfg.json"), config=base)

    def test_ship_off_or_unconfigured(self):
        m = self.manager(visibility={"enabled": True, "collectors": [],
                                     "ship_to_server": False})
        self.assertIsNone(m.shipper)
        self.assertFalse(m.ship_once()["ok"])
        m.stop()
        m = self.manager()            # bawaan: ship_to_server true, tetapi tanpa panel/token
        self.assertIsNotNone(m.shipper)
        self.assertFalse(m.shipper.configured())
        m.start()
        self.assertIsNone(m.shipper._thread)
        health = {h["collector"]: h for h in m.store.health_all()}
        self.assertEqual(health["shipper"]["state"], "off")
        m.stop()

    def test_shipped_config_defaults(self):
        with open(os.path.join(ROOT, "dlp_config.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)
        self.assertFalse(cfg["visibility"]["enabled"])   # visibility tetap opt-in
        self.assertTrue(cfg["visibility"]["ship_to_server"])


if __name__ == "__main__":
    unittest.main()
