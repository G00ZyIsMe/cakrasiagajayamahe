# -*- coding: utf-8 -*-
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from endpoint_vectors import _strip_html_clipboard, _strip_rtf_clipboard
from endpoint_visibility import (
    VisibilityStore,
    VisibilityConfig,
    FileActivityCollector,
    ProcessCollector,
    UserActivityCollector,
    UserPresenceCollector,
    HAS_PSUTIL,
)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="vis-store-")
        self.db = os.path.join(self.dir, "visibility.db")
        self.store = VisibilityStore(self.db, retention_days=1, max_events=1000)

    def tearDown(self):
        self.store.close()

    def test_emit_query_summary(self):
        self.store.emit("file.create", path="/tmp/a.txt", size=3, sha256="a" * 64,
                        process_name="explorer.exe", pid=1234)
        self.store.emit("process.start", process_name="notepad.exe", path="C:\\Windows\\notepad.exe",
                        pid=99)
        rows = self.store.query(limit=10)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["event_type"], "process.start")
        self.assertEqual(rows[1]["path"], "/tmp/a.txt")
        self.assertEqual(rows[1]["pid"], 1234)
        by_type = self.store.query(event_type="process.start")
        self.assertEqual(len(by_type), 1)
        self.assertEqual(by_type[0]["process_name"], "notepad.exe")
        s = self.store.summary()
        self.assertEqual(s["total_events"], 2)
        self.assertTrue(any(r["event_type"] == "file.create" for r in s["by_type"]))
        self.store.health("file", "ok", "")
        health = self.store.health_all()
        self.assertTrue(any(r["collector"] == "file" for r in health))

    def test_health_upsert_and_file_state(self):
        self.store.health("file", "ok", "")
        self.store.upsert_file_states([{
            "path": "/tmp/a.txt", "size": 3, "mtime_ns": 123,
            "sha256": "b" * 64, "source": "watch", "destination": "local"}])
        states = self.store.get_file_states("/tmp")
        self.assertEqual(len(states), 1)
        self.assertEqual(states["/tmp/a.txt"]["path"], "/tmp/a.txt")
        self.store.delete_file_state("/tmp/a.txt")
        self.assertEqual(self.store.get_file_states("/tmp"), {})


class FileCollectorTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="vis-file-")
        self.dbdir = tempfile.mkdtemp(prefix="vis-db-")
        self.store = VisibilityStore(os.path.join(self.dbdir, "v.db"), retention_days=1,
                                     max_events=1000)
        self.stop = threading.Event()
        self.col = FileActivityCollector(
            self.store, [self.root], self.stop, use_watchdog=False,
            debounce=0.1, scan_interval=30, hash_max_mb=1, log=lambda _m: None)
        self.col.start()
        time.sleep(0.3)

    def tearDown(self):
        self.stop.set()
        self.col.stop()
        self.store.close()

    def test_create_modify_delete(self):
        p = os.path.join(self.root, "a.txt")
        with open(p, "w", encoding="utf-8") as f:
            f.write("one")
        self.col._queue("file.create", p)
        time.sleep(0.25)
        self.col._flush_pending()
        with open(p, "a", encoding="utf-8") as f:
            f.write("two")
        self.col._queue("file.modify", p)
        time.sleep(0.25)
        self.col._flush_pending()
        os.unlink(p)
        self.col._queue("file.delete", p, immediate=True)
        time.sleep(0.2)
        rows = self.store.query(limit=20)
        types = [r["event_type"] for r in rows]
        self.assertIn("file.create", types)
        self.assertIn("file.modify", types)
        self.assertIn("file.delete", types)
        create = [r for r in rows if r["event_type"] == "file.create"][0]
        self.assertEqual(create["path"], p)
        self.assertEqual(len(create["sha256"]), 64)


@unittest.skipUnless(HAS_PSUTIL, "psutil required")
class ProcessCollectorTests(unittest.TestCase):
    def test_start_stop(self):
        d = tempfile.mkdtemp(prefix="vis-proc-")
        store = VisibilityStore(os.path.join(d, "v.db"), retention_days=1, max_events=1000)
        stop = threading.Event()
        col = ProcessCollector(store, stop, poll_seconds=0.5, log=lambda _m: None,
                               exclude=set(), include=set())
        col.start()
        time.sleep(0.7)
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(3)"])
        try:
            deadline = time.time() + 4
            found = []
            while time.time() < deadline:
                found = [r for r in store.query(event_type="process.start", limit=200)
                         if r["pid"] == proc.pid]
                if found:
                    break
                time.sleep(0.25)
            self.assertTrue(found, "process start not captured")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        deadline = time.time() + 4
        stopped = []
        while time.time() < deadline:
            stopped = [r for r in store.query(event_type="process.stop", limit=200)
                       if r["pid"] == proc.pid]
            if stopped:
                break
            time.sleep(0.25)
        self.assertTrue(stopped, "process stop not captured")
        stop.set()
        col.stop()
        store.close()


if __name__ == "__main__":
    unittest.main()


class UserVisibilityTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="vis-user-")
        self.store = VisibilityStore(os.path.join(self.dir, "v.db"), retention_days=1,
                                     max_events=1000)

    def tearDown(self):
        self.store.close()

    def test_security_event_mapping_unlock_and_logon(self):
        col = UserActivityCollector(self.store, threading.Event(),
                                    enable_audit_policy=False, log=lambda _m: None)
        unlock = col._event({
            "event_id": 4801, "record_id": 10, "ts": time.time(),
            "data": {"TargetUserName": "budi", "TargetLogonId": "0x1234"},
        })
        self.assertEqual(unlock["event_type"], "user.unlock")
        self.assertEqual(unlock["user"], "budi")
        type7 = col._event({
            "event_id": 4624, "record_id": 11, "ts": time.time(),
            "data": {"TargetUserName": "budi", "LogonType": "7",
                     "TargetLogonId": "0x1234"},
        })
        self.assertEqual(type7["event_type"], "user.unlock")
        type3 = col._event({
            "event_id": 4624, "record_id": 12, "ts": time.time(),
            "data": {"TargetUserName": "budi", "LogonType": "3"},
        })
        self.assertEqual(type3["event_type"], "user.network_logon")

    def test_presence_key_is_stable(self):
        rec = {"hwnd": 42, "pid": 7, "title": "report.docx - Word"}
        self.assertEqual(UserPresenceCollector._key(rec), (42, 7, "report.docx - Word"))
        changed = dict(rec, title="report.docx* - Word")
        self.assertNotEqual(UserPresenceCollector._key(rec), UserPresenceCollector._key(changed))

    def test_visibility_defaults_include_activity(self):
        cfg = VisibilityConfig({"agent_state_dir": self.dir}, os.path.join(self.dir, "dlp_config.json"))
        self.assertIn("activity", cfg.collectors)
        self.assertEqual(cfg.user_activity_poll_seconds, 2)
        self.assertEqual(cfg.user_idle_seconds, 60)
        self.assertTrue(cfg.user_enable_audit_policy)
