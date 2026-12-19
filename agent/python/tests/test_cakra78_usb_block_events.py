#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAKRA-78: a USB blocked by the panel becomes a DLP event.

(1) USB storage connected while the panel blocks it -> one event per device.
(2) Writes denied by Windows (Removable Storage audit, Security 4656/4663
    Audit Failure) -> one event per file, deduped, with a bookmark.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import usb_block_events as ube  # noqa: E402
from cakra_shipper import CakraShipper  # noqa: E402

NS = "http://schemas.microsoft.com/win/2004/08/events/event"
FAIL_KW = "0x8010000000000000"
OK_KW = "0x8020000000000000"


def ev_xml(rid, eid=4656, task=12802, kw=FAIL_KW, obj=r"\Device\HarddiskVolume7\gaji.xlsx",
           proc=r"C:\Windows\explorer.exe", user="rangga", mask="0x6"):
    """One event as `wevtutil qe Security /f:xml` prints it."""
    return (
        "<Event xmlns='%s'><System><Provider Name='Microsoft-Windows-Security-Auditing' "
        "Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>%d</EventID>"
        "<Version>1</Version><Level>0</Level><Task>%d</Task><Opcode>0</Opcode>"
        "<Keywords>%s</Keywords><TimeCreated SystemTime='2026-12-19T03:15:42.1234567Z'/>"
        "<EventRecordID>%d</EventRecordID><Correlation/><Execution ProcessID='4' "
        "ThreadID='88'/><Channel>Security</Channel><Computer>LAPTOP-VCI872R0</Computer>"
        "<Security/></System><EventData>"
        "<Data Name='SubjectUserSid'>S-1-5-21-1-2-3-1001</Data>"
        "<Data Name='SubjectUserName'>%s</Data>"
        "<Data Name='SubjectDomainName'>LAPTOP-VCI872R0</Data>"
        "<Data Name='SubjectLogonId'>0x3e7</Data>"
        "<Data Name='ObjectServer'>Security</Data><Data Name='ObjectType'>File</Data>"
        "<Data Name='ObjectName'>%s</Data><Data Name='HandleId'>0x0</Data>"
        "<Data Name='AccessList'>%%%%4417 %%%%4418</Data>"
        "<Data Name='AccessMask'>%s</Data>"
        "<Data Name='ProcessId'>0x1a2c</Data><Data Name='ProcessName'>%s</Data>"
        "</EventData></Event>" % (NS, eid, task, kw, rid, user, obj, mask, proc))


class FakeShipper:
    """CakraShipper.build_event without the queue/network parts."""
    build_event = CakraShipper.build_event

    def __init__(self):
        self.host, self.user = "LAPTOP-VCI872R0", "SYSTEM"
        self.agent_tag, self.agent_version = "cakra-dlp-py", "test"
        self.queued, self.flushed = [], 0

    def enqueue(self, ev):
        self.queued.append(ev)

    def flush(self, *a, **k):
        self.flushed += 1
        return True


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


class ParseTests(unittest.TestCase):
    def test_failure_4656_and_4663_parsed_rest_ignored(self):
        xml = "".join([
            ev_xml(10),
            ev_xml(11, eid=4663),
            ev_xml(12, kw=OK_KW),             # success: not a block
            ev_xml(13, task=12800),           # File System auditing, not removable
            ev_xml(14, eid=4624),
        ])
        got = ube.parse_events(xml)
        self.assertEqual([g["record_id"] for g in got], [10, 11])
        self.assertEqual(got[0]["data"]["ObjectName"], r"\Device\HarddiskVolume7\gaji.xlsx")
        self.assertEqual(got[0]["data"]["ProcessName"], r"C:\Windows\explorer.exe")
        self.assertGreater(got[0]["ts"], 1_700_000_000)

    def test_garbage_and_empty(self):
        self.assertEqual(ube.parse_events(""), [])
        self.assertEqual(ube.parse_events("<Event><bad"), [])
        self.assertEqual(ube.parse_events("<?xml version='1.0'?>" + ev_xml(3))[0]["record_id"], 3)

    def test_dos_path(self):
        m = {"E:": r"\Device\HarddiskVolume7"}
        self.assertEqual(ube.to_dos_path(r"\Device\HarddiskVolume7\a\b.docx", m),
                         ("E:", r"E:\a\b.docx"))
        self.assertEqual(ube.to_dos_path(r"\Device\HarddiskVolume9\x.txt", m),
                         ("", r"\Device\HarddiskVolume9\x.txt"))
        self.assertEqual(ube.to_dos_path(r"f:\x.txt", m), ("F:", r"F:\x.txt"))


class ReporterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra78-")
        self.clock = Clock()
        self.drives = {}
        self.xml = ""
        self.queries = []
        self.runs = []
        self.audit_rc = 0
        self.logs = []

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def wevtutil(self, xpath, limit=200):
        self.queries.append(xpath)
        if isinstance(self.xml, Exception):
            raise self.xml
        return self.xml

    def auditpol(self, cmd, timeout=30):
        self.runs.append(cmd)
        return self.audit_rc, "", "" if not self.audit_rc else "Error 0x00000522 occurred"

    def rep(self, cfg=None):
        return ube.UsbBlockReporter(
            self.tmp, cfg or {}, log_fn=self.logs.append,
            drives_fn=lambda: dict(self.drives),
            details_fn=lambda root: {"dest_device_name": "KINGSTON (DataTraveler 3.0)",
                                     "dest_device_serial": "60A44C42"},
            dos_fn=lambda letter: {"E:": r"\Device\HarddiskVolume7"}.get(letter, ""),
            wevtutil_fn=self.wevtutil, run_fn=self.auditpol, is_windows=True, now_fn=self.clock)

    def test_connect_while_blocked_one_event_per_device(self):
        r = self.rep()
        self.drives = {"E:": {"label": "KINGSTON", "serial": "1A2B3C4D"}}
        recs = r.tick(True, "pol-usb-1", user_fn=lambda: "rangga")
        self.assertEqual(len(recs), 1)
        rec = recs[0]
        self.assertEqual((rec["kind"], rec["policy"], rec["drive"], rec["user"]),
                         ("usb_connect", "usb-policy:pol-usb-1", "E:", "rangga"))
        self.assertEqual(rec["dest_device_serial"], "60A44C42")
        self.clock.t += 10
        self.assertEqual(r.tick(True, "pol-usb-1"), [])          # still plugged
        self.drives = {}
        self.clock.t += 10
        self.assertEqual(r.tick(True, "pol-usb-1"), [])          # unplugged
        self.drives = {"E:": {"label": "KINGSTON", "serial": "1A2B3C4D"}}
        self.clock.t += 10
        self.assertEqual(r.tick(True, "pol-usb-1"), [])          # replug inside window
        self.drives = {}
        r.tick(True, "pol-usb-1")
        self.drives = {"E:": {"label": "KINGSTON", "serial": "1A2B3C4D"}}
        self.clock.t += 301
        self.assertEqual(len(r.tick(True, "pol-usb-1")), 1)      # window passed

    def test_restart_with_device_still_present_is_quiet(self):
        self.drives = {"E:": {"label": "KINGSTON", "serial": "1A2B3C4D"}}
        self.assertEqual(len(self.rep().tick(True, "p")), 1)
        self.clock.t += 3600
        self.assertEqual(self.rep().tick(True, "p"), [])

    def test_not_blocked_sends_nothing_and_forgets_devices(self):
        r = self.rep()
        self.drives = {"E:": {"label": "K", "serial": "1"}}
        self.xml = ev_xml(10)
        self.assertEqual(r.tick(False, "p"), [])
        self.assertEqual(self.queries, [])
        self.assertEqual(r.present, set())

    def test_denied_write_event_dedup_and_bookmark(self):
        r = self.rep()
        self.xml = ev_xml(100) + ev_xml(101) + ev_xml(
            102, obj=r"\Device\HarddiskVolume7\rahasia.docx", proc=r"C:\Windows\System32\cmd.exe")
        recs = [x for x in r.tick(True, "pol-usb-1") if x["kind"] == "write_denied"]
        self.assertEqual([x["path"] for x in recs], [r"E:\gaji.xlsx", r"E:\rahasia.docx"])
        self.assertEqual(recs[0]["user"], "rangga")
        self.assertEqual(recs[0]["process"], r"C:\Windows\explorer.exe")
        self.assertEqual(r.record_id, 102)
        self.assertIn("EventRecordID>0", self.queries[0])
        self.assertIn("Task=12802", self.queries[0])
        self.assertEqual(self.runs[0][:2], ["auditpol", "/set"])
        self.assertIn(ube.REMOVABLE_STORAGE_GUID, self.runs[0][2])
        self.clock.t += 10
        self.assertEqual(r.tick(True, "pol-usb-1"), [])           # same records: bookmark
        self.assertIn("EventRecordID>102", self.queries[-1])
        self.xml = ev_xml(103)                                    # same file again: dedup
        self.assertEqual(r.tick(True, "pol-usb-1"), [])
        self.clock.t += 400
        self.xml = ev_xml(104)
        self.assertEqual(len(r.tick(True, "pol-usb-1")), 1)
        self.assertEqual(len(self.runs), 1)                       # auditpol once per start
        # bookmark survives a restart
        self.assertEqual(self.rep().record_id, 104)

    def test_machine_account_and_reads_and_roots(self):
        r = self.rep()
        self.xml = (ev_xml(1, user="LAPTOP-VCI872R0$")
                    + ev_xml(2, obj=r"\Device\HarddiskVolume7\baca.txt", mask="0x1")
                    + ev_xml(3, obj="\\Device\\HarddiskVolume7\\"))
        recs = r.tick(True, "p", user_fn=lambda: "rangga")
        self.assertEqual([(x["path"], x["user"]) for x in recs], [(r"E:\gaji.xlsx", "rangga")])

    def test_no_admin_falls_back_to_connect_events(self):
        self.audit_rc = 1
        r = self.rep()
        self.drives = {"E:": {"label": "K", "serial": "1"}}
        self.xml = ev_xml(10)
        recs = r.tick(True, "p")
        self.assertEqual([x["kind"] for x in recs], ["usb_connect"])
        self.assertEqual(self.queries, [])
        self.assertTrue(any("tidak bisa dinyalakan" in str(m) for m in self.logs), self.logs)
        self.clock.t += 60
        r.tick(True, "p")
        self.assertEqual(len(self.runs), 1)                       # retried hourly, not per tick
        self.clock.t += 3600
        r.tick(True, "p")
        self.assertEqual(len(self.runs), 2)

    def test_audit_off_in_config_and_not_windows(self):
        r = self.rep({"usb_block_events": {"audit": False}})
        self.xml = ev_xml(10)
        self.assertEqual(r.tick(True, "p"), [])
        self.assertEqual((self.runs, self.queries), ([], []))
        r2 = ube.UsbBlockReporter(self.tmp, {}, log_fn=self.logs.append,
                                  drives_fn=dict, wevtutil_fn=self.wevtutil,
                                  run_fn=self.auditpol, is_windows=False)
        self.assertEqual(r2.tick(True, "p"), [])
        self.assertEqual(r2.audit_state, "off")
        self.assertEqual(ube.UsbBlockReporter(self.tmp, {"usb_block_events": {"enabled": False}},
                                              drives_fn=lambda: {"E:": {}}).tick(True, "p"), [])

    def test_wevtutil_error_never_raises_and_backs_off(self):
        r = self.rep()
        self.xml = RuntimeError("Access is denied.")
        self.assertEqual(r.tick(True, "p"), [])
        self.clock.t += 60
        r.tick(True, "p")
        self.assertEqual(len(self.queries), 1)
        self.clock.t += 600
        self.xml = ev_xml(5)
        self.assertEqual(len(r.tick(True, "p")), 1)

    def test_broken_helpers_do_not_crash(self):
        def boom(*a, **k):
            raise OSError("x")
        r = ube.UsbBlockReporter(self.tmp, {}, log_fn=self.logs.append, drives_fn=boom,
                                 details_fn=boom, dos_fn=boom, wevtutil_fn=lambda *a: ev_xml(1),
                                 run_fn=lambda *a, **k: (0, "", ""), is_windows=True,
                                 now_fn=self.clock)
        recs = r.tick(True, "p")
        self.assertEqual([x["path"] for x in recs], [r"\Device\HarddiskVolume7\gaji.xlsx"])


class EventShapeTests(unittest.TestCase):
    def test_to_event(self):
        sh = FakeShipper()
        dev = {"kind": "usb_connect", "ts": 1_800_000_000, "policy": "usb-policy:pol-usb-1",
               "drive": "E:", "destination": "E:\\", "path": "", "user": "rangga",
               "process": "", "dest_device_name": "KINGSTON", "dest_device_serial": "60A4",
               "key": "dev:60A4:1"}
        ev = ube.to_event(sh, dev)
        self.assertEqual((ev["action"], ev["destination_type"], ev["policy"], ev["user"]),
                         ("block", "removable", "usb-policy:pol-usb-1", "rangga"))
        self.assertEqual((ev["dest_device_name"], ev["dest_device_serial"], ev["direction"]),
                         ("KINGSTON", "60A4", "out"))
        self.assertTrue(re.fullmatch(r"[0-9a-f]{64}", ev["event_id"]))
        self.assertEqual(ev["reason_codes"], ["USB_POLICY_BLOCK"])
        self.assertIs(ev["audit"], False)
        self.assertEqual(ev["severity"], "high")
        self.assertEqual(ev["ts"], 1_800_000_000)
        wr = dict(dev, kind="write_denied", path=r"E:\gaji.xlsx",
                  process=r"C:\Windows\explorer.exe", key="rec:5:e:\\gaji.xlsx")
        ev2 = ube.to_event(sh, wr)
        self.assertEqual((ev2["path"], ev2["origin_app"], ev2["reason_codes"]),
                         (r"E:\gaji.xlsx", "explorer.exe", ["USB_WRITE_DENIED"]))
        self.assertNotEqual(ev["event_id"], ev2["event_id"])
        json.dumps(ev2)


class AgentWiringTests(unittest.TestCase):
    """dlp_agent._usb_policy_tick -> UsbBlockReporter -> shipper queue."""

    def setUp(self):
        import dlp_agent
        self.tmp = tempfile.mkdtemp(prefix="cakra78-agent-")
        with open(os.path.join(ROOT, "dlp_config.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)
        cfg["chain"]["enabled"] = False
        cfg["agent_state_dir"] = os.path.join(self.tmp, "state")
        for k, v in (("log_db_path", "a.db"), ("quarantine_dir", "q"),
                     ("encrypted_dir", "enc"), ("report_dir", "rep")):
            cfg["actions_config"][k] = os.path.join(self.tmp, v)
        cfg["panel_url"] = "https://panel.test"
        cfg["dlp_token"] = "dlp_x"
        path = os.path.join(self.tmp, "cfg.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)
        self.agent = dlp_agent.DLPAgent(path)

    def tearDown(self):
        try:
            self.agent.close()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_tick_ships_block_event(self):
        a = self.agent
        self.assertIsNotNone(a.usb_block)

        class Pol:
            class enforcer:
                state = "blocked"

            def decision(self):
                return "block_write"

            def decision_policy_id(self):
                return "pol-usb-1"

        a.usb_policy = Pol()
        a._apply_usb_policy_set = lambda changed=False: ("blocked", "")
        a.usb_block.drives_fn = lambda: {"E:": {"label": "KINGSTON", "serial": "1"}}
        a.usb_block.details_fn = lambda root: {"dest_device_name": "KINGSTON",
                                               "dest_device_serial": "SN1"}
        a.usb_block.is_windows = False
        sh = FakeShipper()
        a.shipper = sh
        a._usb_policy_tick()
        self.assertEqual(len(sh.queued), 1)
        self.assertEqual(sh.flushed, 1)
        ev = sh.queued[0]
        self.assertEqual((ev["action"], ev["policy"], ev["dest_device_serial"]),
                         ("block", "usb-policy:pol-usb-1", "SN1"))
        a._usb_policy_tick()
        self.assertEqual(len(sh.queued), 1)
        # helper that blows up: logged, no exception
        a.usb_block.tick = lambda *x, **k: (_ for _ in ()).throw(RuntimeError("boom"))
        self.assertEqual(a._usb_block_tick(), 0)


if __name__ == "__main__":
    unittest.main()
