#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAKRA-67: WhatsApp Desktop / Zoom: clipboard before paste, files opened or sent."""
from __future__ import annotations

import os
import sys
import time
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

import agent_policy
import chat_guard
import dlp_agent
import user_notice
from test_cakra81_encrypt_prevent import Base, DOC_XML, NIK_TEXT, Panel, base_policy

WA_DIR = "WA-transfers"


class FakeClip:
    """Clipboard with a sequence number, text and copied files (CF_HDROP)."""

    def __init__(self, text="", files=None):
        self.text, self.files, self.seq, self.cleared = text, list(files or []), 1, 0

    def set(self, text="", files=None):
        self.text, self.files = text, list(files or [])
        self.seq += 1

    def sequence(self):
        return self.seq

    def get_text(self):
        return self.text

    def get_files(self):
        return list(self.files)

    def candidates(self):
        return []

    def clear(self):
        self.cleared += 1
        self.set("")
        return True


class ChatBase(Base):
    def setUp(self):
        super().setUp()
        self.fg = (1234, "WhatsApp.Root.exe")
        self.procs = []
        self.opened = {}
        self.wa = os.path.join(self.tmp, WA_DIR)
        os.makedirs(self.wa)

    def chat_agent(self, action="block", mode="prevent", text="Data pelanggan " + NIK_TEXT,
                   files=None, lookback=3600):
        a = self.agent()
        self.apply_policy(a, chat_apps={"action": action,
                                        "processes": ["WhatsApp.exe", "WhatsApp.Root.exe",
                                                      "Zoom.exe"]})
        a.config["mode"] = mode
        a.config["file_extensions_to_scan"] = [".txt", ".docx"]
        self.clip = FakeClip(text, files)
        a.vectors["clipboard"] = self.clip
        sc = chat_guard.ChatAppScanner(
            clipboard=self.clip, exts=[".txt", ".docx"], cfg=a.config.get("chat_apps"),
            files_interval=0, lookback_seconds=lookback,
            cache_folders={"WhatsApp Desktop": [self.wa]},
            foreground=lambda: self.fg, processes=lambda: list(self.procs))
        sc._open_files = lambda pid: list(self.opened.get(pid, []))
        a.vectors["chatapp"] = sc
        self.a = a
        return a

    def run_chat(self, apply_prevent=True):
        return self.a.run_endpoint(ship=True, vectors=["chatapp"], apply_prevent=apply_prevent)

    def docx(self, folder, name="gaji.docx", text=NIK_TEXT):
        path = os.path.join(folder, name)
        with zipfile.ZipFile(path, "w") as zf:
            # fixed zip timestamp: same content -> same sha256 (dedup test was flaky)
            zf.writestr(zipfile.ZipInfo("word/document.xml", (2026, 1, 1, 0, 0, 0)),
                        DOC_XML.replace(NIK_TEXT, text))
        return path

    def events(self):
        return self.a.shipper.events


class ClipboardToChatTests(ChatBase):
    def test_paste_into_whatsapp_is_blocked_with_popup_and_event(self):
        self.chat_agent()
        s = self.run_chat()
        self.assertEqual(s["hits"], 1)
        self.assertEqual(self.clip.cleared, 1)
        ev = self.events()[0]
        self.assertEqual((ev["action"], ev["dest_type"]), ("block", "chatapp"))
        self.assertEqual(len(self.notices), 1)
        self.assertIn("WhatsApp Desktop", self.notices[0])
        self.assertIn("Tempel", self.notices[0])
        self.assertNotIn("3201011505900001", self.notices[0])

    def test_zoom_in_foreground_is_named_zoom(self):
        self.chat_agent()
        self.fg = (77, "Zoom.exe")
        self.run_chat()
        self.assertEqual(self.clip.cleared, 1)
        self.assertIn("Zoom", self.notices[0])

    def test_other_app_in_foreground_leaves_clipboard_alone(self):
        self.chat_agent()
        self.fg = (5, "WINWORD.EXE")
        self.assertFalse(self.a.vectors["chatapp"].clipboard_due())
        s = self.run_chat()
        self.assertEqual((s["hits"], self.clip.cleared), (0, 0))

    def test_report_policy_reports_and_keeps_clipboard(self):
        self.chat_agent(action="report")
        self.run_chat()
        self.assertEqual(self.clip.cleared, 0)
        self.assertEqual(self.events()[0]["action"], "report")
        self.assertEqual(self.events()[0]["dest_type"], "chatapp")
        self.assertEqual(self.notices, [])

    def test_detect_mode_never_blocks(self):
        self.chat_agent(mode="detect")
        self.run_chat()
        self.assertEqual(self.clip.cleared, 0)
        self.assertEqual(self.events()[0]["action"], "report")

    def test_without_enable_prevent_nothing_is_cleared(self):
        self.chat_agent()
        self.run_chat(apply_prevent=False)
        self.assertEqual(self.clip.cleared, 0)

    def test_local_policy_logs_but_does_not_ship(self):
        self.chat_agent(action="local")
        s = self.run_chat()
        self.assertEqual(s["hits"], 1)
        self.assertEqual(self.events(), [])

    def test_off_policy_disables_the_vector(self):
        self.chat_agent(action="off")
        self.assertNotIn("chatapp", self.a.enabled_vectors())
        self.assertEqual(self.a.vectors["chatapp"].candidates(), [])

    def test_same_clipboard_is_checked_once(self):
        self.chat_agent(action="report", text="rapat jam 10")
        sc = self.a.vectors["chatapp"]
        sc.files_interval = 3600
        sc._last_files = time.time()
        self.assertTrue(sc.pending())
        self.run_chat()
        self.assertFalse(sc.pending())
        self.clip.set("rapat jam 11")
        self.assertTrue(sc.pending())

    def test_clean_text_is_left_alone(self):
        self.chat_agent(text="rapat jam 10 di ruang biru")
        s = self.run_chat()
        self.assertEqual((s["hits"], self.clip.cleared), (0, 0))

    def test_copied_sensitive_file_is_cleared_before_paste(self):
        src = os.path.join(self.tmp, "src")
        os.makedirs(src)
        path = self.docx(src)
        self.chat_agent(text="", files=[path])
        self.run_chat()
        self.assertEqual(self.clip.cleared, 1)
        self.assertTrue(os.path.exists(path))   # the user's own file is untouched
        self.assertEqual(self.events()[0]["action"], "block")

    def test_same_data_pasted_again_is_cleared_again(self):
        self.chat_agent()
        self.run_chat()
        self.clip.set("Data pelanggan " + NIK_TEXT)
        user_notice._last.clear()
        self.run_chat()
        self.assertEqual(self.clip.cleared, 2)
        self.assertEqual(len(self.events()), 1)   # reported once (dedup)


class ChatFileTests(ChatBase):
    def test_sensitive_file_in_send_folder_is_reported(self):
        self.chat_agent(action="report", text="")
        path = self.docx(self.wa)
        self.run_chat()
        ev = self.events()[0]
        self.assertEqual((ev["action"], ev["dest_type"], ev["path"]), ("report", "chatapp", path))
        self.assertTrue(os.path.exists(path))

    def test_block_moves_send_folder_copy_to_quarantine(self):
        self.chat_agent(text="")
        path = self.docx(self.wa)
        self.run_chat()
        self.assertFalse(os.path.exists(path))
        self.assertEqual(len(os.listdir(self.a.config["actions_config"]["quarantine_dir"])), 1)
        self.assertEqual(self.events()[0]["action"], "block")
        self.assertIn("karantina", self.notices[0])

    def test_same_file_sent_again_is_quarantined_again(self):
        self.chat_agent(text="")
        self.docx(self.wa)
        self.run_chat()
        user_notice._last.clear()
        path = self.docx(self.wa, name="gaji (1).docx")
        self.run_chat()
        self.assertFalse(os.path.exists(path))
        self.assertEqual(len(os.listdir(self.a.config["actions_config"]["quarantine_dir"])), 2)
        self.assertEqual(len(self.events()), 1)   # reported once (dedup)

    def test_old_files_in_send_folder_are_not_reported_on_start(self):
        path = self.docx(self.wa)
        old = time.time() - 7200
        os.utime(path, (old, old))
        self.chat_agent(action="report", text="", lookback=3600)
        self.run_chat()
        self.assertEqual(self.events(), [])

    def test_file_seen_once_is_not_inspected_again(self):
        self.chat_agent(action="report", text="")
        self.docx(self.wa)
        sc = self.a.vectors["chatapp"]
        self.assertEqual(len(sc.file_candidates(force=True)), 1)
        self.assertEqual(sc.file_candidates(force=True), [])

    def test_clean_file_is_not_reported(self):
        self.chat_agent(action="report", text="")
        self.docx(self.wa, name="menu.docx", text="menu makan siang")
        self.run_chat()
        self.assertEqual(self.events(), [])

    def test_file_opened_by_zoom_is_reported_and_never_moved(self):
        self.chat_agent(text="")   # policy block
        docs = os.path.join(self.tmp, "Documents")
        os.makedirs(docs)
        path = self.docx(docs, name="data-nasabah.docx")
        old = time.time() - 86400 * 30   # an old file the user attaches today
        os.utime(path, (old, old))
        self.procs = [(77, "Zoom.exe")]
        self.opened = {77: [path, os.path.join(docs, "zoom.log")]}
        self.run_chat()
        self.assertTrue(os.path.exists(path))
        ev = self.events()[0]
        self.assertEqual((ev["action"], ev["dest_type"]), ("report", "chatapp"))
        self.assertEqual(len(self.notices), 1)
        self.assertIn("Zoom", self.notices[0])
        self.assertIn("Peringatan", self.notices[0])

    def test_unknown_process_files_are_ignored(self):
        self.chat_agent(action="report", text="")
        sc = self.a.vectors["chatapp"]
        self.assertEqual(sc.app_of("notepad.exe"), "")
        self.assertEqual(sc.app_of("WHATSAPP.EXE"), "WhatsApp Desktop")


class PolicyTests(unittest.TestCase):
    def test_normalize_defaults_and_custom_processes(self):
        n = chat_guard.normalize(None)
        self.assertEqual(n["action"], "report")
        self.assertIn("zoom.exe", n["apps"])
        n = chat_guard.normalize({"action": "nonsense", "processes": ["Telegram.exe", "Foo"]})
        self.assertEqual(n["action"], "report")
        self.assertEqual(n["apps"], {"telegram.exe": "Telegram", "foo.exe": "Foo"})

    def test_check_policy_accepts_and_rejects(self):
        pol = base_policy(chat_apps={"action": "block", "processes": ["WhatsApp.exe"]})
        agent_policy.check_policy(pol)
        agent_policy.check_policy(base_policy())   # an older panel without chat_apps
        for bad in ({"action": "kill"}, {"action": "block", "processes": ["a.dll"]},
                    {"action": "block", "processes": "Zoom.exe"},
                    {"action": "block", "extra": 1},
                    {"action": "report", "processes": ["..\\x.exe"]}):
            with self.assertRaises(agent_policy.PolicyRejected, msg=bad):
                agent_policy.check_policy(base_policy(chat_apps=bad))

    def test_chatapp_never_enters_the_old_destination_lists(self):
        # agents up to 2.9.0 refuse a policy whose lists name an unknown destination
        self.assertNotIn("chatapp", agent_policy.BLOCKABLE)
        self.assertNotIn("chatapp", agent_policy.CHANNELS)

    def test_apply_to_config_copies_chat_apps(self):
        pol = base_policy(chat_apps={"action": "block", "processes": ["Zoom.exe"]})
        out = agent_policy.apply_to_config({}, {}, pol)
        self.assertEqual(out["chat_apps"]["action"], "block")
        out = agent_policy.apply_to_config({}, {"chat_apps": {"action": "off"}}, base_policy())
        self.assertEqual(out["chat_apps"]["action"], "off")   # local value kept

    def test_signed_policy_with_chat_apps_is_accepted(self):
        import tempfile
        import shutil
        d = tempfile.mkdtemp()
        try:
            store = agent_policy.PolicyStore(os.path.join(d, "state"), {}, log_fn=lambda *a: None)
            panel = Panel()
            ok = store.offer(panel.offer(3, base_policy(
                chat_apps={"action": "block", "processes": ["WhatsApp.Root.exe"]})))
            self.assertTrue(ok, store.error)
            self.assertEqual(store.policy["chat_apps"]["action"], "block")
        finally:
            shutil.rmtree(d, ignore_errors=True)


class WatchLoopTests(unittest.TestCase):
    def test_chat_watch_runs_pipeline_only_when_pending(self):
        calls = []
        sc = type("S", (), {})()
        state = {"n": 0}

        def pending():
            state["n"] += 1
            return state["n"] == 2
        sc.pending = pending
        agent = type("A", (), {})()
        agent.vectors = {"chatapp": sc}
        agent.enabled_vectors = lambda: ["chatapp"]
        agent.run_endpoint = lambda **kw: calls.append(kw) or {"hits": 0}
        args = type("Args", (), {"no_ship": False, "prevent": True})()
        t = {"now": 0.0}

        def sleep(s):
            t["now"] += s
        dlp_agent._chat_watch(agent, args, 1.0, step=0.25, sleep=sleep, clock=lambda: t["now"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["vectors"], ["chatapp"])
        self.assertGreaterEqual(state["n"], 4)

    def test_notice_texts(self):
        txt = user_notice.message("chatapp_clipboard", what="NIK", dest="Zoom")
        self.assertIn("Zoom", txt)
        self.assertIn("aplikasi chat", user_notice.message("chatapp_open", name="a.docx"))


if __name__ == "__main__":
    unittest.main()
