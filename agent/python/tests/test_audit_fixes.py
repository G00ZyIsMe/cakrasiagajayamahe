#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Audit-fix regression tests: dedup channels, incident-on-block, encrypt."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import dlp_agent
from cakra_scoring import ScoringEngine
from dlp_document import sniff_extension


class _DedupDummy:
    config = {"dedup_content_only": True, "dedup_hours": 6}


class DedupTests(unittest.TestCase):
    def test_same_content_different_channel_not_deduped(self):
        key_usb = dlp_agent.DLPAgent._dedup_key(
            _DedupDummy(), "usb", "/x/a.docx", ["nik"], content="NIK 3201011505900001")
        key_web = dlp_agent.DLPAgent._dedup_key(
            _DedupDummy(), "upload_web", "/y/b.docx", ["nik"],
            content="NIK 3201011505900001")
        self.assertNotEqual(key_usb, key_web)

    def test_same_content_same_channel_deduped(self):
        first = dlp_agent.DLPAgent._dedup_key(
            _DedupDummy(), "usb", "/x/a.docx", ["nik"], content="NIK 3201011505900001")
        second = dlp_agent.DLPAgent._dedup_key(
            _DedupDummy(), "usb", "/y/b.docx", ["nik"],
            content="NIK 3201011505900001")
        self.assertEqual(first, second)


class MarkIncidentTests(unittest.TestCase):
    def test_block_forces_incident_below_threshold(self):
        engine = ScoringEngine({"scoring": {}})
        result = {"incident": False, "incident_id": "", "score": 54}
        out = engine.mark_incident(result)
        self.assertTrue(out["incident"])
        self.assertTrue(out["incident_id"].startswith("INC-"))

    def test_existing_incident_id_preserved(self):
        engine = ScoringEngine({"scoring": {}})
        out = engine.mark_incident(
            {"incident": True, "incident_id": "INC-X", "score": 90})
        self.assertEqual(out["incident_id"], "INC-X")


class EncryptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra-enc-")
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

    def _sample(self):
        path = os.path.join(self.tmp, "secret.txt")
        with open(path, "wb") as fh:
            fh.write(b"NIK 3201011505900001")
        return path

    def test_encrypt_removes_plaintext_and_decrypts(self):
        path = self._sample()
        detail = self.handler.execute("encrypt", "u", path, "Rahasia", ["nik"],
                                      "usb", "r", keep_source=False)
        self.assertFalse(os.path.exists(path))
        enc = os.path.join(self.tmp, "encrypted", "secret.txt.enc")
        self.assertTrue(os.path.exists(enc))
        with open(enc, "rb") as fh:
            self.assertEqual(self.handler._fernet.decrypt(fh.read()),
                             b"NIK 3201011505900001")
        self.assertIn("plaintext", detail.lower())

    def test_encrypt_simulation_keeps_source(self):
        path = self._sample()
        self.handler.execute("encrypt", "u", path, "Rahasia", ["nik"],
                             "usb", "r", keep_source=True)
        self.assertTrue(os.path.exists(path))


class SniffAndPatternTests(unittest.TestCase):
    def setUp(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "dlp_config.json"), encoding="utf-8") as fh:
            self.cfg = json.load(fh)
        self.inspector = dlp_agent.ContentInspector(self.cfg)
        self.tmp = tempfile.mkdtemp(prefix="cakra-sniff-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_renamed_docx_detected_by_magic(self):
        path = os.path.join(self.tmp, "data.bin")
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("word/document.xml",
                        "<w:document xmlns:w='http://schemas.openxmlformats.org/"
                        "wordprocessingml/2006/main'><w:body><w:p><w:r><w:t>"
                        "NIK 3201011505900001</w:t></w:r></w:p></w:body></w:document>")
        self.assertEqual(sniff_extension(path), ".docx")
        text = self.inspector.extract_text(path)
        self.assertIsNotNone(text)
        self.assertIn("3201011505900001", text)

    def test_npwp_undotted_15_digit(self):
        found = self.inspector.inspect_rich("NPWP 123456789012345")
        self.assertIn("npwp", found["validators"])

    def test_npwp_context_with_16_digit_nik(self):
        found = self.inspector.inspect_rich("NPWP 3201011505900001")
        self.assertIn("nik", found["validators"])


class CsvTests(unittest.TestCase):
    def test_formula_cells_are_escaped(self):
        tmp = tempfile.mkdtemp(prefix="cakra-csv-")
        try:
            conn = dlp_agent.init_db(os.path.join(tmp, "a.db"))
            dlp_agent.write_log(conn, "=cmd|' /C calc'!A0", "x", "Rahasia",
                               ["nik"], "usb", "block", "@evil")
            path = dlp_agent.Reporter(conn, tmp).export_csv()
            with open(path, encoding="utf-8") as fh:
                body = fh.read()
            self.assertIn("'=cmd", body)
            self.assertIn("'@evil", body)
            conn.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class WalTests(unittest.TestCase):
    def test_activity_db_uses_wal(self):
        tmp = tempfile.mkdtemp(prefix="cakra-wal-")
        try:
            conn = dlp_agent.init_db(os.path.join(tmp, "a.db"))
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            self.assertEqual(mode.lower(), "wal")
            conn.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()


class IntegrityGateTests(unittest.TestCase):
    def test_gate_blocks_tampered_agent(self):
        import cakra_integrity
        tmp = tempfile.mkdtemp(prefix="cakra-gate-")
        old_file = dlp_agent.__file__
        try:
            cfg_path = os.path.join(tmp, "cfg.json")
            with open(cfg_path, "w", encoding="utf-8") as fh:
                json.dump({"integrity_enforce": True}, fh)
            target = os.path.join(tmp, "dlp_agent.py")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write("x = 1\n")
            manifest = cakra_integrity.build_manifest(tmp)
            cakra_integrity.write_manifest(os.path.join(tmp, "integrity.json"),
                                           manifest)
            dlp_agent.__file__ = target
            self.assertIsNone(dlp_agent._integrity_gate(cfg_path))
            with open(target, "a", encoding="utf-8") as fh:
                fh.write("y = 2\n")
            self.assertEqual(dlp_agent._integrity_gate(cfg_path), 3)
        finally:
            dlp_agent.__file__ = old_file
            shutil.rmtree(tmp, ignore_errors=True)
