#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Integrity baseline tests."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cakra_integrity import build_manifest, write_manifest, verify_manifest


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cakra-integrity-")
        for name, data in (("a.py", b"alpha"), ("b.py", b"beta")):
            with open(os.path.join(self.tmp, name), "wb") as fh:
                fh.write(data)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_roundtrip_ok(self):
        manifest = build_manifest(self.tmp, ["a.py", "b.py"])
        path = os.path.join(self.tmp, "integrity.json")
        write_manifest(path, manifest)
        ok, issues = verify_manifest(self.tmp, path)
        self.assertTrue(ok)
        self.assertEqual(issues, [])

    def test_hash_mismatch(self):
        manifest = build_manifest(self.tmp, ["a.py", "b.py"])
        path = os.path.join(self.tmp, "integrity.json")
        write_manifest(path, manifest)
        with open(os.path.join(self.tmp, "b.py"), "wb") as fh:
            fh.write(b"changed")
        ok, issues = verify_manifest(self.tmp, path)
        self.assertFalse(ok)
        self.assertEqual(issues[0]["file"], "b.py")
        self.assertEqual(issues[0]["error"], "hash_mismatch")

    def test_missing_file(self):
        manifest = build_manifest(self.tmp, ["a.py", "b.py"])
        path = os.path.join(self.tmp, "integrity.json")
        write_manifest(path, manifest)
        os.remove(os.path.join(self.tmp, "a.py"))
        ok, issues = verify_manifest(self.tmp, path)
        self.assertFalse(ok)
        self.assertEqual(issues[0]["error"], "missing")

    def test_missing_manifest(self):
        ok, issues = verify_manifest(self.tmp)
        self.assertFalse(ok)
        self.assertEqual(issues[0]["error"], "missing_or_invalid")


if __name__ == "__main__":
    unittest.main()
