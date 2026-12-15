#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Port of Test-DlpPrecision.ps1 to unittest (positive/negative pairs)."""
from __future__ import annotations

import base64
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from dlp_agent import ContentInspector, load_config


class PrecisionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cfg = load_config(os.path.join(ROOT, "dlp_config.json"))
        cfg["nik_require_context"] = True
        cfg["npwp_require_context"] = True
        cfg["card_require_context"] = True
        cls.insp = ContentInspector(cfg)

    def check(self, text, expected, source=""):
        found = set(self.insp.inspect_rich(text, source=source)["validators"])
        self.assertEqual(found, set(expected))

    def test_nik_context(self):
        self.check("KTP NIK 3273010101900002", ["nik"])

    def test_nik_no_context(self):
        self.check("3273010101900002", [])

    def test_nik_card_collision(self):
        self.check("3201010101900001", [])

    def test_npwp_context(self):
        self.check("NPWP 09.123.456.7-901.000", ["npwp"])

    def test_npwp_no_context(self):
        self.check("09.123.456.7-901.000", [])

    def test_card_context(self):
        self.check("kartu kredit 4532015112830366", ["kartu_kredit"])

    def test_card_no_context(self):
        self.check("4532015112830366", [])

    def test_card_source_context(self):
        self.check("4532015112830366", ["kartu_kredit"],
                   "Laporan_Checkout.xlsx")

    def test_test_card_rejected(self):
        self.check("kartu kredit 4111111111111111", [])

    def test_email_and_banner_are_not_verdicts(self):
        self.check("email user@example.com", [])
        self.check("RAHASIA", [])

    def test_jwt(self):
        head = base64.urlsafe_b64encode(
            b'{"alg":"HS256","typ":"JWT"}').rstrip(b"=").decode()
        payload = base64.urlsafe_b64encode(
            b'{"sub":"123","exp":1999999999}').rstrip(b"=").decode()
        self.check("Bearer " + head + "." + payload + ".sig", ["jwt"])
        self.check("eyJhbGciOiJIUzI1NiJ9.eyJmb28iOiJiYXIifQ.sig", [])

    def test_private_key(self):
        self.check("-----BEGIN PRIVATE KEY-----", [])
        self.check("-----BEGIN PRIVATE KEY-----\n" + "A" * 64 +
                   "\n-----END PRIVATE KEY-----", ["private_key"])

    def test_password(self):
        self.check("password = changeme", [])
        self.check("password = Str0ng!Passw0rd", ["password"])


if __name__ == "__main__":
    unittest.main()
