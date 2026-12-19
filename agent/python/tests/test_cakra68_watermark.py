#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAKRA-68: on-screen watermark, agent side (rules, text, layout, policy on/off).

The Win32 overlay itself only runs on Windows (Test-DlpWatermark.ps1); here the
pure parts and the policy path are tested, plus the overlay's state logic."""
from __future__ import annotations

import base64
import json
import math
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import agent_policy  # noqa: E402
import cakra_watermark as wmk  # noqa: E402

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

WM = {"enabled": True, "scope": "all", "units": [], "hosts": [],
      "template": "{nama} · {pc} · {tanggal} {jam}", "opacity": 15, "font_size": 16,
      "angle": 30, "density": 3, "targets": [], "unit_names": {}}
WHO = {"user": "budi", "display": "Budi Santoso", "domain": "KANTOR"}


class RuleTests(unittest.TestCase):
    def test_check_policy_accepts_and_refuses(self):
        wmk.check_policy(dict(WM))
        for key, bad in (("enabled", "ya"), ("scope", "lantai"), ("opacity", 100),
                         ("opacity", True), ("font_size", 5), ("angle", 180),
                         ("density", 9), ("template", "{nama} {nik}"), ("template", "ab"),
                         ("template", "{nama}\n"), ("targets", "PC-01"),
                         ("targets", [1]), ("unit_names", ["x"])):
            with self.assertRaises(wmk.WatermarkInvalid, msg=(key, bad)):
                wmk.check_policy({**WM, key: bad})
        with self.assertRaises(wmk.WatermarkInvalid):
            wmk.check_policy("on")

    def test_agent_policy_rejects_a_bad_watermark(self):
        pol = _policy({**WM, "opacity": 0})
        with self.assertRaises(agent_policy.PolicyRejected):
            agent_policy.check_policy(pol)
        agent_policy.check_policy(_policy(dict(WM)))
        agent_policy.check_policy(_policy(None))      # no key: older panel

    def test_applies_by_scope(self):
        self.assertTrue(wmk.applies(WM, "ANY"))
        self.assertFalse(wmk.applies({**WM, "enabled": False}, "ANY"))
        self.assertFalse(wmk.applies(None, "ANY"))
        hosts = {**WM, "scope": "hosts", "targets": ["PC-01"]}
        self.assertTrue(wmk.applies(hosts, "pc-01.corp.local"))
        self.assertFalse(wmk.applies(hosts, "PC-02"))
        units = {**WM, "scope": "units", "targets": []}
        self.assertFalse(wmk.applies(units, "PC-01"))

    def test_canon_matches_server_rule(self):
        self.assertEqual(wmk.canon("  pc-01.corp.local "), "PC-01")
        self.assertEqual(wmk.canon("ws 9!"), "WS9")


class TextTests(unittest.TestCase):
    def test_context_formats(self):
        t = time.mktime((2026, 12, 19, 8, 5, 0, 0, 0, -1))
        ctx = wmk.context("PC-01", "budi", "Budi Santoso", "KANTOR", "Keuangan", now=t)
        self.assertEqual((ctx["tanggal"], ctx["jam"]), ("19-12-2026", "08:05"))
        self.assertEqual(ctx["nama"], "Budi Santoso")
        self.assertEqual(wmk.context("PC", "budi", "", now=t)["nama"], "budi")  # local account

    def test_render(self):
        ctx = wmk.context("PC-01", "budi", "Budi Santoso", "KANTOR", "")
        self.assertEqual(wmk.render("{nama} · {unit} · {pc}", ctx), "Budi Santoso · PC-01")
        self.assertEqual(wmk.render("{unit} | {user}", ctx), "budi")
        self.assertEqual(wmk.render("{user}\x07   {domain}", ctx), "budi KANTOR")
        self.assertEqual(len(wmk.render("{nama} " + "x" * 300, ctx)), 160)

    def test_plan_on_off_and_unit_name(self):
        wm = {**WM, "template": "{nama} {unit}", "unit_names": {"PC-01": "Keuangan"}}
        p = wmk.plan(wm, "pc-01", WHO)
        self.assertTrue(p["show"])
        self.assertEqual(p["text"], "Budi Santoso Keuangan")
        self.assertEqual(wmk.plan(None, "pc-01", WHO)["show"], False)
        self.assertIn("dimatikan", wmk.plan({**WM, "enabled": False}, "pc-01", WHO)["reason"])
        self.assertIn("bukan untuk", wmk.plan({**WM, "scope": "hosts", "targets": ["X"]},
                                              "pc-01", WHO)["reason"])

    def test_alpha_and_font(self):
        self.assertEqual(wmk.alpha(40), 102)
        self.assertEqual(wmk.alpha(3), 8)
        self.assertEqual(wmk.font_px(16, 96), 21)
        self.assertEqual(wmk.font_px(16, 144), 32)   # 150 % scaling
        self.assertEqual(wmk.font_px(16, 0), 21)

    def test_header_value_is_ascii(self):
        self.assertEqual(wmk.header_value("galat · ü\n"), "galat ? ??")


class LayoutTests(unittest.TestCase):
    def _centers(self, W, H, tw, th, angle, density):
        t = math.radians(angle)
        ux, uy, vx, vy = math.cos(t), -math.sin(t), math.sin(t), math.cos(t)
        return [(x + tw / 2 * ux + th / 2 * vx, y + tw / 2 * uy + th / 2 * vy)
                for x, y in wmk.layout(W, H, tw, th, angle, density)]

    def test_tiles_cover_the_screen_without_gaps(self):
        W, H, tw, th = 1920, 1080, 300, 22
        for angle in (-45, 0, 30, 90):
            for d in (1, 3, 5):
                cs = self._centers(W, H, tw, th, angle, d)
                self.assertTrue(cs, (angle, d))
                r = math.hypot(tw, th) / 2
                for x, y in cs:   # every tile touches the screen
                    self.assertTrue(-r - 1 <= x <= W + r + 1 and -r - 1 <= y <= H + r + 1)
                step = max(tw * (1 + wmk.GAP_X[d]) + th, th * (1 + wmk.GAP_Y[d]))
                for gx in range(0, W + 1, 240):     # no point of the screen far from text
                    for gy in range(0, H + 1, 180):
                        near = min(math.hypot(gx - x, gy - y) for x, y in cs)
                        self.assertLess(near, step, (angle, d, gx, gy))

    def test_denser_means_more_tiles(self):
        n = [len(wmk.layout(1920, 1080, 300, 22, 30, d)) for d in (1, 2, 3, 4, 5)]
        self.assertEqual(n, sorted(n))
        self.assertLess(n[0], n[-1])

    def test_horizontal_rows(self):
        pts = wmk.layout(1000, 600, 200, 20, 0, 3)
        ys = sorted({y for _, y in pts})
        step = 20 * (1 + wmk.GAP_Y[3])
        for a, b in zip(ys, ys[1:]):
            self.assertAlmostEqual(b - a, step, delta=1)

    def test_tile_cap_on_huge_screen(self):
        pts = wmk.layout(7680, 4320, 40, 12, 30, 5)
        self.assertLessEqual(len(pts), wmk.MAX_TILES)
        self.assertGreater(len(pts), 50)

    def test_degenerate_input(self):
        self.assertTrue(wmk.layout(0, 0, 0, 0, 30, 9))


class OverlayStateTests(unittest.TestCase):
    """set_plan/status without Win32: a new window only when more than the time changed."""

    def _overlay(self):
        o = wmk.Overlay.__new__(wmk.Overlay)
        o._lock, o._plan, o._dirty, o.windows, o.error = threading.Lock(), {"show": False}, False, {}, ""
        return o

    def test_status_and_dirty(self):
        o = self._overlay()
        self.assertEqual(o.status()["state"], "off")
        p = wmk.plan(WM, "PC-01", WHO)
        o.set_plan(p)
        self.assertTrue(o._dirty)
        o._dirty = False
        o.windows = {1: {}, 2: {}}
        self.assertEqual(o.status(), {"state": "on", "detail": "screens=2"})
        o.set_plan({**p, "text": p["text"] + "x"})    # only the clock changed
        self.assertFalse(o._dirty)
        o.set_plan({**p, "opacity": 30})
        self.assertTrue(o._dirty)
        o.error = "overlay: gagal"
        self.assertEqual(o.status()["state"], "error")


def _b64int(v):
    return base64.b64encode(v.to_bytes((v.bit_length() + 7) // 8, "big")).decode()


def _policy(watermark):
    pol = {"channels": {c: True for c in agent_policy.CHANNELS},
           "watch_paths": [], "allowed_paths": [], "cloud_paths": [], "network_paths": [],
           "file_types": [".txt"], "max_file_mb": 10, "scan_interval": 60,
           "prevent_destinations": [], "report_destinations": ["removable"]}
    if watermark is not None:
        pol["watermark"] = watermark
    return pol


@unittest.skipUnless(HAS_CRYPTO, "cryptography tidak terpasang")
class PolicyPathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nums = cls.key.public_key().public_numbers()
        cls.pub = {"n": _b64int(nums.n), "e": _b64int(nums.e)}
        cls.fp = agent_policy.key_fingerprint(cls.pub)

    def fields(self, version, watermark):
        body = json.dumps({"schema": agent_policy.SCHEMA, "version": version,
                           "tenant": "default", "policy": _policy(watermark)}).encode()
        sig = base64.b64encode(self.key.sign(body, padding.PKCS1v15(), hashes.SHA256())).decode()
        return {"policy_version": version, "policy_payload": base64.b64encode(body).decode(),
                "policy_signature": sig, "policy_pubkey": dict(self.pub),
                "policy_key_sha256": self.fp, "tenant": "default"}

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="cakra68-")
        self.cfg_path = os.path.join(self.root, "config-user.json")
        with open(self.cfg_path, "w") as f:
            json.dump({"panel_url": "https://panel.test", "dlp_token": "x",
                       "agent_state_dir": "state"}, f)
        self.state = wmk._state_dir(self.cfg(), self.cfg_path)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def cfg(self):
        with open(self.cfg_path) as f:
            return json.load(f)

    def _source(self, answers, sent):
        src = wmk.PolicySource(self.cfg(), self.state, lambda *a: None)

        def fetch(headers=None):
            sent.append(dict(headers or {}))
            return answers.pop(0) if answers else None
        src.shipper.fetch_agent_config = fetch
        return src

    def test_own_state_dir_and_high_water_mark(self):
        self.assertEqual(self.state, os.path.join(self.root, "state", "watermark"))
        src = self._source([], [])
        self.assertEqual(src.store.high.reg_value, "WatermarkPolicyHighWater")
        self.assertTrue(src.store.high.file.startswith(os.path.join(self.root, "state")))

    def test_on_then_off_then_bad_kept(self):
        sent = []
        src = self._source([self.fields(1, dict(WM)),
                            self.fields(2, {**WM, "enabled": False}),
                            self.fields(3, {**WM, "opacity": 99})], sent)
        self.assertTrue(src.pull({"state": "off", "detail": "mulai"}))
        self.assertTrue(wmk.plan(src.watermark(), "PC-01", WHO)["show"])
        self.assertEqual(sent[0]["X-Cakra-Watermark"], "off")
        self.assertEqual(sent[0]["X-Cakra-Watermark-Detail"], "mulai")
        self.assertIn("X-Cakra-Policy-Version", sent[0])
        src.pull({"state": "on", "detail": "screens=2"})
        self.assertEqual(sent[1]["X-Cakra-Watermark-Detail"], "screens=2")
        self.assertFalse(wmk.plan(src.watermark(), "PC-01", WHO)["show"])
        src.pull({"state": "off", "detail": ""})             # version 3 is invalid
        self.assertEqual(src.store.state, "rejected")
        self.assertEqual(src.store.version, 2)
        # restart: last valid setting is loaded from state/watermark/policy.json
        again = wmk.PolicySource(self.cfg(), self.state, lambda *a: None)
        self.assertEqual(again.store.version, 2)
        self.assertFalse(again.watermark()["enabled"])

    def test_panel_down_keeps_setting(self):
        src = self._source([self.fields(1, dict(WM))], [])
        src.pull({"state": "off"})
        self.assertFalse(src.pull({"state": "on"}))            # no answer
        self.assertTrue(src.watermark()["enabled"])

    def test_main_status_and_preview(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = wmk.main(["--config", self.cfg_path, "--preview", "{nama} {pc}"])
        if sys.platform != "win32":
            self.assertEqual(rc, 0)
            self.assertIn('"show": true', buf.getvalue())
        log = os.path.join(self.state, "watermark.log")
        self.assertTrue(os.path.exists(log))


if __name__ == "__main__":
    unittest.main()
