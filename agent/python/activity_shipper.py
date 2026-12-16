#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 PENGIRIM AKTIVITAS ENDPOINT (CAKRA-64)
==============================================================================

Event visibility (proses, file, clipboard, USB, aktif/diam pengguna) yang
dicatat kolektor di visibility.db dikirim ke panel:

  POST {panel_url}/api/dlp/activity/ingest
  header X-DLP-Token (token endpoint per PC, CAKRA-53) + X-Cakra-Host
  body   {"events": [...]}   (kontrak docs/DLP-INTEGRASI.md bagian 4.6)

Jalan sebagai thread di proses visibility_agent.py, jadi tidak pernah
menahan loop scan DLP (proses lain).

  - Kursor: id baris terakhir yang sudah dijawab server, di tabel
    visibility_state (kunci activity_ship_cursor), satu database dengan
    eventnya. Naik hanya setelah jawaban 200; event yang diterima, duplikat
    dan ditolak sama-sama selesai (server: yang ditolak tidak akan lolos bila
    dikirim ulang). Crash di tengah kiriman = batch itu dikirim ulang dan
    server membuang duplikatnya (event_id).
  - Panel mati / 429 / 5xx: kursor tetap, coba lagi dengan exponential
    backoff + jitter (maks 15 menit), Retry-After dipatuhi (maks 1 jam).
  - 401/403 (token dicabut, token kanal lain, PC lain): kursor tetap, event
    tetap di PC, coba lagi jarang (backoff). Tidak ada yang dibuang.
  - 400/413: batch diperkecil; satu event yang tetap ditolak dilewati dan
    dihitung (antrean tidak macet selamanya).
  - Batas server dihormati di sisi agent: maks 500 event dan < 2 MB per
    kiriman, request dan event per menit di bawah 30 / 6000.
==============================================================================
"""

import json
import random
import re
import socket
import threading
import time
import urllib.error
import urllib.request

import panel_tls
from cakra_shipper import _NoRedirect, backoff_delay, parse_retry_after

INGEST_PATH = "/api/dlp/activity/ingest"
CURSOR_KEY = "activity_ship_cursor"
STATS_KEY = "activity_ship_stats"
SERVER_MAX_BATCH = 500
SERVER_MAX_BYTES = 2 * 1024 * 1024
RETRY_AFTER_MAX = 3600.0
NOT_FOUND_DELAY = 3600.0     # panel lama tanpa endpoint aktivitas
FIELDS = ("event_id", "ts", "event_type", "user", "session_id", "pid", "ppid",
          "process_name", "process_path", "path", "old_path", "destination", "size",
          "sha256", "source", "severity", "sensitive", "detail")
_HOST_CHARS = re.compile(r"[^A-Za-z0-9._-]")


def clean_host(raw):
    return _HOST_CHARS.sub("", str(raw or "").strip())[:64]


def settings(cfg):
    """Pengaturan dari dlp_config.json (bagian visibility), dengan batas aman."""
    sect = cfg.get("visibility") or {}
    if not isinstance(sect, dict):
        sect = {}

    def num(key, default, low, high, kind=float):
        try:
            v = kind(sect.get(key, default))
        except (TypeError, ValueError):
            v = default
        return max(low, min(high, v))
    return {
        "enabled": bool(sect.get("ship_to_server", True)),
        "batch": num("ship_batch_size", SERVER_MAX_BATCH, 1, SERVER_MAX_BATCH, int),
        "interval": num("ship_interval_seconds", 30, 5, 3600),
        "max_bytes": num("ship_max_bytes", 1800000, 64 * 1024, SERVER_MAX_BYTES - 64 * 1024, int),
        "rpm": num("ship_requests_per_minute", 20, 1, 29),
        "epm": num("ship_events_per_minute", 5000, 100, 5900),
        "timeout": num("ship_timeout_seconds", cfg.get("ship_timeout_seconds", 20), 5, 120),
    }


class PanelClient:
    """POST ke panel dengan TLS/pin dan aturan proxy yang sama seperti
    CakraShipper, tanpa menyentuh antrean DLP (proses lain)."""

    def __init__(self, cfg, host, version, log_fn=print):
        self.panel_url = str(cfg.get("panel_url") or "").rstrip("/")
        self.token = str(cfg.get("dlp_token") or "")
        self.host = host
        self.version = version
        self.cfg = cfg
        self._ssl = None
        if self.panel_url:
            self._ssl = panel_tls.context(cfg, self.panel_url,
                                          panel_tls.flag(cfg, "verify_tls", True),
                                          lambda t: log_fn("[activity] " + t))

    def configured(self):
        return bool(self.panel_url and self.token)

    def _opener(self):
        handlers = [_NoRedirect()]
        use_proxy = self.cfg.get("use_proxy")
        if use_proxy is False or (use_proxy is None and self._internal()):
            handlers.append(urllib.request.ProxyHandler({}))
        if self._ssl is not None:
            handlers.append(urllib.request.HTTPSHandler(context=self._ssl))
        return urllib.request.build_opener(*handlers)

    def _internal(self):
        host = self.panel_url.split("://", 1)[-1].split("/")[0].split(":")[0]
        parts = host.split(".")
        return host in ("localhost", "127.0.0.1", "::1") or (
            len(parts) == 4 and all(p.isdigit() for p in parts))

    def post(self, body_bytes, timeout):
        """(status, body_text, retry_after). status 0 = tidak terhubung."""
        req = urllib.request.Request(
            self.panel_url + INGEST_PATH, data=body_bytes, method="POST",
            headers={"User-Agent": "CakraDlpPy/%s" % self.version,
                     "Content-Type": "application/json",
                     "X-DLP-Token": self.token, "X-Cakra-Host": self.host,
                     "X-Cakra-Agent-Version": self.version})
        try:
            with self._opener().open(req, timeout=timeout) as resp:
                return resp.status, resp.read().decode("utf-8", "replace"), None
        except urllib.error.HTTPError as e:
            try:
                body = e.read().decode("utf-8", "replace")
            except Exception:
                body = ""
            return e.code, body, parse_retry_after(e.headers.get("Retry-After"))
        except Exception as e:
            return 0, str(e), None


class ActivityShipper:
    """Kirim visibility_events ke panel dalam batch, berurutan menurut id."""

    def __init__(self, store, cfg, log_fn=print, post_fn=None, now=time.time,
                 sleep_fn=None, host=None):
        self.store = store
        self.log = log_fn
        self.s = settings(cfg)
        self.host = clean_host(host or socket.gethostname())
        self.version = str(cfg.get("agent_version") or "")
        self.client = None
        if post_fn is None:
            self.client = PanelClient(cfg, self.host, self.version, log_fn)
            post_fn = self.client.post
        self.post = post_fn
        self.now = now
        self.rng = random.Random()
        self.failures = 0
        self.next_attempt = 0.0
        self.batch = self.s["batch"]
        self._sent = []            # (waktu, jumlah event) satu menit terakhir
        self._stop = threading.Event()
        self._sleep = sleep_fn or self._stop.wait
        self._thread = None
        self.stats = self._load_stats()

    # ------------------------------------------------------------------
    def configured(self):
        return self.s["enabled"] and (self.client is None or self.client.configured())

    def cursor(self):
        try:
            return int(self.store.get_state(CURSOR_KEY, "0") or 0)
        except (TypeError, ValueError):
            return 0

    def _set_cursor(self, value):
        self.store.set_state(CURSOR_KEY, int(value))

    def _load_stats(self):
        base = {"sent": 0, "accepted": 0, "duplicates": 0, "rejected": 0, "skipped": 0,
                "last_ok": 0.0, "last_status": 0, "last_error": ""}
        try:
            base.update(json.loads(self.store.get_state(STATS_KEY, "{}") or "{}"))
        except Exception:
            pass
        return base

    def _save_stats(self):
        try:
            self.store.set_state(STATS_KEY, json.dumps(self.stats))
        except Exception:
            pass

    def pending(self):
        with self.store._lock:
            row = self.store.conn.execute(
                "SELECT COUNT(*) AS n FROM visibility_events WHERE id > ?",
                (self.cursor(),)).fetchone()
        return int(row["n"] if row else 0)

    # ------------------------------------------------------------------
    @staticmethod
    def to_event(row, host):
        ev = {}
        for key in FIELDS:
            val = row[key] if key in row.keys() else None
            if val is not None and val != "":
                ev[key] = val
        ev["host"] = host
        ev["sensitive"] = 1 if row["sensitive"] else 0
        if str(ev.get("event_type") or "").startswith("clipboard."):
            ev.pop("sha256", None)   # CAKRA-71: rows from 2.8.0 still carry it
        try:
            raw = json.loads(row["raw_json"] or "{}")
        except Exception:
            raw = {}
        if isinstance(raw, dict) and raw:
            ev["raw"] = raw
        return ev

    def _rows(self, after, limit):
        with self.store._lock:
            return self.store.conn.execute(
                "SELECT * FROM visibility_events WHERE id > ? ORDER BY id ASC LIMIT ?",
                (int(after), int(limit))).fetchall()

    def _rate_wait(self):
        """Detik yang harus ditunggu supaya request/event per menit di bawah batas."""
        now = self.now()
        self._sent = [(t, n) for t, n in self._sent if now - t < 60]
        if not self._sent:
            return 0.0
        wait = 0.0
        if len(self._sent) >= self.s["rpm"]:
            wait = 60 - (now - self._sent[0][0])
        total = sum(n for _, n in self._sent)
        if total + self.batch > self.s["epm"]:
            acc = total
            for t, n in self._sent:  # tunggu sampai cukup event keluar dari jendela
                acc -= n
                if acc + self.batch <= self.s["epm"]:
                    wait = max(wait, 60 - (now - t))
                    break
        return max(0.0, wait)

    def backoff_remaining(self):
        return max(0.0, self.next_attempt - self.now())

    def _fail(self, status, why, retry_after=None, delay=None):
        self.failures += 1
        if delay is None:
            delay = backoff_delay(self.failures, rng=self.rng)
        if retry_after is not None and status in (429, 503):
            delay = max(delay, min(float(retry_after), RETRY_AFTER_MAX))
        self.next_attempt = self.now() + delay
        self.stats.update(last_status=status, last_error=str(why)[:300])
        self._save_stats()
        try:
            self.store.health("shipper", "backoff", "%s: %s" % (status, str(why)[:300]))
        except Exception:
            pass
        self.log("[activity] kirim gagal (%s %s); coba lagi dalam %.0f detik"
                 % (status, str(why)[:120], delay))

    def ship_once(self):
        """Satu kiriman. Kembalikan jumlah baris yang selesai (0 = tidak ada
        yang dikirim, None = gagal / sedang backoff)."""
        if self.backoff_remaining() > 0:
            return None
        after = self.cursor()
        rows = self._rows(after, self.batch)
        if not rows:
            return 0
        events = [self.to_event(r, self.host) for r in rows]
        body = json.dumps({"events": events}, ensure_ascii=False,
                          separators=(",", ":")).encode("utf-8")
        while len(body) > self.s["max_bytes"] and len(events) > 1:
            events = events[:max(1, len(events) // 2)]
            body = json.dumps({"events": events}, ensure_ascii=False,
                              separators=(",", ":")).encode("utf-8")
        last_id = int(rows[len(events) - 1]["id"])
        if len(body) > self.s["max_bytes"]:
            return self._skip(last_id, "event %s terlalu besar" % events[0].get("event_id"))
        status, text, retry_after = self.post(body, self.s["timeout"])
        self._sent.append((self.now(), len(events)))
        if status == 200:
            try:
                res = json.loads(text or "{}")
            except Exception:
                res = {}
            self._set_cursor(last_id)
            self.failures, self.next_attempt = 0, 0.0
            self.batch = self.s["batch"]
            rejected = res.get("rejected") or []
            self.stats["sent"] += len(events)
            self.stats["accepted"] += int(res.get("accepted") or 0)
            self.stats["duplicates"] += int(res.get("duplicates") or 0)
            self.stats["rejected"] += len(rejected)
            self.stats.update(last_ok=self.now(), last_status=200, last_error="")
            self._save_stats()
            try:
                self.store.health("shipper", "ok", events=len(events))
            except Exception:
                pass
            if rejected:
                self.log("[activity] %d event ditolak server (contoh: %s)" % (
                    len(rejected), str(rejected[0].get("error"))[:80]))
            return len(events)
        if status in (400, 413):
            if len(events) > 1:
                self.batch = max(1, len(events) // 2)
                self.log("[activity] server menolak kiriman (%s); batch diperkecil ke %d"
                         % (status, self.batch))
                return None
            return self._skip(last_id, "server %s: %s" % (status, text[:120]))
        if status == 404:
            return self._fail(status, "panel belum punya endpoint aktivitas",
                              delay=NOT_FOUND_DELAY)
        # 0 (offline), 401/403 (token), 429, 5xx: kursor tetap
        return self._fail(status, text or "tidak terhubung", retry_after)

    def _skip(self, last_id, why):
        """Satu event yang tidak mungkin diterima: lewati supaya tidak macet."""
        self._set_cursor(last_id)
        self.batch = self.s["batch"]
        self.stats["skipped"] += 1
        self.stats["last_error"] = why[:300]
        self._save_stats()
        self.log("[activity] event dilewati: %s" % why[:160])
        return 1

    def run_until_idle(self, max_requests=1000):
        """Kirim sampai habis (dipakai --ship-once dan test). Jumlah event selesai."""
        done = 0
        for _ in range(max_requests):
            wait = self._rate_wait()
            if wait > 0:
                self._sleep(wait)
            n = self.ship_once()
            if not n:
                if n is None and self.batch < self.s["batch"]:
                    continue  # batch diperkecil: langsung coba lagi
                break
            done += n
        return done

    # ------------------------------------------------------------------
    def start(self):
        if not self.configured():
            reason = ("ship_to_server=false" if not self.s["enabled"]
                      else "panel_url / dlp_token kosong")
            try:
                self.store.health("shipper", "off", reason)
            except Exception:
                pass
            return False
        if self._thread and self._thread.is_alive():
            return True
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="visibility-shipper",
                                        daemon=True)
        self._thread.start()
        return True

    def stop(self, timeout=3.0):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=timeout)

    def _run(self):
        try:
            self.store.health("shipper", "ok")
        except Exception:
            pass
        while not self._stop.is_set():
            try:
                wait = self.backoff_remaining() or self._rate_wait()
                if wait > 0:
                    self._stop.wait(min(wait, 60))
                    continue
                n = self.ship_once()
                if n == 0:
                    self._stop.wait(self.s["interval"])
                elif n is None and self.backoff_remaining() == 0:
                    self._stop.wait(1)
            except Exception as e:  # thread ini tidak boleh mati diam-diam
                self.log("[activity] error: %s" % e)
                self._stop.wait(30)
