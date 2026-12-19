#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 CAKRA SHIPPER — lapisan pengirim event DLP dari agent Python ke server Cakra
==============================================================================

Modul ini mem-port kontrak yang dipakai agent PowerShell lama (CakraDlpAgent.ps1)
ke dalam Python, supaya agent di ref/ bisa melapor ke panel Cakra:

  - Auth        : header  X-DLP-Token: <dlp_token>   (channel token = endpoint)
  - Endpoint    : POST {panel_url}/api/dlp/ingest
  - Body        : {"channel":"endpoint","source":<agent_tag>,"events":[...]}
  - Config pull : GET  {panel_url}/api/dlp/agent/config
  - Offline     : event antre di queue.jsonl lalu auto-flush saat panel kembali
  - CAKRA-39    : antrean berbatas (yang terlama dibuang + dihitung), retry
                  dengan exponential backoff + jitter (maks 15 menit), patuh
                  Retry-After, idempoten lewat event_id (server dedup; agent
                  tidak mengirim ulang event_id yang sudah diterima, juga
                  setelah restart), decision_stats ikut batch berikutnya.
                  Semua error shipper fail-open: scan dan pengguna jalan terus.

Dipakai oleh dlp_agent.py (lihat metode ship_*). Tidak mengubah logika
deteksi/klasifikasi yang sudah ada — ini murni lapisan transport + antrean.

CATATAN: hanya dijalankan pada sistem yang memang berwenang Anda kelola.
==============================================================================
"""

import os
import json
import random
import time
import socket
import getpass
import hashlib
import base64
import threading
import urllib.request
import urllib.error

import evidence_mask
import panel_tls

try:
    from cakra_crypto import get_fernet as _crypto_get_fernet
    HAS_QUEUE_CRYPTO = True
except Exception:
    HAS_QUEUE_CRYPTO = False

# CAKRA-32: optional data flow fields (docs/DLP-INTEGRASI.md 4.3) and their
# limits. Empty values are left out so the server shows "unknown".
FLOW_FIELDS = {
    "direction": 16, "origin_type": 24, "origin_path": 1024, "origin_app": 128,
    "origin_url": 1024, "dest_device_serial": 128, "dest_device_name": 128,
    "dest_share": 256, "dest_provider": 64, "dest_account": 256, "sha256": 64,
}

# DigestInfo DER untuk SHA-256 (RFC 8017 PKCS#1 v1.5)
_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def rsa_verify_sha256(payload: bytes, signature_b64: str, pub: dict) -> bool:
    """
    Verifikasi tanda tangan RS256 (PKCS#1 v1.5 + SHA-256) murni dengan stdlib.

    Server menandatangani byte payload kanonik dengan private key; agent hanya
    butuh n/e publik. Mengembalikan False pada semua kegagalan — fail closed.
    """
    try:
        n = int.from_bytes(base64.b64decode(pub["n"]), "big")
        e = int.from_bytes(base64.b64decode(pub["e"]), "big")
        sig = int.from_bytes(base64.b64decode(signature_b64), "big")
        if n <= 0 or e <= 0 or sig <= 0:
            return False
        k = (n.bit_length() + 7) // 8
        if sig >= n:
            return False
        em = pow(sig, e, n).to_bytes(k, "big")
        digest = hashlib.sha256(payload).digest()
        pad_len = k - 3 - len(_SHA256_DIGEST_INFO) - len(digest)
        if pad_len < 8:
            return False
        expected = (b"\x00\x01" + b"\xff" * pad_len + b"\x00"
                    + _SHA256_DIGEST_INFO + digest)
        return em == expected
    except Exception:
        return False


# CAKRA-39: retry + antrean
BACKOFF_BASE = 5.0          # detik, percobaan gagal pertama
BACKOFF_CAP = 900.0         # 15 menit
RETRY_AFTER_MAX = 3600.0    # Retry-After dari server dipatuhi sampai 1 jam
STATS_SAMPLES_MAX = 20
_CODE_OK = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")


_OS_LABEL = None


def _os_label():
    """CAKRA-65: nama OS untuk header X-Cakra-OS (dihitung sekali)."""
    global _OS_LABEL
    if _OS_LABEL is None:
        try:
            import cakra_platform
            _OS_LABEL = cakra_platform.os_label()
        except Exception:
            _OS_LABEL = ""
    return _OS_LABEL


def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def event_id_of(event):
    """Cadangan bila event belum membawa event_id (agent A membuatnya):
    sha256 dari JSON kanonik event tanpa field event_id."""
    body = {k: v for k, v in event.items() if k != "event_id"}
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def _line_id(line):
    try:
        return json.loads(line).get("event_id")
    except Exception:
        return None


def backoff_delay(failures, base=BACKOFF_BASE, cap=BACKOFF_CAP, rng=random):
    """Jeda sebelum percobaan berikutnya: base * 2^(n-1), maksimal cap, lalu
    jitter 50-100 % supaya ribuan PC tidak menyerbu panel bersamaan."""
    n = max(1, int(failures))
    delay = min(float(cap), float(base) * (2 ** min(n - 1, 30)))
    return delay * (0.5 + 0.5 * rng.random())


def parse_retry_after(value):
    """Retry-After: detik atau tanggal HTTP. None bila tidak terbaca."""
    if value is None:
        return None
    value = str(value).strip()
    try:
        return max(0.0, float(int(value)))
    except ValueError:
        pass
    try:
        from email.utils import parsedate_to_datetime
        return max(0.0, parsedate_to_datetime(value).timestamp() - time.time())
    except Exception:
        return None


def _code(key):
    key = str(key).strip().upper()[:32]
    return key if key and set(key) <= _CODE_OK else None


def merge_decision_stats(old, new):
    """Gabungkan dua decision_stats (kontrak CAKRA-39): jendela waktu
    terlebar, jumlah per reason dijumlah, sampel paling baru maksimal 20."""
    out = {"window_start": None, "window_end": None, "counts": {}, "samples": []}
    for part in (old, new):
        if not isinstance(part, dict):
            continue
        for key, pick in (("window_start", min), ("window_end", max)):
            val = part.get(key)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                out[key] = val if out[key] is None else pick(out[key], val)
        for code, cnt in (part.get("counts") or {}).items():
            code = _code(code)
            if code and isinstance(cnt, int) and not isinstance(cnt, bool) and cnt > 0:
                out["counts"][code] = out["counts"].get(code, 0) + cnt
        out["samples"].extend(s for s in (part.get("samples") or []) if isinstance(s, dict))
    out["samples"] = out["samples"][-STATS_SAMPLES_MAX:]
    if not out["counts"] and not out["samples"]:
        return None
    now = int(time.time())
    out["window_start"] = int(out["window_start"] if out["window_start"] is not None else now)
    out["window_end"] = int(out["window_end"] if out["window_end"] is not None else now)
    return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib mengirim ulang header ke tujuan redirect, termasuk X-DLP-Token."""

    def redirect_request(self, *args, **kwargs):
        return None


class CakraShipper:
    """Antre + kirim event DLP ke server Cakra, tahan panel down (offline queue)."""

    def __init__(self, cfg, state_dir, log_fn=print):
        self.cfg = cfg
        self.panel_url = str(cfg.get("panel_url", "")).rstrip("/")
        self.token = str(cfg.get("dlp_token", ""))
        self.tenant = str(cfg.get("tenant", "default"))
        self.verify_tls = panel_tls.flag(cfg, "verify_tls", True)
        self.timeout = int(cfg.get("ship_timeout_seconds", 20))
        self.queue_max_mb = int(cfg.get("queue_max_mb", 20))
        self.log = log_fn
        self.agent_tag = str(cfg.get("agent_tag", "ref-py"))
        self.agent_version = str(cfg.get("agent_version", "2.12.0"))
        self.host = socket.gethostname()
        try:
            self.user = getpass.getuser()
        except Exception:
            self.user = os.environ.get("USERNAME") or os.environ.get("USER") or "unknown"
        # CAKRA-39: batas antrean, backoff, statistik
        self.queue_max_events = max(1, int(cfg.get("queue_max_events", 50000)))
        self.ack_max = max(100, int(cfg.get("ack_ids_max", 20000)))
        self.backoff_base = float(cfg.get("ship_backoff_base_seconds", BACKOFF_BASE))
        self.backoff_cap = float(cfg.get("ship_backoff_cap_seconds", BACKOFF_CAP))
        self.stats_flush_seconds = float(cfg.get("stats_flush_seconds", 900))
        self.now = time.time    # diganti di test
        self.rng = random.Random()
        self._retry_after = None
        self.last_exception = None  # CAKRA-75: why the last request got no answer
        self.last_answer = None     # CAKRA-75: (ok, status, body) of the last config pull
        os.makedirs(state_dir, exist_ok=True)
        self.queue_path = os.path.join(state_dir, "queue.jsonl")
        # Antrean offline terenkripsi (Fernet). Baris lama tanpa prefix "enc:"
        # tetap terbaca sehingga upgrade di lapangan tidak kehilangan event.
        self.queue_encrypt = bool(cfg.get("queue_encrypt", False))  # 2.7.0: opt-in
        self._queue_fernet = None
        if self.queue_encrypt and HAS_QUEUE_CRYPTO:
            try:
                self._queue_fernet = _crypto_get_fernet(
                    os.path.join(state_dir, "queue.key"))
                if self._queue_fernet is None:
                    self.log("[shipper] cryptography tidak ada; antrean ditulis polos")
            except Exception as exc:
                self.log("[shipper] kunci antrean gagal dimuat: %s" % exc)
        self.state_path = os.path.join(state_dir, "shipper_state.json")
        self._lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self.state = self._load_state()
        self._acked = set(self.state["acked"])
        self._queued = set()
        self._scrub_queue()
        # TLS context
        self._ssl_ctx = None
        if self.panel_url:
            self._ssl_ctx = panel_tls.context(cfg, self.panel_url, self.verify_tls,
                                              lambda text: log_fn("[shipper] " + text))

    # ------------------------------------------------------------------
    # HTTP helper
    # ------------------------------------------------------------------
    def _request(self, method, path, payload=None, timeout=None, extra_headers=None):
        if not self.panel_url:
            return False, 0, "panel_url kosong"
        url = self.panel_url + path
        data = None
        headers = {"User-Agent": "CakraDlpPy/%s" % self.agent_version}
        headers.update(self.status_headers())   # X-Cakra-Host on every call (CAKRA-39)
        headers.update(extra_headers or {})
        if self.token:
            headers["X-DLP-Token"] = self.token
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        opener = self._opener()
        self.last_exception = None
        try:
            with opener.open(req, timeout=timeout or self.timeout) as resp:
                body = resp.read().decode("utf-8", "replace")
                return 200 <= resp.status < 300, resp.status, body
        except urllib.error.HTTPError as e:
            try:
                self._retry_after = parse_retry_after(e.headers.get("Retry-After"))
            except Exception:
                self._retry_after = None
            try:
                body = e.read().decode("utf-8", "replace")
            except Exception:
                body = ""
            return False, e.code, body
        except Exception as e:
            self.last_exception = e
            return False, 0, str(e)

    def _opener(self):
        """Opener urllib; proxy dinonaktifkan bila panel internal/LAN."""
        handlers = [_NoRedirect()]
        if not self._should_use_proxy():
            handlers.append(urllib.request.ProxyHandler({}))  # direct, tanpa proxy
        if self._ssl_ctx is not None:
            handlers.append(urllib.request.HTTPSHandler(context=self._ssl_ctx))
        return urllib.request.build_opener(*handlers)

    def _should_use_proxy(self):
        # config bisa paksa: cfg["use_proxy"]=True/False
        if "use_proxy" in self.cfg:
            return bool(self.cfg.get("use_proxy"))
        host = self.panel_url.split("://", 1)[-1].split("/")[0].split(":")[0]
        # no_proxy env
        no_proxy = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
        for tok in no_proxy.split(","):
            tok = tok.strip()
            if tok and (tok == "*" or host.endswith(tok.lstrip("."))):
                return False
        # IP literal -> anggap internal, direct
        parts = host.split(".")
        if len(parts) == 4 and all(p.isdigit() for p in parts):
            return False
        if host in ("localhost", "127.0.0.1", "::1"):
            return False
        return True

    # ------------------------------------------------------------------
    # Antrean offline (CAKRA-39: persisten, berbatas, idempoten)
    # ------------------------------------------------------------------
    def _load_state(self):
        st = {"acked": [], "dropped": 0, "rejected": 0, "failures": 0,
              "next_attempt": 0.0, "stats": None, "stats_next": 0.0}
        try:
            with open(self.state_path, "r", encoding="utf-8") as f:
                saved = json.load(f)
            if isinstance(saved, dict):
                for key in st:
                    if key in saved:
                        st[key] = saved[key]
        except FileNotFoundError:
            pass
        except Exception as e:
            self.log("[shipper] state tidak terbaca, mulai baru: %s" % e)
        st["acked"] = [i for i in st["acked"] if isinstance(i, str)][-self.ack_max:]
        return st

    def _save_state(self):
        """Disimpan atomik. Gagal simpan tidak menghentikan agent (fail-open)."""
        try:
            self.state["acked"] = self.state["acked"][-self.ack_max:]
            if len(self._acked) > 2 * self.ack_max:
                self._acked = set(self.state["acked"])
            tmp = self.state_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.state, f)
            os.replace(tmp, self.state_path)
        except Exception as e:
            self.log("[shipper] state gagal disimpan: %s" % e)

    @property
    def dropped(self):
        """Event terlama yang dibuang karena antrean penuh."""
        return int(self.state.get("dropped") or 0)

    def _scrub_queue(self):
        """Saat start: samarkan evidence lama (CAKRA-37), beri event_id pada
        event dari versi lama, buang baris korup dan event yang sudah diterima
        server (mis. agent mati setelah kirim, sebelum antrean ditulis ulang)."""
        with self._lock:
            self._queued = set()
            try:
                with open(self.queue_path, "r", encoding="utf-8") as f:
                    lines = f.read().splitlines()
            except FileNotFoundError:
                return
            except Exception as e:
                self.log("[shipper] queue tidak terbaca: %s" % e)
                return
            out, changed, masked = [], False, 0
            for ln in lines:
                if not ln.strip():
                    changed = True
                    continue
                try:
                    ev = json.loads(self._decode_line(ln))
                except Exception:
                    changed = True  # baris korup/kunci hilang: buang
                    continue
                if not isinstance(ev, dict):
                    changed = True
                    continue
                before = ev.get("evidence")
                evidence_mask.safe_event(ev)
                if ev.get("evidence") != before:
                    changed, masked = True, masked + 1
                if not ev.get("event_id"):
                    ev["event_id"] = event_id_of(ev)
                    changed = True
                eid = ev["event_id"]
                if eid in self._acked or eid in self._queued:
                    changed = True
                    continue
                self._queued.add(eid)
                out.append(json.dumps(ev, ensure_ascii=False))
            if changed:
                self._rewrite(out)
            if masked:
                self.log("[shipper] evidence di antrean disamarkan (%d event)" % len(out))

    def _encode_line(self, line):
        if self._queue_fernet is not None:
            try:
                token = self._queue_fernet.encrypt(line.encode("utf-8"))
                return "enc:" + token.decode("ascii")
            except Exception as exc:
                self.log("[shipper] enkripsi antrean gagal, ditulis polos: %s" % exc)
        return line

    def _decode_line(self, line):
        """Parse satu baris antrean; baris terenkripsi diawali 'enc:'."""
        if line.startswith("enc:"):
            if self._queue_fernet is None:
                raise ValueError("baris antrean terenkripsi tetapi kunci tidak tersedia")
            raw = self._queue_fernet.decrypt(line[4:].encode("ascii"))
            return raw.decode("utf-8")
        return line

    def _decode_queue_line(self, line):
        """Nama lama (2.4.x) untuk test dan kode integrasi."""
        return json.loads(self._decode_line(line))

    def _decoded_event_id(self, line):
        try:
            return json.loads(self._decode_line(line)).get("event_id")
        except Exception:
            return None

    def enqueue(self, event):
        """Simpan event ke antrean lokal (JSONL, terenkripsi bila tersedia).
        Aman walau panel down. False bila event_id sudah diterima/di antrean."""
        ev = evidence_mask.safe_event(dict(event))
        if not ev.get("event_id"):
            ev["event_id"] = event_id_of(ev)
        eid = ev["event_id"]
        line = json.dumps(ev, ensure_ascii=False)
        with self._lock:
            if eid in self._acked or eid in self._queued:
                return False
            try:
                with open(self.queue_path, "a", encoding="utf-8") as f:
                    f.write(self._encode_line(line) + "\n")
            except Exception as e:  # disk penuh dll: event hilang, agent jalan terus
                self.log("[shipper] gagal menulis antrean: %s" % e)
                return False
            self._queued.add(eid)
            self._trim_locked()
        return True

    def _rotate_if_needed(self):
        with self._lock:
            self._trim_locked()

    def _trim_locked(self):
        """Batas antrean: queue_max_events baris dan queue_max_mb. Yang
        terlama dibuang dan dihitung di state (dropped)."""
        try:
            size = os.path.getsize(self.queue_path)
        except OSError:
            return
        over_size = size > self.queue_max_mb * 1024 * 1024
        if not over_size and len(self._queued) <= self.queue_max_events:
            return
        try:
            with open(self.queue_path, "r", encoding="utf-8") as f:
                lines = [ln for ln in f.read().splitlines() if ln.strip()]
            keep_n = min(len(lines), self.queue_max_events)
            if over_size:
                keep_n = min(keep_n, len(lines) // 2)
            drop, keep = lines[:len(lines) - keep_n], lines[len(lines) - keep_n:]
            if not drop:
                return
            self._rewrite(keep)
            self._queued = set(filter(None, (self._decoded_event_id(ln) for ln in keep)))
            self.state["dropped"] = self.dropped + len(drop)
            self._save_state()
            self.log("[shipper] antrean penuh: %d event terlama dibuang (total %d)"
                     % (len(drop), self.dropped))
        except Exception as e:
            self.log("[shipper] rotate error: %s" % e)

    def queue_size(self):
        try:
            with open(self.queue_path, "r", encoding="utf-8") as f:
                return sum(1 for ln in f if ln.strip())
        except Exception:
            return 0

    def _read_queue(self):
        with self._lock:
            try:
                with open(self.queue_path, "r", encoding="utf-8") as f:
                    raw = [ln for ln in f.read().splitlines() if ln.strip()]
            except FileNotFoundError:
                return []
        lines = []
        for ln in raw:
            try:
                lines.append(self._decode_line(ln))
            except Exception as exc:
                self.log("[shipper] baris antrean dibuang: %s" % exc)
        return lines

    def _remove_ids(self, ids):
        """Hapus event yang sudah selesai dari antrean. Dibaca ulang di bawah
        lock supaya event yang masuk selama pengiriman tidak hilang."""
        with self._lock:
            try:
                with open(self.queue_path, "r", encoding="utf-8") as f:
                    lines = [ln for ln in f.read().splitlines() if ln.strip()]
            except FileNotFoundError:
                return
            keep = []
            for ln in lines:
                eid = self._decoded_event_id(ln)
                if eid in ids:
                    continue
                keep.append(ln)
            self._rewrite(keep)
            self._queued -= set(ids)

    def _rewrite(self, lines):
        tmp = self.queue_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            for ln in lines:
                f.write(self._encode_line(ln) + "\n")
        os.replace(tmp, self.queue_path)

    # ------------------------------------------------------------------
    # Statistik keputusan (drop tidak dikirim satu per satu)
    # ------------------------------------------------------------------
    def add_decision_stats(self, stats):
        """Gabungkan decision_stats satu siklus scan ke statistik yang menunggu
        dikirim. Ikut batch event berikutnya; disimpan di state (tahan restart)."""
        try:
            merged = merge_decision_stats(self.state.get("stats"), stats)
        except Exception as e:
            self.log("[shipper] decision_stats diabaikan: %s" % e)
            return
        with self._lock:
            self.state["stats"] = merged
            self._save_state()

    def set_decision_stats(self, stats):
        """Nama yang dipakai dlp_agent: sama dengan add_decision_stats
        (digabung dengan yang menunggu, ikut POST berikutnya)."""
        self.add_decision_stats(stats)

    # ------------------------------------------------------------------
    # Kirim
    # ------------------------------------------------------------------
    def _payload(self, events, stats=None):
        payload = {
            "channel": "endpoint",
            "source": self.agent_tag,
            "events": [evidence_mask.safe_event(e) for e in events],
        }
        if stats:   # the server names the PC from decision_stats.host first
            payload["decision_stats"] = dict(stats, host=self.status_headers()["X-Cakra-Host"])
        return payload

    def send_events(self, events, timeout=None, stats=None):
        """Kirim batch event ke /api/dlp/ingest. True bila server menerima."""
        return self._post(events, timeout=timeout, stats=stats)[0]

    def _post(self, events, timeout=None, stats=None):
        """(ok, status). Retry-After dari jawaban terakhir di self._retry_after."""
        if not events and not stats:
            return True, 200
        self._retry_after = None
        ok, status, body = self._request("POST", "/api/dlp/ingest",
                                         payload=self._payload(events, stats),
                                         timeout=timeout)
        if not ok:
            self.log("[shipper] ingest gagal: status=%s body=%s" % (status, str(body)[:160]))
        return ok, status

    def submit(self, event):
        """Antrekan lalu coba flush. Event tidak hilang walau panel down."""
        self.enqueue(event)
        return self.flush()

    def backoff_remaining(self):
        """Detik sampai percobaan kirim berikutnya (0 = boleh sekarang)."""
        return max(0.0, float(self.state.get("next_attempt") or 0) - self.now())

    def _fail(self, status):
        self.state["failures"] = int(self.state.get("failures") or 0) + 1
        delay = backoff_delay(self.state["failures"], self.backoff_base,
                              self.backoff_cap, self.rng)
        ra = self._retry_after
        if ra is not None and status in (429, 503):
            delay = max(delay, min(float(ra), RETRY_AFTER_MAX))
        self.state["next_attempt"] = self.now() + delay
        self._save_state()
        self.log("[shipper] kirim ulang dalam %.0f detik (percobaan gagal ke-%d)"
                 % (delay, self.state["failures"]))

    def _take_stats(self):
        """Statistik yang menunggu, dikeluarkan dari state selama dikirim."""
        with self._lock:
            stats, self.state["stats"] = self.state.get("stats"), None
            return stats

    def _return_stats(self, stats):
        """Kiriman gagal: gabungkan kembali dengan yang masuk sementara itu."""
        if not stats:
            return
        with self._lock:
            self.state["stats"] = merge_decision_stats(stats, self.state.get("stats"))
            self._save_state()

    def _ok(self, ids):
        """Server menerima: catat event_id dulu (tahan crash), baru antrean."""
        with self._lock:
            self._acked.update(ids)
            self.state["acked"].extend(ids)
            self.state["failures"] = 0
            self.state["next_attempt"] = 0.0
            self._save_state()
        self._remove_ids(set(ids))

    def flush(self, batch=200, force=False):
        """Kirim isi antrean. True bila antrean kosong sesudahnya.

        Selama backoff tidak ada koneksi (False, antrean utuh) kecuali
        force=True. Tidak pernah melempar exception: shipper fail-open."""
        if not self._flush_lock.acquire(blocking=False):
            return False  # flush lain sedang berjalan
        try:
            return self._flush(batch, force)
        except Exception as e:
            self.log("[shipper] flush error: %s" % e)
            return False
        finally:
            self._flush_lock.release()

    def _flush(self, batch, force):
        if not force and self.backoff_remaining() > 0:
            return False
        size = max(1, int(batch))
        while True:
            pending, bad, seen = [], set(), set()
            for ln in self._read_queue():
                try:
                    ev = json.loads(ln)
                    eid = ev["event_id"]
                except Exception:
                    bad.add(_line_id(ln))
                    continue
                if eid in self._acked or eid in seen:
                    bad.add(eid)  # sudah diterima: jangan kirim lagi
                    continue
                seen.add(eid)
                pending.append(ev)
            if bad:
                self._remove_ids(bad)
            if not pending:
                return self._flush_stats_only()
            head = pending[:size]
            ids = [e["event_id"] for e in head]
            stats = self._take_stats()
            ok, status = self._post(head, stats=stats)
            if not ok and stats and status in (400, 413, 422):
                # mungkin statistiknya yang ditolak: kirim tanpa itu, buang statistiknya
                self.log("[shipper] decision_stats ditolak server, dibuang")
                stats = None
                ok, status = self._post(head)
            if ok:
                self._ok(ids)
                size = max(1, int(batch))
                continue
            self._return_stats(stats)
            if status in (400, 413, 422):
                if len(head) > 1:
                    size = max(1, len(head) // 2)  # perkecil batch, cari yang rusak
                    continue
                if status in (400, 422):
                    # satu event ditolak permanen: buang supaya antrean tidak macet
                    self.state["rejected"] = int(self.state.get("rejected") or 0) + 1
                    self._save_state()
                    self._remove_ids({ids[0]})
                    self.log("[shipper] event ditolak server, dibuang: %s" % ids[0][:12])
                    continue
            self._fail(status)
            return False  # panel down: antrean utuh, coba lagi setelah backoff

    def _flush_stats_only(self):
        """Tanpa event: statistik dikirim sendiri paling cepat tiap
        stats_flush_seconds. Server lama menolak body tanpa event (400);
        statistik tetap disimpan dan ikut event berikutnya."""
        if not self.state.get("stats") or self.now() < float(self.state.get("stats_next") or 0):
            return True
        stats = self._take_stats()
        ok, status = self._post([], stats=stats)
        if ok:
            self._ok([])
            return True
        self._return_stats(stats)
        self.state["stats_next"] = self.now() + self.stats_flush_seconds
        self._save_state()
        if status not in (400, 413, 422):
            self._fail(status)
        return True

    # ------------------------------------------------------------------
    # Config pull dari panel (mode, flag blokir, destinasi)
    # ------------------------------------------------------------------
    def status_headers(self):
        """CAKRA-35: nama PC dan versi agent untuk dashboard kebijakan."""
        host = "".join(ch for ch in self.host if ch.isascii() and (ch.isalnum() or ch in "._-"))
        out = {"X-Cakra-Host": host[:64], "X-Cakra-Agent-Version": self.agent_version}
        label = _os_label()
        if label:
            out["X-Cakra-OS"] = label    # CAKRA-65: ditampilkan panel di daftar PC
        return out

    def fetch_agent_config(self, headers=None):
        """Ambil konfigurasi endpoint dari server. None bila gagal."""
        ok, status, body = self._request("GET", "/api/dlp/agent/config", timeout=15,
                                         extra_headers={**self.status_headers(),
                                                        **(headers or {})})
        self.last_answer = (ok, status, body)
        if not ok:
            return None
        try:
            return json.loads(body)
        except Exception:
            return None

    def fetch_playbooks(self, headers=None):
        """
        Ambil config + playbook bertanda tangan dari server.

        Returns:
            {"config": dict, "verified": bool, "playbooks": list} atau None.
        Playbook hanya dipakai bila tanda tangan RS256 valid; payload rusak /
        signature palsu -> verified=False dan playbooks=[] (fail closed).
        """
        cfg = self.fetch_agent_config(headers)
        if not cfg:
            return None
        out = {"config": cfg, "verified": False, "playbooks": []}
        payload_b64 = cfg.get("playbook_payload") or ""
        sig = cfg.get("playbook_signature") or ""
        pub = cfg.get("playbook_pubkey") or {}
        if payload_b64 and sig and pub:
            try:
                raw = base64.b64decode(payload_b64)
                if rsa_verify_sha256(raw, sig, pub):
                    out["verified"] = True
                    out["playbooks"] = json.loads(raw.decode("utf-8")).get("playbooks", [])
                else:
                    self.log("[shipper] signature playbook TIDAK valid — playbook ditolak")
            except Exception as e:
                self.log(f"[shipper] gagal parse playbook: {e}")
        return out

    # ------------------------------------------------------------------
    # Pembentuk event sesuai kontrak agent lama (New-DlpEvent)
    # ------------------------------------------------------------------
    def build_event(self, finding, policy, dest_type, destination, path="",
                    bytes_=0, action=None, playbook=None, flow=None,
                    scoring=None, user=None, extra=None):
        """
        Bentuk event yang cocok dengan skema server Cakra (sama seperti
        New-DlpEvent di CakraDlpAgent.ps1).

        finding  : dict hasil ContentInspector.inspect_rich()
        dest_type: removable | clipboard | print | cloud | network | local | chatapp
        flow     : optional direction/origin/destination details (FLOW_FIELDS)
        """
        data_class = str(finding.get("data_class") or "")
        confidence = float(finding.get("confidence") or 0.0)
        severity = "medium"
        if data_class in ("SECRET", "CREDENTIAL", "PCI"):
            severity = "high"
        if dest_type in ("removable", "network", "cloud", "chatapp") and confidence >= 0.95:
            severity = "high"
        validators = list(finding.get("validators") or [])
        match_count = int(finding.get("match_count") or 0)
        if playbook:
            validators.append("playbook:%s" % playbook.get("name"))
            match_count = max(match_count, int(playbook.get("match_count") or 0))
            if not data_class:
                data_class = str(playbook.get("label") or "PLAYBOOK")
            severity = "high"
        ev = {
            "ts": int(time.time()),
            "channel": "endpoint",
            "host": self.host,
            "user": str(user or self.user),
            "policy": str(policy),
            "action": str(action or "report"),
            "severity": severity,
            "data_class": data_class,
            "destination": str(destination),
            "destination_type": str(dest_type),
            "path": str(path),
            "bytes": int(bytes_ or 0),
            "confidence": confidence,
            "validators": validators,
            "match_count": match_count,
            "evidence": evidence_mask.safe(finding.get("evidence")),
            "agent": "%s/%s" % (self.agent_tag, self.agent_version),
        }
        for key, limit in FLOW_FIELDS.items():
            val = (flow or {}).get(key)
            if isinstance(val, str) and val.strip():
                ev[key] = val.strip()[:limit]
        if scoring:
            ev["risk_score"] = int(scoring.get("score") or 0)
            ev["risk_breakdown"] = {
                "S": int(scoring.get("S") or 0),
                "J": int(scoring.get("J") or 0),
                "P": int(scoring.get("P") or 0),
                "W": int(scoring.get("W") or 0),
            }
            ev["recommended_action"] = str(scoring.get("recommended_action") or "")
            ev["risk_reasons"] = list(scoring.get("reasons") or [])
            ev["incident"] = bool(scoring.get("incident"))
            if scoring.get("incident_id"):
                ev["incident_id"] = str(scoring.get("incident_id"))
        if playbook:
            ev["playbook_id"] = int(playbook.get("id") or 0)
            ev["playbook_name"] = str(playbook.get("name") or "")
            ev["playbook_version"] = str(playbook.get("version") or "")
        if extra:
            for key, value in extra.items():
                if value is not None:
                    ev[str(key)] = value
        return ev
