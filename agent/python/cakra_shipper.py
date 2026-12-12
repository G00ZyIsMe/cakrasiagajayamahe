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

Dipakai oleh dlp_agent.py (lihat metode ship_*). Tidak mengubah logika
deteksi/klasifikasi yang sudah ada — ini murni lapisan transport + antrean.

CATATAN: hanya dijalankan pada sistem yang memang berwenang Anda kelola.
==============================================================================
"""

import os
import json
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
        self.agent_version = str(cfg.get("agent_version", "2.5.0"))
        self.host = socket.gethostname()
        try:
            self.user = getpass.getuser()
        except Exception:
            self.user = os.environ.get("USERNAME") or os.environ.get("USER") or "unknown"
        os.makedirs(state_dir, exist_ok=True)
        self.queue_path = os.path.join(state_dir, "queue.jsonl")
        self._lock = threading.Lock()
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
        headers.update(extra_headers or {})
        if self.token:
            headers["X-DLP-Token"] = self.token
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        opener = self._opener()
        try:
            with opener.open(req, timeout=timeout or self.timeout) as resp:
                body = resp.read().decode("utf-8", "replace")
                return 200 <= resp.status < 300, resp.status, body
        except urllib.error.HTTPError as e:
            try:
                body = e.read().decode("utf-8", "replace")
            except Exception:
                body = ""
            return False, e.code, body
        except Exception as e:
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
    # Antrean offline
    # ------------------------------------------------------------------
    def _scrub_queue(self):
        """CAKRA-37: versi lama menyimpan 120 karakter teks asli sebagai
        evidence. Samarkan isi antrean yang sudah ada sekali saat start."""
        with self._lock:
            try:
                with open(self.queue_path, "r", encoding="utf-8") as f:
                    lines = f.read().splitlines()
            except FileNotFoundError:
                return
            except Exception as e:
                self.log("[shipper] queue tidak terbaca: %s" % e)
                return
            out, changed = [], False
            for ln in lines:
                if not ln.strip():
                    changed = True
                    continue
                try:
                    ev = json.loads(ln)
                except Exception:
                    changed = True  # baris korup: bisa berisi teks asli, buang
                    continue
                before = ev.get("evidence") if isinstance(ev, dict) else None
                evidence_mask.safe_event(ev)
                if isinstance(ev, dict) and ev.get("evidence") != before:
                    changed = True
                out.append(json.dumps(ev, ensure_ascii=False))
            if changed:
                self._rewrite(out)
                self.log("[shipper] evidence di antrean disamarkan (%d event)" % len(out))

    def enqueue(self, event):
        """Simpan event ke antrean lokal (JSONL). Aman walau panel sedang down."""
        line = json.dumps(evidence_mask.safe_event(event), ensure_ascii=False)
        with self._lock:
            self._rotate_if_needed()
            with open(self.queue_path, "a", encoding="utf-8") as f:
                f.write(line + "\n")

    def _rotate_if_needed(self):
        try:
            if os.path.getsize(self.queue_path) > self.queue_max_mb * 1024 * 1024:
                # buang separuh baris terlama supaya queue tidak membesar tanpa batas
                with open(self.queue_path, "r", encoding="utf-8") as f:
                    lines = f.readlines()
                keep = lines[len(lines) // 2:]
                with open(self.queue_path, "w", encoding="utf-8") as f:
                    f.writelines(keep)
                self.log("[shipper] queue dipangkas: %d -> %d baris" % (len(lines), len(keep)))
        except FileNotFoundError:
            pass
        except Exception as e:
            self.log("[shipper] rotate error: %s" % e)

    def queue_size(self):
        try:
            with open(self.queue_path, "r", encoding="utf-8") as f:
                return sum(1 for _ in f)
        except FileNotFoundError:
            return 0
        except Exception:
            return 0

    # ------------------------------------------------------------------
    # Kirim
    # ------------------------------------------------------------------
    def send_events(self, events, timeout=None):
        """Kirim batch event ke /api/dlp/ingest. True bila server menerima."""
        if not events:
            return True
        payload = {
            "channel": "endpoint",
            "source": self.agent_tag,
            "events": [evidence_mask.safe_event(e) for e in events],
        }
        ok, status, body = self._request("POST", "/api/dlp/ingest",
                                         payload=payload, timeout=timeout)
        if ok:
            return True
        self.log("[shipper] ingest gagal: status=%s body=%s" % (status, str(body)[:160]))
        return False

    def submit(self, event):
        """Antrekan lalu coba flush. Event tidak hilang walau panel down."""
        self.enqueue(event)
        return self.flush()

    def flush(self, batch=200):
        """Kirim isi antrean. Mengembalikan True bila antrean kosong sesudahnya."""
        with self._lock:
            if not os.path.exists(self.queue_path):
                return True
            with open(self.queue_path, "r", encoding="utf-8") as f:
                lines = [ln for ln in f.read().splitlines() if ln.strip()]
        if not lines:
            return True
        head, rest = lines[:batch], lines[batch:]
        events = []
        for ln in head:
            try:
                events.append(evidence_mask.safe_event(json.loads(ln)))
            except Exception:
                continue  # baris korup dibuang daripada menghambat flush
        if not events:
            self._rewrite(rest)
            return len(rest) == 0
        if self.send_events(events):
            self._rewrite(rest)
            # lanjut flush rekursif bila masih ada sisa
            return self.flush(batch=batch) if rest else True
        return False  # panel down: biarkan antrean utuh, coba lagi nanti

    def _rewrite(self, lines):
        tmp = self.queue_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            for ln in lines:
                f.write(ln + "\n")
        os.replace(tmp, self.queue_path)

    # ------------------------------------------------------------------
    # Config pull dari panel (mode, flag blokir, destinasi)
    # ------------------------------------------------------------------
    def status_headers(self):
        """CAKRA-35: nama PC dan versi agent untuk dashboard kebijakan."""
        host = "".join(ch for ch in self.host if ch.isascii() and (ch.isalnum() or ch in "._-"))
        return {"X-Cakra-Host": host[:64], "X-Cakra-Agent-Version": self.agent_version}

    def fetch_agent_config(self, headers=None):
        """Ambil konfigurasi endpoint dari server. None bila gagal."""
        ok, status, body = self._request("GET", "/api/dlp/agent/config", timeout=15,
                                         extra_headers={**self.status_headers(),
                                                        **(headers or {})})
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
                    bytes_=0, action=None, playbook=None, flow=None):
        """
        Bentuk event yang cocok dengan skema server Cakra (sama seperti
        New-DlpEvent di CakraDlpAgent.ps1).

        finding  : dict hasil ContentInspector.inspect_rich()
        dest_type: removable | clipboard | print | cloud | network | local
        flow     : optional direction/origin/destination details (FLOW_FIELDS)
        """
        data_class = str(finding.get("data_class") or "")
        confidence = float(finding.get("confidence") or 0.0)
        severity = "medium"
        if data_class in ("SECRET", "CREDENTIAL", "PCI"):
            severity = "high"
        if dest_type in ("removable", "network", "cloud") and confidence >= 0.95:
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
            "user": self.user,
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
        if playbook:
            ev["playbook_id"] = int(playbook.get("id") or 0)
            ev["playbook_name"] = str(playbook.get("name") or "")
            ev["playbook_version"] = str(playbook.get("version") or "")
        return ev
