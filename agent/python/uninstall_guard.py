#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 KODE UNINSTALL AGEN (CAKRA-66)
==============================================================================

Agen DLP hanya boleh dicopot dengan kode uninstall dari panel (Pengaturan >
Koneksi > token PC > "Kode uninstall"). Kode berlaku untuk SATU PC, 24 jam,
sekali pakai. Installer (Install-PythonAgent.ps1 -Uninstall,
Deploy-PythonVisibility.ps1 -Uninstall) dan `dlp_service_windows.py remove`
memanggil modul ini sebelum menghapus apa pun:

    python uninstall_guard.py --config "C:\\Program Files\\CakraDlpAgent\\dlp_config.json"
    (kode lewat env CAKRA_UNINSTALL_CODE, tidak tampil di command line / log 4688)

  1. online : POST /api/dlp/agent/uninstall dengan token PC ini. Panel memeriksa
              PC, umur dan sekali pakai; kode yang diterima langsung habis.
  2. offline: panel tidak terjangkau -> kode dicocokkan dengan daftar hash
              bertanda tangan (uninstall_payload di config agen, kunci RS256
              yang sama dengan kebijakan agen). Daftar ini disimpan daemon di
              state/uninstall_codes.json tiap tarik config. Hanya hash (SHA-256
              + garam per PC) yang ada di PC; kodenya sendiri tidak.

Kode salah / kedaluwarsa / sudah dipakai: exit 3, dicatat di
state/logs/uninstall.log, dan (offline) diantrekan ke
state/uninstall_pending.jsonl. Daemon mengirim antrean itu ke panel
(POST /api/dlp/agent/uninstall/report) dan panel membuat alert
"Percobaan mencopot agen DLP" (DLP-TAMPER-001).

Exit: 0 = boleh dicopot, 3 = ditolak, 2 = tidak bisa diperiksa (config rusak).

CAKRA-84: laporan "ok" offline membawa bukti HMAC(kode, tenant|token|n), bukan
kodenya; panel hanya menandai kode terpakai bila bukti cocok. Kunci daftar
offline di-pin dari config MESIN (config pertama / folder admin), bukan dari
config-user.json yang bisa diubah pengguna: tanpa pin, daftar di folder
pengguna tidak dipercaya. Kode yang diterima online juga ditandai terpakai di
daftar lokal.

Batas jujur: administrator lokal tetap bisa menghentikan dan menghapus agen
secara manual (tanpa driver kernel tidak ada perlindungan diri). Modul ini
menjaga jalur uninstall resmi dan membuat setiap percobaan yang ditolak
terlihat di panel.
==============================================================================
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import re
import shutil
import sys
import tempfile
import time
from datetime import datetime

try:
    from agent_policy import PolicyRejected, check_pubkey, key_fingerprint
    from cakra_shipper import rsa_verify_sha256
except Exception:   # pragma: no cover - dipakai dari folder agent
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from agent_policy import PolicyRejected, check_pubkey, key_fingerprint
    from cakra_shipper import rsa_verify_sha256

SCHEMA = 1
KIND = "uninstall_codes"
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CODE_LEN = 16
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
MAX_CODES = 20
PENDING_MAX = 200
EXIT_OK, EXIT_ERROR, EXIT_REFUSED = 0, 2, 3


def normalize(raw):
    """Sama dengan server/core/dlp_uninstall.normalize: O=0, I/L=1, tanpa tanda minus."""
    s = re.sub(r"[\s\-_.]", "", str(raw or "")).upper()
    s = s.replace("O", "0").replace("I", "1").replace("L", "1")
    return s if len(s) == _CODE_LEN and all(ch in _ALPHABET for ch in s) else ""


def code_hash(tenant, token_id, n, code):
    """Sama dengan server/core/dlp_uninstall.code_hash."""
    return hashlib.sha256(("cakra-uninstall|%s|%d|%d|%s" % (tenant, int(token_id), int(n), code))
                          .encode()).hexdigest()


def report_proof(tenant, token_id, n, code):
    """Sama dengan server/core/dlp_uninstall.report_proof: bukti kode #n tanpa
    mengirim kodenya."""
    return hmac.new(str(code).encode(), ("cakra-uninstall-report|v1|%s|%d|%d" % (
        tenant, int(token_id), int(n))).encode(), hashlib.sha256).hexdigest()


def check_body(body):
    if not isinstance(body, dict) or body.get("schema") != SCHEMA or body.get("kind") != KIND:
        raise PolicyRejected("bukan daftar kode uninstall")
    if not isinstance(body.get("token_id"), int) or not isinstance(body.get("host"), str):
        raise PolicyRejected("daftar kode tanpa PC")
    codes = body.get("codes")
    if not isinstance(codes, list) or len(codes) > MAX_CODES:
        raise PolicyRejected("daftar kode tidak valid")
    for it in codes:
        if not isinstance(it, dict) or not isinstance(it.get("n"), int) or \
                not _HEX64.match(str(it.get("sha256") or "")):
            raise PolicyRejected("daftar kode berisi hash tidak valid")
    return body


def state_dir_of(config_path, cfg):
    """Folder state seperti dlp_agent: agent_state_dir (relatif ke folder config)."""
    base = os.path.dirname(os.path.abspath(config_path))
    raw = str(cfg.get("agent_state_dir") or "").strip()
    if not raw:
        return os.path.join(base, "state")
    return raw if os.path.isabs(raw) else os.path.normpath(os.path.join(base, raw))


class CodeStore:
    """Daftar hash kode uninstall bertanda tangan untuk PC ini (cek offline)."""

    def __init__(self, state_dir, cfg, pin_fn=None, tenant_fn=None, log_fn=print, pin=None):
        self.state_dir = state_dir
        self.path = os.path.join(state_dir, "uninstall_codes.json")
        self.used_path = os.path.join(state_dir, "uninstall_used.json")
        self.pending_path = os.path.join(state_dir, "uninstall_pending.jsonl")
        self.log = log_fn
        # pin=... (CAKRA-84): pin dari config mesin, menggantikan pin di cfg ini
        raw_pin = cfg.get("policy_key_sha256") if pin is None else pin
        self.pin = str(raw_pin or "").strip().lower()
        self.pin_fn = pin_fn or (lambda: "")
        self.tenant_fn = tenant_fn or (lambda: "")
        self.current = None
        self.state = "none"     # none | applied | rejected
        self.error = ""
        self._load()

    @property
    def version(self):
        return int(self.current["version"]) if self.current else 0

    def expected_pin(self):
        for cand in (self.pin, str(self.pin_fn() or "").lower(),
                     (self.current or {}).get("key_sha256")):
            if cand:
                return str(cand).lower()
        return ""

    def _verify(self, payload_b64, sig, pub, key_sha, tenant, min_version):
        if not payload_b64 or not sig or not isinstance(pub, dict) or not pub:
            raise PolicyRejected("daftar kode tidak bertanda tangan")
        fp = key_fingerprint(pub)
        if key_sha and str(key_sha).lower() != fp:
            raise PolicyRejected("sidik jari kunci tidak cocok")
        pin = self.expected_pin()
        if pin and fp != pin:
            raise PolicyRejected("kunci panel berbeda dari kunci yang di-pin")
        check_pubkey(pub)
        try:
            raw = base64.b64decode(payload_b64, validate=True)
        except Exception:
            raise PolicyRejected("payload rusak")
        if not rsa_verify_sha256(raw, sig, pub):
            raise PolicyRejected("tanda tangan tidak valid")
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            raise PolicyRejected("payload bukan JSON")
        check_body(body)
        ver = body.get("version")
        if not isinstance(ver, int) or isinstance(ver, bool) or ver < 1:
            raise PolicyRejected("versi tidak valid")
        cur = self.current or {}
        same_pc = cur.get("body", {}).get("token_id") == body.get("token_id")
        if same_pc and ver < min_version:   # token baru (pasang ulang) mulai dari 1 lagi
            raise PolicyRejected("versi %d lebih lama dari %d" % (ver, min_version))
        want = cur.get("tenant") or self.tenant_fn() or tenant
        if want and body.get("tenant") != want:
            raise PolicyRejected("tenant daftar kode tidak cocok")
        return {"version": ver, "tenant": body.get("tenant"), "key_sha256": fp, "body": body,
                "payload": payload_b64, "signature": sig, "pubkey": pub}

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                saved = json.load(f)
        except FileNotFoundError:
            return
        except Exception as e:
            self.log("[uninstall] uninstall_codes.json tidak terbaca: %s" % e)
            return
        try:
            self.current = self._verify(saved.get("payload"), saved.get("signature"),
                                        saved.get("pubkey"), saved.get("key_sha256"), None, 0)
            self.state = "applied"
        except PolicyRejected as e:
            self.log("[uninstall] daftar kode tersimpan ditolak (%s)" % e)
            self.current = None

    def offer(self, scfg, tenant=""):
        """True bila daftar yang lebih baru dan valid disimpan."""
        if not (scfg or {}).get("uninstall_payload"):
            return False      # panel lama / tanpa kunci: daftar terakhir tetap dipakai
        try:
            announced = int(scfg.get("uninstall_version") or 0)
        except (TypeError, ValueError):
            announced = -1
        if self.current and announced == self.version:
            return False
        try:
            new = self._verify(scfg.get("uninstall_payload"), scfg.get("uninstall_signature"),
                               scfg.get("uninstall_pubkey"), scfg.get("uninstall_key_sha256"),
                               tenant or None, self.version + 1)
        except PolicyRejected as e:
            self.state, self.error = "rejected", str(e)
            self.log("[uninstall] daftar kode DITOLAK: %s" % e)
            return False
        tmp = self.path + ".tmp"
        try:
            os.makedirs(self.state_dir, exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({k: new[k] for k in ("version", "tenant", "key_sha256", "payload",
                                               "signature", "pubkey")}, f)
            os.replace(tmp, self.path)
        except Exception as e:
            self.log("[uninstall] gagal menyimpan uninstall_codes.json: %s" % e)
        self.current, self.state, self.error = new, "applied", ""
        return True

    # ── cek offline ─────────────────────────────────────────────────────
    def _used(self):
        try:
            with open(self.used_path, "r", encoding="utf-8") as f:
                return {int(x) for x in json.load(f)}
        except Exception:
            return set()

    def consume(self, n):
        used = self._used() | {int(n)}
        try:
            with open(self.used_path, "w", encoding="utf-8") as f:
                json.dump(sorted(used)[-100:], f)
        except Exception as e:
            self.log("[uninstall] tanda kode terpakai tidak tersimpan: %s" % e)

    def proof(self, raw, n):
        body = (self.current or {}).get("body") or {}
        return report_proof(body.get("tenant") or "", body.get("token_id") or 0, n, normalize(raw))

    def check(self, raw, now=None):
        """(ok, n, alasan) tanpa panel."""
        if not self.current:
            return False, 0, "daftar kode offline belum ada (PC belum pernah menarik config)"
        code = normalize(raw)
        if not code:
            return False, 0, "format kode salah"
        body = self.current["body"]
        now = time.time() if now is None else now
        used = self._used()
        for it in body.get("codes") or []:
            want = code_hash(body["tenant"], body["token_id"], it["n"], code)
            if hmac.compare_digest(want, str(it["sha256"])):
                if it["n"] in used:
                    return False, it["n"], "kode sudah dipakai"
                exp = it.get("expires_at")
                if isinstance(exp, (int, float)) and exp and exp < now:
                    return False, it["n"], "kode kedaluwarsa"
                return True, it["n"], ""
        return False, 0, "kode uninstall salah"

    # ── laporan ke panel ────────────────────────────────────────────────
    def queue(self, item):
        try:
            os.makedirs(self.state_dir, exist_ok=True)
            lines = []
            if os.path.exists(self.pending_path):
                with open(self.pending_path, "r", encoding="utf-8") as f:
                    lines = [ln for ln in f.read().splitlines() if ln.strip()]
            lines = (lines + [json.dumps(item)])[-PENDING_MAX:]
            with open(self.pending_path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
        except Exception as e:
            self.log("[uninstall] antrean laporan tidak tersimpan: %s" % e)

    def flush(self, shipper):
        """Kirim hasil cek offline ke panel. Jumlah yang terkirim; tidak pernah raise."""
        if shipper is None or not os.path.exists(self.pending_path):
            return 0
        try:
            with open(self.pending_path, "r", encoding="utf-8") as f:
                items = [json.loads(ln) for ln in f.read().splitlines() if ln.strip()]
        except Exception as e:
            self.log("[uninstall] antrean laporan rusak, dibuang: %s" % e)
            items = []
        if items:
            ok, status, _body = shipper._request("POST", "/api/dlp/agent/uninstall/report",
                                                 {"items": items[:50]}, timeout=15)
            if not ok:
                if status in (400, 404, 413, 422):   # panel lama / laporan tidak diterima
                    self.log("[uninstall] laporan ditolak panel (HTTP %s), dibuang" % status)
                else:
                    return 0
            rest = items[50:]
        else:
            rest = []
        try:
            if rest:
                with open(self.pending_path, "w", encoding="utf-8") as f:
                    f.write("\n".join(json.dumps(x) for x in rest) + "\n")
            else:
                os.remove(self.pending_path)
        except Exception:
            pass
        return len(items) - len(rest)


def _log_line(state_dir, text):
    try:
        path = os.path.join(state_dir, "logs", "uninstall.log")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write("[%s] %s\n" % (datetime.now().isoformat(timespec="seconds"), text))
    except Exception:
        pass


def _whoami():
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USERNAME") or ""


def check_online(cfg, code, user, shipper_cls=None, info=None):
    """('ok'|'refused'|'offline', alasan). info (dict) menerima nomor kode `n`."""
    if not cfg.get("panel_url") or not cfg.get("dlp_token"):
        return "offline", "config tanpa panel/token"
    if shipper_cls is None:
        from cakra_shipper import CakraShipper as shipper_cls
    # Folder sementara: antrean daemon yang masih jalan tidak disentuh.
    tmp = tempfile.mkdtemp(prefix="cakra-uninstall-")
    try:
        sh = shipper_cls(cfg, tmp, log_fn=lambda *a: None)
        ok, status, body = sh._request("POST", "/api/dlp/agent/uninstall",
                                       {"code": code, "user": user}, timeout=15)
    except Exception as e:
        return "offline", "panel tidak bisa dihubungi (%s)" % e
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    try:
        data = json.loads(body) if body else {}
    except Exception:
        data = {}
    if ok and data.get("ok"):
        if isinstance(info, dict) and isinstance(data.get("n"), int):
            info["n"] = data["n"]
        return "ok", ""
    if isinstance(data, dict) and data.get("refused"):
        return "refused", str(data.get("detail") or "kode ditolak panel")
    return "offline", "panel tidak menjawab (HTTP %s)" % (status or "-")


def verify(configs, code, user="", shipper_cls=None, log_fn=print):
    """Periksa kode untuk instalasi dengan config `configs` (config pertama yang
    terbaca dipakai untuk cek online; semua folder state dicek offline).
    Mengembalikan (exit_code, pesan)."""
    loaded = []
    for path in configs:
        try:
            with open(path, "r", encoding="utf-8-sig") as f:
                cfg = json.load(f)
        except Exception:
            continue
        loaded.append((path, cfg, state_dir_of(path, cfg)))
    if not loaded:
        return EXIT_ERROR, "config agen tidak terbaca"
    _path, cfg, state = loaded[0]
    # CAKRA-84 (N16): config pertama = config mesin (Program Files / /etc, folder
    # admin). Pin-nya (atau kunci daftar yang tersimpan di folder state mesin)
    # dipakai untuk SEMUA folder state; config-user.json tidak bisa mengubahnya.
    machine = CodeStore(state, cfg, log_fn=lambda *a: None)
    machine_pin = machine.pin or (machine.current or {}).get("key_sha256") or ""
    reason = "" if normalize(code) else (
        "format kode salah" if str(code or "").strip() else "kode uninstall kosong")
    if not reason:
        info = {}
        result, why = check_online(cfg, normalize(code), user, shipper_cls, info)
        if result == "ok":
            if isinstance(info.get("n"), int):   # N19: kode online juga habis di daftar lokal
                for _p, c, st in loaded:
                    try:
                        CodeStore(st, c, log_fn=lambda *a: None).consume(info["n"])
                    except Exception:
                        pass
            _log_line(state, "uninstall DIIZINKAN (online) user=%s" % user)
            return EXIT_OK, "kode diterima panel"
        if result == "refused":
            _log_line(state, "uninstall DITOLAK (online) user=%s: %s" % (user, why))
            return EXIT_REFUSED, why     # panel sudah mencatat + membuat alert
        log_fn("[uninstall] %s; cek offline" % why)
        reason, have_list = "", False
        for i, (_p, c, st) in enumerate(loaded):
            if i == 0:
                store = machine
            elif not machine_pin:
                continue     # tanpa pin mesin, daftar di folder pengguna tidak dipercaya
            else:
                store = CodeStore(st, c, log_fn=lambda *a: None, pin=machine_pin)
            ok, n, why2 = store.check(code)
            if ok:
                store.consume(n)
                store.queue({"result": "ok", "n": n, "ts": time.time(), "user": user,
                             "proof": store.proof(code, n)})
                _log_line(st, "uninstall DIIZINKAN (offline, kode #%d) user=%s" % (n, user))
                return EXIT_OK, "kode cocok dengan daftar offline"
            if store.current is not None:
                have_list = True
                if not reason or why2 != "kode uninstall salah":
                    reason = why2
        if not have_list:
            reason = "panel tidak terjangkau dan daftar kode offline belum ada di PC ini"
    machine.queue({"result": "refused", "reason": reason, "ts": time.time(), "user": user})
    _log_line(state, "uninstall DITOLAK (offline) user=%s: %s" % (user, reason))
    return EXIT_REFUSED, reason


def main(argv=None):
    ap = argparse.ArgumentParser(description="Periksa kode uninstall agen DLP (CAKRA-66).")
    ap.add_argument("--config", action="append", default=[],
                    help="dlp_config.json instalasi (boleh lebih dari satu)")
    ap.add_argument("--code", default="", help="kode uninstall (lebih aman: env CAKRA_UNINSTALL_CODE)")
    ap.add_argument("--user", default="", help="nama pengguna yang mencoba (untuk laporan)")
    args = ap.parse_args(argv)
    code = args.code or os.environ.get("CAKRA_UNINSTALL_CODE", "")
    configs = args.config or [os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                           "dlp_config.json")]
    rc, msg = verify(configs, code, args.user or _whoami())
    print("[uninstall] %s: %s" % ("OK" if rc == EXIT_OK else "DITOLAK" if rc == EXIT_REFUSED
                                  else "GAGAL", msg))
    return rc


if __name__ == "__main__":
    sys.exit(main())
