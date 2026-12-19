#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 KEBIJAKAN AGENT DARI PANEL (CAKRA-35 agent 2.5.0, CAKRA-39 agent 2.6.0)
==============================================================================

Panel Cakra menyimpan satu kebijakan per perusahaan (tenant): saluran yang
dipantau, folder yang dipantau dan yang dikecualikan, jenis file, batas ukuran,
interval scan, serta daftar tujuan prevent/report. Agent menariknya bersama
GET /api/dlp/agent/config, jadi PowerShell hanya dibutuhkan untuk instalasi.

Pengamanan (sama seperti playbook):
  - payload ditandatangani server (RS256); tanpa tanda tangan / rusak -> ditolak
  - kunci server di-pin: policy_key_sha256 di dlp_config.json, atau kunci yang
    pertama kali diterima (disimpan di state/policy.json)
  - versi harus lebih baru dari yang sedang berjalan (replay versi lama ditolak)
  - tenant harus sama dengan tenant token dan kebijakan sebelumnya
  - isi divalidasi ulang di agent; nilai di luar batas -> ditolak
Setiap penolakan: kebijakan terakhir yang valid tetap dipakai. Panel tidak
terjangkau: kebijakan terakhir yang valid tetap dipakai. Belum pernah ada
kebijakan dari panel: nilai di dlp_config.json yang dipakai.

Sejak 2.6.0 (CAKRA-39) kebijakan juga membawa pengaturan pipeline deteksi:
path_exclusions (folder + alasan), source_code_skip, confidence_min,
confidence_strong, dedup_window_seconds, per_file_timeout_seconds,
cpu_max_percent, audit_mode, fail_mode, audit_hosts. Semua opsional: panel
lama tidak mengirimnya dan nilai bawaan kontrak yang dipakai.

Sejak CAKRA-81: encrypt_destinations + encrypt_labels (tujuan dan label yang
dienkripsi menjadi <nama>.cakra) dan, di body bertanda tangan, kunci publik
tenant `encryption`. Agent lama mengabaikannya; tujuan itu juga ada di daftar
report, jadi agent lama tetap melapor.

Sejak CAKRA-67: chat_apps = {"action": block|report|local|off, "processes":
[nama exe]} untuk aplikasi chat desktop (WhatsApp Desktop, Zoom). Kunci terpisah
dari prevent/report_destinations supaya agent lama (yang menolak tujuan tak
dikenal di daftar itu) tetap menerima kebijakan.
Sejak CAKRA-68: `watermark` (watermark layar, dipakai task cakra_watermark.py).
Isinya divalidasi cakra_watermark.check_policy; salah -> seluruh kebijakan ditolak.

Yang TIDAK diatur dari panel (tetap di installer): alamat panel, token,
pin TLS, scheduled task Windows, uninstall.
==============================================================================
"""

import base64
import copy
import hashlib
import json
import os
import re
import sys

from cakra_shipper import rsa_verify_sha256

SCHEMA = 1
CHANNELS = ("clipboard", "removable", "print", "cloud", "network", "local")
BLOCKABLE = ("removable", "clipboard", "print")
# CAKRA-81: tujuan yang bisa "Enkripsi" (file diganti <nama>.cakra).
ENCRYPTABLE = ("removable", "cloud", "network", "local")
ENCRYPT_KEYS = ("encrypt_destinations", "encrypt_labels")
# CAKRA-67: aplikasi chat desktop
CHAT_ACTIONS = ("block", "report", "local", "off")
MAX_CHAT_PROCESSES = 20
_PROC_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}\.exe$", re.I)
_LABEL_OK = re.compile(r"^[A-Za-z][A-Za-z0-9 _-]{0,39}$")
PATH_KEYS = ("watch_paths", "allowed_paths", "cloud_paths", "network_paths")
MAX_PATHS = 50
MAX_PATH_LEN = 260
MAX_TYPES = 64
MAX_FILE_MB = (1, 100)
SCAN_INTERVAL = (30, 3600)
_EXT_OK = re.compile(r"^\.[a-z0-9]{1,10}$")
# CAKRA-39: kunci pipeline deteksi (semua opsional di kebijakan).
PIPELINE_KEYS = ("path_exclusions", "source_code_skip", "confidence_min",
                 "confidence_strong", "dedup_window_seconds", "per_file_timeout_seconds",
                 "cpu_max_percent", "audit_mode", "fail_mode", "audit_hosts")
FAIL_ACTIVITIES = ("default",) + CHANNELS
MAX_EXCLUSIONS = 50
MAX_AUDIT_HOSTS = 500
MAX_SKIP_EXTS = 64
_HOST_OK = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
# Kunci dlp_config.json yang boleh ditimpa kebijakan panel.
MANAGED_KEYS = ("watch_paths", "cloud_paths", "network_paths", "allowed_paths",
                "file_extensions_to_scan", "max_file_mb", "policy_channels",
                "policy_scan_interval", "server_prevent_destinations",
                "server_report_destinations") + PIPELINE_KEYS + ENCRYPT_KEYS + (
                    "encryption_key", "chat_apps")


MIN_KEY_BITS = 2048
MIN_EXPONENT = 65537
HIGH_WATER_REG = r"SOFTWARE\CakraDlp"


class PolicyRejected(Exception):
    """Kebijakan dari panel tidak dipakai; pesan dikirim balik ke panel."""


def key_fingerprint(pub):
    """Sama dengan dlp_playbooks.key_fingerprint() di server."""
    return hashlib.sha256(("%s.%s" % (pub.get("n", ""), pub.get("e", ""))).encode()).hexdigest()


def check_pubkey(pub):
    """CAKRA-40 M4: tolak kunci lemah (modulus < 2048 bit, eksponen kecil/genap)."""
    try:
        n = int.from_bytes(base64.b64decode(pub["n"]), "big")
        e = int.from_bytes(base64.b64decode(pub["e"]), "big")
    except Exception:
        raise PolicyRejected("kunci panel tidak terbaca")
    if n.bit_length() < MIN_KEY_BITS:
        raise PolicyRejected("kunci panel terlalu pendek (< %d bit)" % MIN_KEY_BITS)
    if e < MIN_EXPONENT or e % 2 == 0:
        raise PolicyRejected("eksponen kunci panel tidak aman")


def panel_id(url):
    """scheme://host[:port] of the panel, lower case: what the high-water mark is bound to."""
    m = re.match(r"^\s*(https?://[^/\s?#]+)", str(url or ""), re.I)
    return m.group(1).lower() if m else ""


class HighWater:
    """CAKRA-40 M4: versi kebijakan tertinggi yang pernah diterima, disimpan
    di tempat kedua di luar state/policy.json: registry HKLM (hanya admin yang
    bisa menulis) di Windows, file policy.highwater di folder induk state di
    tempat lain. Menghapus state/policy.json atau memasang ulang agent tidak
    lagi mengembalikan versi ke 0. Gagal baca/tulis = tanpa perlindungan ini,
    agent tetap jalan."""

    def __init__(self, state_dir, log_fn=print, name="policy.highwater",
                 reg_value="PolicyHighWater"):
        # CAKRA-63: the USB policy set keeps its own mark (policyset.highwater,
        # PolicySetHighWater) so the two version counters never mix.
        self.log = log_fn
        self.reg_value = reg_value
        self.file = os.path.join(os.path.dirname(os.path.abspath(state_dir)), name)

    def read(self):
        raw = None
        if sys.platform == "win32":
            try:
                import winreg
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, HIGH_WATER_REG) as k:
                    raw = winreg.QueryValueEx(k, self.reg_value)[0]
            except Exception:
                raw = None
        if raw is None:
            try:
                with open(self.file, "r", encoding="utf-8") as f:
                    raw = f.read()
            except Exception:
                return {}
        try:
            d = json.loads(raw)
            ver = int(d.get("version"))
            if ver < 1:
                return {}
            return {"version": ver, "tenant": d.get("tenant"),
                    "key_sha256": str(d.get("key_sha256") or "").lower(),
                    "panel": str(d.get("panel") or "")}
        except Exception:
            return {}

    def write(self, version, tenant, key_sha, panel=""):
        raw = json.dumps({"version": int(version), "tenant": tenant, "key_sha256": key_sha,
                          "panel": panel})
        ok = False
        if sys.platform == "win32":
            try:
                import winreg
                with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, HIGH_WATER_REG, 0,
                                        winreg.KEY_SET_VALUE) as k:
                    winreg.SetValueEx(k, self.reg_value, 0, winreg.REG_SZ, raw)
                ok = True
            except Exception as e:
                self.log("[policy] registry HKLM tidak bisa ditulis: %s" % e)
        try:
            tmp = self.file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(raw)
            os.replace(tmp, self.file)
            ok = True
        except Exception as e:
            if not ok:
                self.log("[policy] tanda versi tertinggi tidak tersimpan: %s" % e)


def check_policy(pol):
    """Validasi isi kebijakan di sisi agent (server juga memvalidasi)."""
    if not isinstance(pol, dict):
        raise PolicyRejected("isi kebijakan bukan objek")
    ch = pol.get("channels")
    if not isinstance(ch, dict) or set(ch) - set(CHANNELS) or \
            not all(isinstance(ch.get(n), bool) for n in CHANNELS):
        raise PolicyRejected("channels tidak valid")
    if not any(ch.values()):
        raise PolicyRejected("semua saluran mati")
    for key in PATH_KEYS:
        items = pol.get(key)
        if not isinstance(items, list) or len(items) > MAX_PATHS:
            raise PolicyRejected("%s tidak valid" % key)
        for p in items:
            if not isinstance(p, str) or not p.strip() or len(p) > MAX_PATH_LEN \
                    or any(ord(c) < 32 for c in p) or ".." in re.split(r"[\\/]", p):
                raise PolicyRejected("%s berisi folder tidak valid" % key)
    types = pol.get("file_types")
    if not isinstance(types, list) or not types or len(types) > MAX_TYPES or \
            not all(isinstance(t, str) and _EXT_OK.match(t) for t in types):
        raise PolicyRejected("file_types tidak valid")
    for key, (low, high) in (("max_file_mb", MAX_FILE_MB), ("scan_interval", SCAN_INTERVAL)):
        v = pol.get(key)
        if not isinstance(v, int) or isinstance(v, bool) or not low <= v <= high:
            raise PolicyRejected("%s di luar batas" % key)
    prevent, report = pol.get("prevent_destinations"), pol.get("report_destinations")
    if not isinstance(prevent, list) or not all(d in BLOCKABLE for d in prevent):
        raise PolicyRejected("prevent_destinations tidak valid")
    if not isinstance(report, list) or not all(d in CHANNELS for d in report):
        raise PolicyRejected("report_destinations tidak valid")
    check_pipeline(pol)
    check_encrypt(pol)
    check_chat_apps(pol)
    if "watermark" in pol:   # CAKRA-68
        try:
            import cakra_watermark
            cakra_watermark.check_policy(pol["watermark"])
        except ImportError:
            pass
        except ValueError as e:
            raise PolicyRejected(str(e))
    return pol


def check_chat_apps(pol):
    """CAKRA-67: aplikasi chat desktop (opsional; panel lama tidak mengirimnya)."""
    if "chat_apps" not in pol:
        return
    ca = pol["chat_apps"]
    if not isinstance(ca, dict) or set(ca) - {"action", "processes"}:
        raise PolicyRejected("chat_apps tidak valid")
    if ca.get("action") not in CHAT_ACTIONS:
        raise PolicyRejected("chat_apps.action tidak valid")
    procs = ca.get("processes", [])
    if not isinstance(procs, list) or len(procs) > MAX_CHAT_PROCESSES or \
            not all(isinstance(p, str) and _PROC_OK.match(p) for p in procs):
        raise PolicyRejected("chat_apps.processes tidak valid")


def check_encrypt(pol):
    """CAKRA-81: kunci enkripsi (opsional; panel lama tidak mengirimnya)."""
    if "encrypt_destinations" in pol:
        dests = pol["encrypt_destinations"]
        if not isinstance(dests, list) or not all(d in ENCRYPTABLE for d in dests):
            raise PolicyRejected("encrypt_destinations tidak valid")
        if set(dests) & set(pol.get("prevent_destinations") or []):
            raise PolicyRejected("encrypt_destinations bentrok dengan prevent_destinations")
    if "encrypt_labels" in pol:
        labels = pol["encrypt_labels"]
        if not isinstance(labels, list) or len(labels) > 16 or \
                not all(isinstance(x, str) and _LABEL_OK.match(x) for x in labels):
            raise PolicyRejected("encrypt_labels tidak valid")


def check_encryption(body, policy):
    """Kunci publik tenant di body kebijakan (CAKRA-81). None bila tidak ada.
    Kunci yang ada tapi rusak/lemah/milik tenant lain -> seluruh kebijakan ditolak."""
    info = body.get("encryption")
    if info is None:
        return None
    try:
        import cakra_encrypt
        out = cakra_encrypt.check_key_info(info)
    except PolicyRejected:
        raise
    except Exception as e:
        raise PolicyRejected("kunci enkripsi: %s" % e)
    if out["tenant"] != body.get("tenant"):
        raise PolicyRejected("kunci enkripsi milik tenant lain")
    return out


def _path_ok(p):
    return isinstance(p, str) and p.strip() and len(p) <= MAX_PATH_LEN \
        and not any(ord(c) < 32 for c in p) and ".." not in re.split(r"[\\/]", p)


def _number(pol, key, low, high, kind=float):
    v = pol[key]
    if isinstance(v, bool) or not isinstance(v, (int, float)) or \
            (kind is int and not isinstance(v, int)) or not low <= v <= high:
        raise PolicyRejected("%s di luar batas" % key)
    return v


def check_pipeline(pol):
    """CAKRA-39: kunci pipeline deteksi. Kunci yang tidak ada = nilai bawaan."""
    if "path_exclusions" in pol:
        items = pol["path_exclusions"]
        if not isinstance(items, list) or len(items) > MAX_EXCLUSIONS:
            raise PolicyRejected("path_exclusions tidak valid")
        for it in items:
            if not isinstance(it, dict) or not _path_ok(it.get("path")):
                raise PolicyRejected("path_exclusions berisi folder tidak valid")
            reason = it.get("reason")
            if not isinstance(reason, str) or not 3 <= len(reason.strip()) <= 200:
                raise PolicyRejected("path_exclusions: alasan wajib (3-200 huruf)")
    if "source_code_skip" in pol:
        sk = pol["source_code_skip"]
        if not isinstance(sk, dict) or not isinstance(sk.get("enabled"), bool):
            raise PolicyRejected("source_code_skip tidak valid")
        exts = sk.get("extensions", [])
        if not isinstance(exts, list) or len(exts) > MAX_SKIP_EXTS or \
                not all(isinstance(e, str) and _EXT_OK.match(e) for e in exts):
            raise PolicyRejected("source_code_skip.extensions tidak valid")
        reason = sk.get("reason")
        if sk["enabled"] and (not isinstance(reason, str) or not 3 <= len(reason.strip()) <= 200):
            raise PolicyRejected("source_code_skip: alasan wajib bila aktif")
    if "confidence_min" in pol:
        _number(pol, "confidence_min", 0.50, 0.99)
    if "confidence_strong" in pol:
        _number(pol, "confidence_strong", float(pol.get("confidence_min", 0.90)), 1.0)
    for key, low, high in (("dedup_window_seconds", 60, 86400),
                           ("per_file_timeout_seconds", 1, 120),
                           ("cpu_max_percent", 5, 90)):
        if key in pol:
            _number(pol, key, low, high, int)
    if "audit_mode" in pol and not isinstance(pol["audit_mode"], bool):
        raise PolicyRejected("audit_mode tidak valid")
    if "fail_mode" in pol:
        fm = pol["fail_mode"]
        if not isinstance(fm, dict) or set(fm) - set(FAIL_ACTIVITIES) or \
                not all(v in ("open", "closed") for v in fm.values()):
            raise PolicyRejected("fail_mode tidak valid")
    if "audit_hosts" in pol:
        hosts = pol["audit_hosts"]
        if not isinstance(hosts, list) or len(hosts) > MAX_AUDIT_HOSTS or \
                not all(isinstance(h, str) and _HOST_OK.match(h) for h in hosts):
            raise PolicyRejected("audit_hosts tidak valid")


def _expand(path):
    return os.path.expanduser(os.path.expandvars(path))


def apply_to_config(config, local, pol, encryption=None):
    """Kebijakan + nilai lokal -> config baru. Daftar folder kosong di panel
    berarti: pakai folder dari dlp_config.json. `encryption`: kunci publik
    tenant (CAKRA-81), hanya dari kebijakan bertanda tangan."""
    out = dict(config)
    for key in MANAGED_KEYS:  # mulai dari nilai lokal, lalu timpa
        if key in local:
            out[key] = copy.deepcopy(local[key])
        else:
            out.pop(key, None)
    if pol is None:
        return out
    for key in ("watch_paths", "cloud_paths", "network_paths"):
        if pol[key]:
            out[key] = [_expand(p) for p in pol[key]]
    out["allowed_paths"] = [_expand(p) for p in pol["allowed_paths"]]
    out["file_extensions_to_scan"] = list(pol["file_types"])
    out["max_file_mb"] = pol["max_file_mb"]
    out["policy_channels"] = dict(pol["channels"])
    out["policy_scan_interval"] = pol["scan_interval"]
    out["server_prevent_destinations"] = list(pol["prevent_destinations"])
    out["server_report_destinations"] = list(pol["report_destinations"])
    for key in PIPELINE_KEYS:   # CAKRA-39; tidak ada di kebijakan = nilai lokal
        if key not in pol:
            continue
        if key == "path_exclusions":
            out[key] = [{"path": _expand(it["path"]), "reason": it["reason"].strip()}
                        for it in pol[key]]
        else:
            out[key] = copy.deepcopy(pol[key])
    for key in ENCRYPT_KEYS:    # CAKRA-81
        if key in pol:
            out[key] = list(pol[key])
    if "chat_apps" in pol:      # CAKRA-67
        out["chat_apps"] = copy.deepcopy(pol["chat_apps"])
    out.pop("encryption_key", None)   # kunci hanya dari panel, tidak dari file lokal
    if encryption:
        out["encryption_key"] = dict(encryption)
    return out


class PolicyStore:
    """Kebijakan terakhir yang valid, di state/policy.json (payload bertanda
    tangan disimpan apa adanya dan diverifikasi ulang saat start)."""

    def __init__(self, state_dir, cfg, log_fn=print, reg_value="PolicyHighWater"):
        # reg_value (CAKRA-68): a user-session store keeps its own HKLM mark name
        self.path = os.path.join(state_dir, "policy.json")
        self.pin = str(cfg.get("policy_key_sha256") or "").strip().lower()
        self.log = log_fn
        self.current = None   # {"version","tenant","key_sha256","policy",...}
        self.state = "local"  # local | applied | rejected
        self.error = ""
        self.panel = panel_id(cfg.get("panel_url"))
        self.high = HighWater(state_dir, log_fn, reg_value=reg_value)
        self.floor = self._own_floor(self.high.read())
        self._load()

    def _own_floor(self, floor):
        """The high-water mark only binds the panel and key it came from. An admin who
        points the agent at another panel (panel_url in Program Files, admin only) or
        installs another -PolicyKeyPin starts clean; otherwise a reinstalled PC would
        refuse every policy of its new panel as an old version or a foreign key."""
        if not floor:
            return {}
        if floor.get("panel") and floor["panel"] != self.panel:
            self.log("[policy] tanda versi dari panel lain diabaikan")
            return {}
        if self.pin and floor.get("key_sha256") and floor["key_sha256"] != self.pin:
            self.log("[policy] tanda versi dari kunci lain diabaikan (pin baru)")
            return {}
        return floor

    @property
    def version(self):
        return int(self.current["version"]) if self.current else 0

    @property
    def policy(self):
        return self.current["policy"] if self.current else None

    @property
    def encryption(self):
        """CAKRA-81: kunci publik tenant dari kebijakan yang berjalan, atau None."""
        return (self.current or {}).get("encryption")

    def trusted_key(self):
        """CAKRA-71: sidik jari kunci panel yang dipercaya (pin install, kunci kebijakan
        yang berjalan, atau tanda versi). Kosong = belum ada (pertama kali)."""
        return (self.pin or (self.current or {}).get("key_sha256")
                or self.floor.get("key_sha256") or "")

    def headers(self):
        """Dikirim saat config pull supaya panel tahu versi yang berjalan."""
        err = re.sub(r"[^\x20-\x7e]", "?", self.error)[:200]
        out = {"X-Cakra-Policy-Version": str(self.version),
               "X-Cakra-Policy-State": self.state}
        if err:
            out["X-Cakra-Policy-Error"] = err
        return out

    # ------------------------------------------------------------------
    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                saved = json.load(f)
        except FileNotFoundError:
            return
        except Exception as e:
            self.log("[policy] state/policy.json tidak terbaca: %s" % e)
            return
        try:
            self.current = self._verify(saved.get("payload"), saved.get("signature"),
                                        saved.get("pubkey"), saved.get("key_sha256"),
                                        saved.get("tenant"),
                                        # CAKRA-71: same floor as offer(); a self-signed or
                                        # older state/policy.json is not accepted at start.
                                        pinned=self.pin or self.floor.get("key_sha256") or None,
                                        min_version=max(0, int(self.floor.get("version", 0) or 0) - 1),
                                        last_tenant=self.floor.get("tenant") or None)
            self.state = "applied"
        except PolicyRejected as e:
            self.log("[policy] kebijakan tersimpan ditolak (%s); pakai file lokal" % e)
            self.current = None

    def _verify(self, payload_b64, signature, pub, key_sha, tenant, pinned,
                min_version, last_tenant):
        if not payload_b64 or not signature or not isinstance(pub, dict) or not pub:
            raise PolicyRejected("kebijakan tidak bertanda tangan")
        fp = key_fingerprint(pub)
        if key_sha and str(key_sha).lower() != fp:
            raise PolicyRejected("sidik jari kunci tidak cocok")
        if pinned and fp != pinned:
            raise PolicyRejected("kunci panel berbeda dari kunci yang di-pin")
        try:
            raw = base64.b64decode(payload_b64, validate=True)
        except Exception:
            raise PolicyRejected("payload rusak")
        check_pubkey(pub)
        if not rsa_verify_sha256(raw, signature, pub):
            raise PolicyRejected("tanda tangan tidak valid")
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            raise PolicyRejected("payload bukan JSON")
        if not isinstance(body, dict) or body.get("schema") != SCHEMA:
            raise PolicyRejected("skema kebijakan tidak dikenal")
        version = body.get("version")
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise PolicyRejected("versi tidak valid")
        if version <= min_version:
            raise PolicyRejected("versi %d tidak lebih baru dari %d" % (version, min_version))
        if tenant is not None and body.get("tenant") != tenant:
            raise PolicyRejected("tenant kebijakan tidak cocok")
        if last_tenant is not None and body.get("tenant") != last_tenant:
            raise PolicyRejected("tenant berbeda dari kebijakan sebelumnya")
        pol = check_policy(body.get("policy"))
        encryption = check_encryption(body, pol)
        return {"version": version, "tenant": body.get("tenant"), "key_sha256": fp,
                "policy": pol, "payload": payload_b64, "signature": signature,
                "pubkey": pub, "encryption": encryption}

    def offer(self, scfg):
        """Kebijakan dari config pull. True bila versi baru diterapkan."""
        try:
            announced = int(scfg.get("policy_version") or 0)
        except (TypeError, ValueError):
            announced = -1
        if not scfg.get("policy_payload"):
            if announced == 0:
                return False  # panel belum punya kebijakan: tetap seperti sekarang
            return self._reject("kebijakan tidak bertanda tangan")
        if self.current and announced == self.version:
            if self.state == "rejected":  # panel kembali ke versi yang berjalan
                self.state, self.error = "applied", ""
            return False
        try:
            new = self._verify(
                scfg.get("policy_payload"), scfg.get("policy_signature"),
                scfg.get("policy_pubkey"), scfg.get("policy_key_sha256"),
                scfg.get("tenant"),
                pinned=self.pin or (self.current or {}).get("key_sha256")
                or self.floor.get("key_sha256") or None,
                min_version=max(self.version, self.floor.get("version", 0)),
                last_tenant=(self.current or {}).get("tenant") or self.floor.get("tenant"))
        except PolicyRejected as e:
            return self._reject(str(e))
        self._save(new)
        self.high.write(new["version"], new["tenant"], new["key_sha256"], self.panel)
        self.floor = {"version": new["version"], "tenant": new["tenant"],
                      "key_sha256": new["key_sha256"], "panel": self.panel}
        self.current, self.state, self.error = new, "applied", ""
        self.log("[policy] kebijakan versi %d diterapkan" % new["version"])
        return True

    def _reject(self, why):
        self.state, self.error = "rejected", why
        self.log("[policy] DITOLAK: %s; tetap pakai %s" % (
            why, "versi %d" % self.version if self.current else "file lokal"))
        return False

    def _save(self, new):
        keep = {k: new[k] for k in ("version", "tenant", "key_sha256", "payload",
                                    "signature", "pubkey")}
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(keep, f)
            os.replace(tmp, self.path)
        except Exception as e:
            self.log("[policy] gagal menyimpan state/policy.json: %s" % e)
