#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 UPDATE AGEN OTOMATIS (CAKRA-90, agen 2.14.0)
==============================================================================

Dua bagian:

1. Daemon (service root / SYSTEM, `Updater`): tiap tarik config panel membaca
   `update_payload` (entri update bertanda tangan RS256, kunci yang SAMA dengan
   kebijakan agen dan harus sudah dipercaya: pin install atau kunci kebijakan
   yang berjalan; tanpa kunci terpercaya entri ditolak, tidak ada TOFU untuk
   update). Entri terikat ke tenant + PC ini + seq; seq yang lebih kecil dari
   yang pernah diterima = replay, ditolak. Bila versi target berlaku untuk PC
   ini dan jendela pemeliharaan terbuka (setelah jeda acak per PC), paket
   diunduh dari panel sendiri (TLS dan pin yang sama dengan pengiriman event),
   dilanjutkan bila terputus (Range), dibatasi kecepatannya bila diminta, ke
   folder update milik root/SYSTEM, lalu diperiksa SHA-256 dan ukurannya.
   Paket yang cocok ditulis sebagai permintaan (request.json) dan tugas update
   terpisah dijalankan (systemd cakra-dlp-update.service, launchd
   com.cakra.dlp.update, task Windows CakraDlpUpdate).

2. Tugas update (`cakra_updater.py --run --config <dlp_config.json>`, root /
   SYSTEM, di luar sandbox service): memeriksa ulang paket, membongkarnya
   dengan aman (tanpa path absolut, "..", symlink, hardlink, device; batas
   jumlah dan ukuran), mencadangkan program yang berjalan (update/previous),
   menjalankan installer paket baru dalam mode upgrade (config, token, kunci,
   state tetap; tidak pernah mencopot agen), lalu menunggu laporan sehat dari
   agen baru (update/health.json, ditulis daemon baru setelah tarik config
   sukses). Tidak sehat dalam 10 menit / installer gagal -> program lama
   dipulihkan dari cadangan dan service dijalankan ulang. Hasil (ok, failed,
   rolled_back) dibaca daemon dan dilaporkan ke panel (X-Cakra-Update), panel
   membuat event + alert. Tugas ini juga jalan saat boot, jadi PC yang mati di
   tengah masa tunggu tetap dipulihkan.

Tidak pernah turun versi kecuali entri panel berisi action=rollback (bertanda
tangan, berlaku 7 hari). Percobaan yang gagal tidak diulang untuk seq yang sama.
==============================================================================
"""

import base64
import errno
import hashlib
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import threading
import time
import urllib.parse
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agent_policy import HighWater, PolicyRejected, check_pubkey, key_fingerprint  # noqa: E402
from cakra_shipper import rsa_verify_sha256  # noqa: E402

SCHEMA = 1
KIND = "agent_update"
ACTIONS = ("update", "rollback")
OS_KEYS = ("windows", "linux", "macos")
PKG_RE = {"windows": re.compile(r"^cakra-dlp-python-([0-9]{1,4}(?:\.[0-9]{1,4}){2})\.zip$"),
          "linux": re.compile(r"^cakra-dlp-linux-([0-9]{1,4}(?:\.[0-9]{1,4}){2})\.tar\.gz$"),
          "macos": re.compile(r"^cakra-dlp-macos-([0-9]{1,4}(?:\.[0-9]{1,4}){2})\.tar\.gz$")}
INSTALLER = {"windows": "Install-PythonAgent.ps1", "linux": "install-linux.sh",
             "macos": "install-macos.sh"}
REQUIRED = ("dlp_agent.py", "uninstall_guard.py", "cakra_updater.py", "agent_policy.py",
            "dlp_config.json")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_VERSION = re.compile(r"^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$")
_HHMM = re.compile(r"^([01][0-9]|2[0-3]):([0-5][0-9])$")
MAX_PACKAGE = 200 * 1024 * 1024
MAX_UNPACKED = 600 * 1024 * 1024
MAX_MEMBERS = 5000
HEALTH_SECONDS = 600            # 10 menit untuk laporan sehat agen baru
INSTALL_TIMEOUT = 20 * 60
MAX_ATTEMPTS = 3                # unduhan gagal: coba lagi, lalu "failed"
RETRY_SECONDS = 15 * 60
JOB_LOCK_STALE = 45 * 60
CLOCK_SKEW = 300
STATES = ("idle", "waiting", "downloading", "staged", "applying", "ok", "failed",
          "rolled_back", "refused")
# File runtime di folder program yang bukan bagian paket (tidak dicadangkan, tidak dihapus).
SKIP_DIRS = {"venv", "state", "data", "update", "logs", "__pycache__", "quarantine",
             "encrypted", "reports"}
_RUNTIME = re.compile(r"(^dlp_config\.json$|^config-user\.json$|^user-config\.json$|"
                      r"\.(db|db-wal|db-shm|db-journal|jsonl|log|key|tmp|part|pyc)$)", re.I)
TRIGGER = {"linux": ["systemctl", "start", "--no-block", "cakra-dlp-update.service"],
           "macos": ["/bin/launchctl", "kickstart", "system/com.cakra.dlp.update"],
           "windows": ["schtasks.exe", "/Run", "/TN", "CakraDlpUpdate"]}


class UpdateFailed(Exception):
    """Langkah update gagal; pesan dikirim ke panel (singkat, bahasa Indonesia)."""


def vt(v):
    try:
        return tuple(int(x) for x in str(v or "").strip().split("."))
    except ValueError:
        return ()


def os_key(platform=None):
    p = platform or sys.platform
    if p == "win32":
        return "windows"
    if p == "darwin":
        return "macos"
    return "linux"


def canon_host(raw):
    """Sama dengan usb_policy.canon_host / server dlp_token_bind.canon."""
    return re.sub(r"[^A-Za-z0-9._-]", "", str(raw or "").strip())[:64].split(".")[0].upper()


def now_ts():
    return time.time()


def _ascii(text, n=200):
    return re.sub(r"[^\x20-\x7e]", "?", str(text or ""))[:n]


def _write_json(path, obj, mode=0o600):
    tmp = "%s.%d.tmp" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
                 mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def _read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def secure_dir(path):
    """Folder update: dibuat 0700, bukan symlink, milik akun ini (root/SYSTEM).
    Di Windows izin diwarisi folder program (hanya SYSTEM + Administrators)."""
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(path)
    import stat as _st
    if _st.S_ISLNK(st.st_mode) or not _st.S_ISDIR(st.st_mode):
        raise UpdateFailed("folder update bukan folder biasa")
    if hasattr(os, "geteuid"):
        if st.st_uid != os.geteuid():
            raise UpdateFailed("folder update bukan milik agen")
        if st.st_mode & 0o022:
            os.chmod(path, 0o700)
    return path


def update_dir(state_dir):
    return os.path.join(os.path.dirname(os.path.abspath(state_dir)), "update")


# ── entri bertanda tangan ──────────────────────────────────────────────────
def check_window(w):
    if not isinstance(w, dict) or w.get("mode") not in ("window", "now"):
        raise PolicyRejected("jendela waktu tidak valid")
    for k in ("start", "end"):
        if not isinstance(w.get(k), str) or not _HHMM.match(w[k]):
            raise PolicyRejected("jam jendela tidak valid")
    for k, hi in (("jitter_minutes", 240), ("max_kbps", 1000000)):
        v = w.get(k, 0)
        if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= hi:
            raise PolicyRejected("%s tidak valid" % k)
    if not isinstance(w.get("weekends", False), bool):
        raise PolicyRejected("weekends tidak valid")
    return w


def check_body(body):
    if not isinstance(body, dict) or body.get("schema") != SCHEMA or body.get("kind") != KIND:
        raise PolicyRejected("bukan entri update agen")
    if body.get("action") not in ACTIONS:
        raise PolicyRejected("aksi update tidak dikenal")
    if not isinstance(body.get("version"), str) or not _VERSION.match(body["version"]):
        raise PolicyRejected("versi update tidak valid")
    for k in ("seq", "rollout_id", "issued_at", "expires_at"):
        v = body.get(k)
        if isinstance(v, bool) or not isinstance(v, int) or v < (1 if k != "issued_at" else 0):
            raise PolicyRejected("%s tidak valid" % k)
    pk = body.get("packages")
    if not isinstance(pk, dict) or not pk or set(pk) - set(OS_KEYS):
        raise PolicyRejected("daftar paket tidak valid")
    for osk, p in pk.items():
        if not isinstance(p, dict):
            raise PolicyRejected("paket %s tidak valid" % osk)
        m = PKG_RE[osk].match(str(p.get("file") or ""))
        if not m or m.group(1) != body["version"]:
            raise PolicyRejected("nama paket %s tidak cocok dengan versi" % osk)
        if not _HEX64.match(str(p.get("sha256") or "")):
            raise PolicyRejected("sha256 paket %s tidak valid" % osk)
        size = p.get("size")
        if isinstance(size, bool) or not isinstance(size, int) or not 0 < size <= MAX_PACKAGE:
            raise PolicyRejected("ukuran paket %s tidak valid" % osk)
    check_window(body.get("window"))
    return body


def verify_entry(scfg, pin, tenant, host, min_seq, now=None):
    """Entri dari config pull -> body yang sudah diperiksa. Raise PolicyRejected."""
    payload, sig = scfg.get("update_payload"), scfg.get("update_signature")
    pub = scfg.get("update_pubkey")
    if not payload or not sig or not isinstance(pub, dict) or not pub:
        raise PolicyRejected("entri update tidak bertanda tangan")
    if not pin:
        raise PolicyRejected("belum ada kunci panel terpercaya; update diabaikan")
    fp = key_fingerprint(pub)
    key_sha = str(scfg.get("update_key_sha256") or "").lower()
    if key_sha and key_sha != fp:
        raise PolicyRejected("sidik jari kunci tidak cocok")
    if fp != pin:
        raise PolicyRejected("kunci panel berbeda dari kunci yang di-pin")
    check_pubkey(pub)
    try:
        raw = base64.b64decode(payload, validate=True)
    except Exception:
        raise PolicyRejected("payload update rusak")
    if not rsa_verify_sha256(raw, sig, pub):
        raise PolicyRejected("tanda tangan update tidak valid")
    try:
        body = json.loads(raw.decode("utf-8"))
    except Exception:
        raise PolicyRejected("payload update bukan JSON")
    check_body(body)
    if str(body.get("key_sha256") or "").lower() != fp:
        raise PolicyRejected("entri update untuk kunci lain")
    if tenant and body.get("tenant") != tenant:
        raise PolicyRejected("entri update untuk tenant lain")
    if canon_host(body.get("host")) != canon_host(host):
        raise PolicyRejected("entri update untuk PC lain")
    if body["seq"] < min_seq:
        raise PolicyRejected("entri update lama (seq %d < %d)" % (body["seq"], min_seq))
    t = now_ts() if now is None else now
    if body["expires_at"] < t:
        raise PolicyRejected("entri update sudah kedaluwarsa")
    if body["issued_at"] > t + CLOCK_SKEW:
        raise PolicyRejected("entri update dari masa depan (jam PC salah?)")
    return body


def window_open(w, now=None):
    """Jam lokal PC. Akhir pekan (Sabtu, Minggu) terbuka penuh bila weekends."""
    if w.get("mode") == "now":
        return True
    t = time.localtime(now_ts() if now is None else now)
    if w.get("weekends") and t.tm_wday >= 5:
        return True
    mins = t.tm_hour * 60 + t.tm_min
    s = int(w["start"][:2]) * 60 + int(w["start"][3:])
    e = int(w["end"][:2]) * 60 + int(w["end"][3:])
    return s <= mins < e if s < e else (mins >= s or mins < e)


def decide(body, running, osk):
    """'update' | 'rollback' | '' (tidak ada yang dilakukan) + alasan."""
    tgt, cur = vt(body["version"]), vt(running)
    if osk not in body["packages"]:
        return "", "paket untuk %s tidak ada di rollout ini" % osk
    if body["action"] == "update":
        if not cur or tgt > cur:
            return "update", ""
        return "", "sudah versi %s" % running
    if cur and tgt < cur:
        return "rollback", ""
    return "", "sudah versi %s atau lebih lama" % running


# ── membongkar paket dengan aman ───────────────────────────────────────────
def _member_ok(name):
    n = name.replace("\\", "/")
    if not n or n.startswith("/") or re.match(r"^[A-Za-z]:", n) or "\x00" in n:
        return None
    parts = [p for p in n.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    return parts


def _new_file(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_BINARY", 0), 0o644)
    return os.fdopen(fd, "wb")


def _mkdirs(dest, parts):
    cur = dest
    for p in parts:
        cur = os.path.join(cur, p)
        try:
            os.mkdir(cur, 0o755)
        except FileExistsError:
            if os.path.islink(cur) or not os.path.isdir(cur):
                raise UpdateFailed("paket berisi path tidak aman")
    return cur


def safe_extract(archive, dest, max_members=MAX_MEMBERS, max_bytes=MAX_UNPACKED):
    """Bongkar .zip / .tar.gz ke `dest` (folder kosong). Hanya file biasa dan folder;
    path absolut, '..', symlink, hardlink, device -> UpdateFailed. Kembalikan root paket."""
    total, count, tops = 0, 0, set()
    if archive.endswith(".zip"):
        with zipfile.ZipFile(archive) as z:
            infos = z.infolist()
            if len(infos) > max_members:
                raise UpdateFailed("paket berisi terlalu banyak file")
            for info in infos:
                parts = _member_ok(info.filename)
                if parts is None:
                    raise UpdateFailed("paket berisi path tidak aman: %s" % _ascii(info.filename, 80))
                kind = (info.external_attr >> 16) & 0o170000
                if kind and kind not in (0o100000, 0o040000):
                    raise UpdateFailed("paket berisi link / file khusus: %s" % _ascii(info.filename, 80))
                tops.add(parts[0])
                if info.is_dir():
                    _mkdirs(dest, parts)
                    continue
                total += info.file_size
                count += 1
                if total > max_bytes:
                    raise UpdateFailed("isi paket terlalu besar")
                parent = _mkdirs(dest, parts[:-1])
                written = 0
                with z.open(info) as src, _new_file(os.path.join(parent, parts[-1])) as out:
                    for chunk in iter(lambda: src.read(1024 * 1024), b""):
                        written += len(chunk)
                        if written > info.file_size:
                            raise UpdateFailed("isi paket tidak sesuai ukurannya")
                        out.write(chunk)
    else:
        with tarfile.open(archive, "r:gz") as t:
            for m in t:
                count += 1
                if count > max_members:
                    raise UpdateFailed("paket berisi terlalu banyak file")
                parts = _member_ok(m.name)
                if parts is None:
                    raise UpdateFailed("paket berisi path tidak aman: %s" % _ascii(m.name, 80))
                if not (m.isfile() or m.isdir()):
                    raise UpdateFailed("paket berisi link / file khusus: %s" % _ascii(m.name, 80))
                tops.add(parts[0])
                if m.isdir():
                    _mkdirs(dest, parts)
                    continue
                total += m.size
                if total > max_bytes:
                    raise UpdateFailed("isi paket terlalu besar")
                parent = _mkdirs(dest, parts[:-1])
                src = t.extractfile(m)
                with _new_file(os.path.join(parent, parts[-1])) as out:
                    shutil.copyfileobj(src, out, 1024 * 1024)
                if m.mode & 0o111:
                    os.chmod(os.path.join(parent, parts[-1]), 0o755)
    if len(tops) == 1:
        only = os.path.join(dest, next(iter(tops)))
        if os.path.isdir(only) and not os.path.isfile(os.path.join(dest, "dlp_agent.py")):
            return only
    return dest


def check_package(root, version, osk):
    for f in REQUIRED + (INSTALLER[osk],):
        p = os.path.join(root, f)
        if os.path.islink(p) or not os.path.isfile(p):
            raise UpdateFailed("paket tidak lengkap: %s tidak ada" % f)
    cfg = _read_json(os.path.join(root, "dlp_config.json")) or {}
    if str(cfg.get("agent_version") or "") != version:
        raise UpdateFailed("versi di paket (%s) bukan %s" % (_ascii(cfg.get("agent_version"), 20),
                                                              version))
    return root


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


# ── file program: cadangan dan pemulihan ───────────────────────────────────
def program_files(app_dir):
    """Path relatif file program di folder agen (tanpa venv, state, config, log...)."""
    out = []
    for cur, dirs, files in os.walk(app_dir):
        rel_dir = os.path.relpath(cur, app_dir)
        if rel_dir == ".":
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        else:
            dirs[:] = [d for d in dirs if d != "__pycache__"]
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(cur, d))]
        for f in files:
            p = os.path.join(cur, f)
            if os.path.islink(p) or _RUNTIME.search(f):
                continue
            out.append(os.path.normpath(os.path.join(rel_dir, f)))
    return sorted(out)


def copy_tree_files(src_root, names, dst_root):
    for rel in names:
        src, dst = os.path.join(src_root, rel), os.path.join(dst_root, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if os.path.lexists(dst):
            os.unlink(dst)
        shutil.copy2(src, dst)


def backup(app_dir, dst, version):
    if os.path.lexists(dst):
        shutil.rmtree(dst)
    os.mkdir(dst, 0o700)
    names = program_files(app_dir)
    copy_tree_files(app_dir, names, os.path.join(dst, "files"))
    _write_json(os.path.join(dst, "backup.json"), {"version": version, "files": names,
                                                   "ts": int(now_ts())})
    return names


def restore(app_dir, src):
    meta = _read_json(os.path.join(src, "backup.json"))
    if not meta or not isinstance(meta.get("files"), list):
        raise UpdateFailed("cadangan versi lama tidak ada")
    for rel in program_files(app_dir):     # file versi baru keluar dulu
        try:
            os.unlink(os.path.join(app_dir, rel))
        except OSError:
            pass
    copy_tree_files(os.path.join(src, "files"), meta["files"], app_dir)
    return meta


def config_paths(config_path, osk=None):
    """Semua config agen yang menyimpan agent_version."""
    osk = osk or os_key()
    out = [config_path]
    etc = os.path.dirname(os.path.abspath(config_path))
    if osk in ("linux", "macos"):
        out.append(os.path.join(etc, "user-config.json"))
    else:
        users = os.path.join(os.environ.get("SystemDrive", "C:") + os.sep, "Users")
        try:
            for u in os.listdir(users):
                out.append(os.path.join(users, u, "AppData", "Local", "CakraDlp",
                                        "config-user.json"))
        except OSError:
            pass
    return [p for p in out if os.path.isfile(p) and not os.path.islink(p)]


def set_config_version(paths, version):
    """agent_version di config yang ada diganti; isi lain (token, pin, state) tetap."""
    done = []
    for p in paths:
        cfg = _read_json(p)
        if cfg is None:
            continue
        cfg["agent_version"] = version
        mode = os.stat(p).st_mode & 0o777
        tmp = "%s.%d.tmp" % (p, os.getpid())
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
        os.chmod(tmp, mode)
        os.replace(tmp, p)
        done.append(p)
    return done


# ── daemon ─────────────────────────────────────────────────────────────────
class Updater:
    """Bagian daemon: entri dari panel -> unduh -> periksa -> minta tugas update."""

    def __init__(self, cfg, state_dir, shipper=None, pin_fn=None, tenant_fn=None,
                 host=None, log_fn=print, trigger_fn=None, osk=None, rng=None,
                 background=True):
        self.cfg = cfg
        self.state_dir = state_dir
        self.dir = update_dir(state_dir)
        self.shipper = shipper
        self.pin = str(cfg.get("policy_key_sha256") or "").strip().lower()
        self.pin_fn = pin_fn or (lambda: "")
        self.tenant_fn = tenant_fn or (lambda: "")
        self.host = canon_host(host or socket.gethostname())
        self.log = log_fn
        self.osk = osk or os_key()
        self.rng = rng or random.SystemRandom()
        self.trigger_fn = trigger_fn or self._trigger
        self.background = background
        self.high = HighWater(state_dir, log_fn, name="update.highwater",
                              reg_value="UpdateHighWater")
        self._thread = None
        self._lock = threading.Lock()
        secure_dir(self.dir)
        self.st = _read_json(os.path.join(self.dir, "agent_state.json")) or {"state": "idle"}
        self._take_result()

    # status ----------------------------------------------------------------
    @property
    def running(self):
        return str(self.cfg.get("agent_version") or "")

    def _save(self):
        _write_json(os.path.join(self.dir, "agent_state.json"), self.st)

    def _set(self, state, detail="", **kw):
        with self._lock:
            self.st.update(kw)
            self.st["state"], self.st["detail"] = state, _ascii(detail)
            self.st["ts"] = int(now_ts())
            self._save()
        if detail:
            self.log("[update] %s: %s" % (state, detail))

    def headers(self):
        s = self.st
        out = {"X-Cakra-Update": "state=%s target=%s rollout=%d seq=%d" % (
            s.get("state", "idle"), s.get("target") or "-", int(s.get("rollout_id") or 0),
            int(s.get("seq") or 0))}
        if s.get("detail"):
            out["X-Cakra-Update-Detail"] = _ascii(s["detail"])
        return out

    def _take_result(self):
        """Hasil tugas update (ditulis root/SYSTEM) -> status yang dilaporkan."""
        p = os.path.join(self.dir, "result.json")
        res = _read_json(p)
        if not res:
            return
        state = res.get("result") if res.get("result") in ("ok", "failed", "rolled_back") \
            else "failed"
        self.st.update({"target": res.get("target"), "rollout_id": res.get("rollout_id"),
                        "seq": res.get("seq")})
        if state != "ok":   # seq ini tidak dicoba lagi
            self.st["failed_seq"] = res.get("seq")
        self._set(state, res.get("detail") or "")
        try:
            os.unlink(p)
        except OSError:
            pass

    def mark_healthy(self):
        """Dipanggil daemon setelah tarik config sukses: bukti agen versi ini sehat."""
        pend = _read_json(os.path.join(self.dir, "pending.json"))
        if not pend:
            return False
        _write_json(os.path.join(self.dir, "health.json"),
                    {"version": self.running, "ts": int(now_ts()), "pid": os.getpid()})
        return True

    # entri dari panel --------------------------------------------------------
    def expected_pin(self):
        for cand in (self.pin, str(self.pin_fn() or "").lower()):
            if cand:
                return cand
        return ""

    def floor(self):
        f = self.high.read()
        pin = self.expected_pin()
        if f.get("key_sha256") and pin and f["key_sha256"] != pin:
            return 0
        return int(f.get("version") or 0)

    def on_config(self, scfg, now=None):
        """Dipanggil tiap tarik config (daemon). Tidak pernah raise."""
        try:
            return self._on_config(scfg or {}, now)
        except Exception as e:  # noqa: BLE001
            self._set("failed", "update gagal: %s" % e)
            return self.st["state"]

    def _on_config(self, scfg, now):
        self._take_result()
        busy = self._thread is not None and self._thread.is_alive()
        if self.st.get("state") == "applying":
            if not os.path.exists(os.path.join(self.dir, "pending.json")) and \
                    now_ts() - float(self.st.get("ts") or 0) > INSTALL_TIMEOUT:
                try:
                    os.unlink(os.path.join(self.dir, "request.json"))
                except OSError:
                    pass
                self._set("failed", "tugas update tidak berjalan", failed_seq=self.st.get("seq"))
            return self.st["state"]
        if not scfg.get("update_payload"):
            if self.st.get("state") in ("waiting", "downloading", "staged") and not busy:
                self._clean_downloads()
                self._set("idle", "rollout dihentikan atau PC di luar cakupan")
            return self.st.get("state")
        try:
            body = verify_entry(scfg, self.expected_pin(), self.tenant_fn() or scfg.get("tenant"),
                                self.host, self.floor(), now)
        except PolicyRejected as e:
            self._set("refused", str(e))
            return "refused"
        if body["seq"] > self.floor():
            self.high.write(body["seq"], body["tenant"], body["key_sha256"])
        if busy:
            return self.st.get("state")
        if self.st.get("failed_seq") == body["seq"]:
            return self.st.get("state")     # sudah gagal untuk seq ini; tunggu perubahan panel
        action, why = decide(body, self.running, self.osk)
        same = (self.st.get("seq"), self.st.get("target")) == (body["seq"], body["version"])
        if not action:
            if self.st.get("state") not in ("ok", "rolled_back", "failed") or not same:
                self._set("idle", why, target=body["version"], seq=body["seq"],
                          rollout_id=body["rollout_id"])
            return self.st["state"]
        if not same:
            self.st = {"state": "idle", "target": body["version"], "seq": body["seq"],
                       "rollout_id": body["rollout_id"], "attempts": 0,
                       "failed_seq": self.st.get("failed_seq"),
                       "jitter": self.rng.randint(0, int(body["window"].get(
                           "jitter_minutes", 0)) * 60)}
        t = now_ts() if now is None else now
        if not window_open(body["window"], t):
            self._set("waiting", "menunggu jendela pemeliharaan")
            self.st.pop("open_since", None)
            self._save()
            return "waiting"
        self.st.setdefault("open_since", int(t))
        if t < self.st["open_since"] + int(self.st.get("jitter") or 0):
            self._set("waiting", "jeda acak sebelum unduh")
            return "waiting"
        if t < float(self.st.get("retry_at") or 0):
            return self.st["state"]
        self._set("downloading", "", target=body["version"])
        if self.background:
            self._thread = threading.Thread(target=self._fetch_and_stage, args=(body,),
                                            name="cakra-update", daemon=True)
            self._thread.start()
        else:
            self._fetch_and_stage(body)
        return self.st["state"]

    # unduh -----------------------------------------------------------------
    def _clean_downloads(self):
        for f in os.listdir(self.dir):
            if f.endswith(".part") or PKG_RE[self.osk].match(f):
                try:
                    os.unlink(os.path.join(self.dir, f))
                except OSError:
                    pass

    def _fetch_and_stage(self, body):
        pkg = body["packages"][self.osk]
        try:
            path = self.download(pkg, int(body["window"].get("max_kbps") or 0))
            req = {"entry": body, "archive": path, "os": self.osk,
                   "from_version": self.running, "ts": int(now_ts())}
            _write_json(os.path.join(self.dir, "request.json"), req)
            self._set("staged", "paket %s siap dipasang" % body["version"])
            self.trigger_fn()
            self._set("applying", "tugas update dijalankan")
        except UpdateFailed as e:
            n = int(self.st.get("attempts") or 0) + 1
            if n >= MAX_ATTEMPTS:
                self._set("failed", str(e), attempts=n, failed_seq=body["seq"])
            else:
                self._set("downloading", "%s; dicoba lagi" % e, attempts=n,
                          retry_at=int(now_ts() + RETRY_SECONDS))
        except Exception as e:  # noqa: BLE001
            self._set("failed", "update gagal: %s" % e, failed_seq=body["seq"])

    def download(self, pkg, max_kbps=0, opener=None):
        """Unduh paket ke folder update (lanjut dari .part), periksa ukuran + SHA-256."""
        name, size, want = pkg["file"], int(pkg["size"]), pkg["sha256"]
        final = os.path.join(self.dir, name)
        if os.path.isfile(final) and os.path.getsize(final) == size and \
                sha256_file(final) == want:
            return final
        part = final + ".part"
        have = os.path.getsize(part) if os.path.isfile(part) else 0
        if have > size:
            os.unlink(part)
            have = 0
        if shutil.disk_usage(self.dir).free < (size - have) * 3 + 50 * 1024 * 1024:
            raise UpdateFailed("ruang disk tidak cukup untuk update")
        if have < size:
            have = self._get(name, part, have, size, max_kbps, opener)
        if have != size:
            raise UpdateFailed("unduhan tidak lengkap")
        if sha256_file(part) != want:
            os.unlink(part)
            raise UpdateFailed("SHA-256 paket tidak cocok")
        os.replace(part, final)
        return final

    def _get(self, name, part, have, size, max_kbps, opener=None):
        sh = self.shipper
        if sh is None or not getattr(sh, "panel_url", ""):
            raise UpdateFailed("panel tidak dikenal")
        import urllib.request
        import urllib.error
        url = sh.panel_url + "/api/dlp/agent/update/package/" + urllib.parse.quote(name)
        headers = dict(sh.status_headers())
        headers["X-DLP-Token"] = sh.token
        headers["User-Agent"] = "CakraDlpPy/%s" % self.running
        if have:
            headers["Range"] = "bytes=%d-" % have
        req = urllib.request.Request(url, headers=headers, method="GET")
        op = opener or sh._opener()      # TLS + pin + tanpa redirect, sama dengan shipper
        try:
            resp = op.open(req, timeout=60)
        except urllib.error.HTTPError as e:
            if e.code == 416 and have == size:
                return have
            if e.code == 416:
                os.unlink(part)
            raise UpdateFailed("panel menolak unduhan (HTTP %d)" % e.code)
        except Exception as e:  # noqa: BLE001
            raise UpdateFailed("panel tidak terjangkau: %s" % _ascii(e, 80))
        with resp:
            if resp.status == 200:
                have = 0
            elif resp.status != 206:
                raise UpdateFailed("jawaban panel tidak dikenal (HTTP %d)" % resp.status)
            flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | \
                getattr(os, "O_BINARY", 0) | (os.O_APPEND if have else os.O_TRUNC)
            fd = os.open(part, flags, 0o600)
            start, got = time.time(), 0
            try:
                with os.fdopen(fd, "ab" if have else "wb") as out:
                    while True:
                        chunk = resp.read(64 * 1024)
                        if not chunk:
                            break
                        have += len(chunk)
                        got += len(chunk)
                        if have > size:
                            raise UpdateFailed("paket lebih besar dari yang diumumkan")
                        try:
                            out.write(chunk)
                        except OSError as e:
                            if e.errno == errno.ENOSPC:
                                raise UpdateFailed("disk penuh saat mengunduh")
                            raise
                        if max_kbps:
                            ahead = got / (max_kbps * 1024.0) - (time.time() - start)
                            if ahead > 0:
                                time.sleep(min(ahead, 5))
            except UpdateFailed:
                if have > size:
                    try:
                        os.unlink(part)
                    except OSError:
                        pass
                raise
        return have

    def _trigger(self):
        cmd = TRIGGER[self.osk]
        try:
            r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               timeout=60, **_no_window())
        except Exception as e:  # noqa: BLE001
            raise UpdateFailed("tugas update tidak bisa dijalankan: %s" % _ascii(e, 80))
        if r.returncode != 0:
            raise UpdateFailed("tugas update belum terpasang (pasang ulang agen 2.14.0 manual)")


def _no_window():
    if sys.platform == "win32":
        return {"creationflags": 0x08000000}   # CREATE_NO_WINDOW
    return {}


# ── tugas update (root / SYSTEM) ───────────────────────────────────────────
def default_restart(osk, app_dir):
    """Menjalankan ulang agen setelah pemulihan (installer melakukannya saat upgrade)."""
    if osk == "linux":
        cmds = [["systemctl", "daemon-reload"], ["systemctl", "restart", "cakra-dlp.service"]]
    elif osk == "macos":
        cmds = [["/bin/launchctl", "kickstart", "-k", "system/com.cakra.dlp.agent"]]
    else:
        ps = ("$s=Get-Service DLPAgentService -ErrorAction SilentlyContinue; "
              "if($s){Restart-Service DLPAgentService -Force}; "
              "Get-ScheduledTask -TaskName 'CakraDlp*' -ErrorAction SilentlyContinue | "
              "Where-Object {$_.TaskName -ne 'CakraDlpUpdate'} | ForEach-Object "
              "{Stop-ScheduledTask -InputObject $_ -ErrorAction SilentlyContinue; "
              "Start-ScheduledTask -InputObject $_ -ErrorAction SilentlyContinue}")
        cmds = [["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps]]
    for c in cmds:
        try:
            subprocess.run(c, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120,
                           **_no_window())
        except Exception:  # noqa: BLE001
            pass


def install_prefix(app_dir, osk):
    tail = {"linux": "/opt/cakra-dlp", "macos": "/Library/Application Support/CakraDlp"}.get(osk)
    a = os.path.abspath(app_dir)
    if tail and a.endswith(tail):
        return a[:-len(tail)]
    return ""


def installer_cmd(root, osk, app_dir):
    script = os.path.join(root, INSTALLER[osk])
    if osk == "windows":
        return ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", script, "-Upgrade", "-TargetDir", app_dir, "-PythonExe", sys.executable]
    cmd = ["/bin/bash", script, "--upgrade"]
    pre = install_prefix(app_dir, osk)
    if pre:
        cmd += ["--prefix", pre]
    return cmd


class Job:
    """Tugas update di luar service: pasang, tunggu sehat, pulihkan bila perlu."""

    def __init__(self, config_path, app_dir=None, osk=None, runner=None, restart_fn=None,
                 sleep=time.sleep, health_seconds=HEALTH_SECONDS, log_fn=print):
        self.config_path = os.path.abspath(config_path)
        self.cfg = _read_json(self.config_path) or {}
        import uninstall_guard
        self.state_dir = uninstall_guard.state_dir_of(self.config_path, self.cfg)
        self.dir = update_dir(self.state_dir)
        self.app_dir = os.path.abspath(app_dir or os.path.dirname(os.path.abspath(__file__)))
        self.osk = osk or os_key()
        self.runner = runner or self._run_installer
        self.restart_fn = restart_fn or (lambda: default_restart(self.osk, self.app_dir))
        self.sleep = sleep
        self.health_seconds = health_seconds
        self.log = log_fn

    def _p(self, name):
        return os.path.join(self.dir, name)

    def run(self):
        """Satu putaran: permintaan baru -> pasang; masa tunggu -> lanjut menunggu."""
        if not os.path.isdir(self.dir):
            return "idle"
        secure_dir(self.dir)
        lock = self._p("job.lock")
        try:
            fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            try:
                if now_ts() - os.path.getmtime(lock) < JOB_LOCK_STALE:
                    self.log("[update] tugas lain sedang berjalan")
                    return "busy"
                os.unlink(lock)
                fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except OSError:
                return "busy"
        try:
            os.write(fd, str(os.getpid()).encode())
            os.close(fd)
            if os.path.exists(self._p("pending.json")):
                return self.watch()
            if os.path.exists(self._p("request.json")):
                return self.apply()
            return "idle"
        finally:
            try:
                os.unlink(lock)
            except OSError:
                pass

    def _result(self, result, req, detail, pending=None):
        e = (req or {}).get("entry") or pending or {}
        _write_json(self._p("result.json"), {
            "result": result, "detail": _ascii(detail), "target": e.get("version") or
            e.get("target"), "rollout_id": e.get("rollout_id"), "seq": e.get("seq"),
            "ts": int(now_ts())})
        self.log("[update] hasil %s: %s" % (result, detail))
        return result

    def apply(self):
        req = _read_json(self._p("request.json"))
        os.unlink(self._p("request.json"))
        new_dir = self._p("new")
        try:
            if not req or not isinstance(req.get("entry"), dict):
                raise UpdateFailed("permintaan update rusak")
            body = check_body(req["entry"])
            running = str(self.cfg.get("agent_version") or "")
            action, why = decide(body, running, self.osk)
            if not action or (action == "rollback" and body["action"] != "rollback"):
                raise UpdateFailed(why or "turun versi tanpa perintah rollback")
            pkg = body["packages"][self.osk]
            archive = os.path.realpath(str(req.get("archive") or ""))
            if os.path.dirname(archive) != os.path.realpath(self.dir) or \
                    os.path.basename(archive) != pkg["file"]:
                raise UpdateFailed("lokasi paket tidak sah")
            if os.path.getsize(archive) != pkg["size"] or sha256_file(archive) != pkg["sha256"]:
                raise UpdateFailed("SHA-256 / ukuran paket berubah setelah diunduh")
            if os.path.lexists(new_dir):
                shutil.rmtree(new_dir)
            os.mkdir(new_dir, 0o700)
            root = check_package(safe_extract(archive, new_dir), body["version"], self.osk)
        except (UpdateFailed, PolicyRejected, OSError) as e:
            shutil.rmtree(new_dir, ignore_errors=True)
            return self._result("failed", req, str(e))
        prev = self._p("previous")
        try:
            backup(self.app_dir, prev, running)
        except OSError as e:
            shutil.rmtree(new_dir, ignore_errors=True)
            return self._result("failed", req, "cadangan versi lama gagal: %s" % e)
        pending = {"target": body["version"], "previous": running, "seq": body["seq"],
                   "rollout_id": body["rollout_id"], "started": int(now_ts()),
                   "deadline": int(now_ts() + self.health_seconds), "pid": os.getpid()}
        _write_json(self._p("pending.json"), pending)
        try:
            os.unlink(self._p("health.json"))
        except OSError:
            pass
        rc, out = self.runner(installer_cmd(root, self.osk, self.app_dir))
        shutil.rmtree(new_dir, ignore_errors=True)
        for f in os.listdir(self.dir):     # paket yang sudah dipasang tidak disimpan
            if PKG_RE[self.osk].match(f):
                try:
                    os.unlink(self._p(f))
                except OSError:
                    pass
        if rc != 0:
            return self.rollback(pending, "installer upgrade gagal (kode %s): %s"
                                 % (rc, _ascii(out, 120)))
        return self.watch()

    def watch(self):
        pending = _read_json(self._p("pending.json"))
        if not pending:
            return "idle"
        if pending.get("pid") != os.getpid() and not pending.get("resumed"):
            # dilanjutkan proses lain (mis. setelah PC restart): beri waktu penuh lagi
            pending["resumed"] = True
            pending["deadline"] = int(max(float(pending.get("deadline") or 0),
                                          now_ts() + self.health_seconds))
            _write_json(self._p("pending.json"), pending)
        while True:
            h = _read_json(self._p("health.json")) or {}
            if h.get("version") == pending.get("target") and \
                    int(h.get("ts") or 0) >= int(pending.get("started") or 0):
                os.unlink(self._p("pending.json"))
                return self._result("ok", None, "agen %s sehat" % pending["target"], pending)
            if now_ts() >= float(pending.get("deadline") or 0):
                return self.rollback(pending, "agen %s tidak melapor sehat dalam %d menit"
                                     % (pending.get("target"), self.health_seconds // 60))
            self.sleep(5)

    def rollback(self, pending, why):
        prev = self._p("previous")
        try:
            meta = restore(self.app_dir, prev)
            set_config_version(config_paths(self.config_path, self.osk), meta["version"])
        except (UpdateFailed, OSError) as e:
            try:
                os.unlink(self._p("pending.json"))
            except OSError:
                pass
            return self._result("failed", None, "%s; pemulihan gagal: %s" % (why, e), pending)
        try:
            os.unlink(self._p("pending.json"))
        except OSError:
            pass
        self.restart_fn()
        return self._result("rolled_back", None, "%s; dikembalikan ke %s" % (
            why, meta["version"]), pending)

    def _run_installer(self, cmd):
        try:
            r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               timeout=INSTALL_TIMEOUT, env=_clean_env(), **_no_window())
        except subprocess.TimeoutExpired:
            return 124, "installer tidak selesai"
        except Exception as e:  # noqa: BLE001
            return 127, str(e)
        out = r.stdout.decode("utf-8", "replace") if r.stdout else ""
        try:
            with open(self._p("installer.log"), "w", encoding="utf-8") as f:
                f.write(out[-200000:])
        except OSError:
            pass
        return r.returncode, out.strip().splitlines()[-1] if out.strip() else ""


def _clean_env():
    keep = ("PATH", "SystemRoot", "SystemDrive", "windir", "ProgramFiles", "ProgramData",
            "TEMP", "TMP", "COMSPEC", "PATHEXT", "LANG", "HOME", "USERPROFILE",
            "LOCALAPPDATA", "APPDATA", "PSModulePath", "NUMBER_OF_PROCESSORS",
            "PROCESSOR_ARCHITECTURE")
    env = {k: v for k, v in os.environ.items() if k in keep}
    env["CAKRA_UPGRADE"] = "1"
    return env


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Tugas update agen Cakra (CAKRA-90)")
    ap.add_argument("--config", required=True)
    ap.add_argument("--run", action="store_true", help="pasang permintaan / tunggu sehat")
    ap.add_argument("--set-version", default="", help="dipakai installer --upgrade")
    a = ap.parse_args(argv)
    if a.set_version:
        if not _VERSION.match(a.set_version):
            print("[update] versi tidak valid", file=sys.stderr)
            return 2
        for p in set_config_version(config_paths(a.config), a.set_version):
            print("[update] agent_version %s: %s" % (a.set_version, p))
        return 0
    if a.run:
        res = Job(a.config).run()
        return 0 if res in ("ok", "idle", "busy") else 1
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
