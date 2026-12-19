"""Privileged access to servers through Cakra (CAKRA-29).

Not to be confused with pam.py (alerts and the "my" portal). Flow:

  1. An admin registers a target server (name, address, protocol, unit) and stores
     its login (password or private key). The secret is sealed with secure_store and
     never leaves the server again: no API returns it.
  2. A user whose position may request (iam: can_request) asks for access to a target
     with a reason and a time window. No window end: DEFAULT_HOURS (setting).
  3. Layer 1: a holder of an approve_layer 1 position (Danunit) in the requester's
     unit or a parent unit approves or rejects. When the target needs it (require_second)
     layer 2 (Dantim) follows the same way. Nobody approves their own request, and one
     person cannot approve both layers.
  4. A request not decided before min(created + REQUEST_TTL, window end) expires.
  5. Inside the approved window the requester opens a web terminal (pam_terminal).
     Cakra logs in with the stored secret and records input and output.
  6. One approval is one terminal session (CAKRA-51). Opening it claims the request
     (used_at) with one conditional UPDATE, so of two opens at the same moment only one
     wins. When that session ends the request becomes 'used' and a new request with new
     approvals is needed. A login to the server that fails releases the claim (the
     approval was not used). A dropped browser connection does not end the session at
     once: pam_terminal keeps it for PAM_REATTACH_SECONDS so the same user can attach
     again to the same shell.

Every step, every login attempt (also refused ones) and every session start/end is in
the secure audit log (PAM_*), with the tenant and the user in the detail.
"""
from __future__ import annotations

import base64
import hmac
import io
import ipaddress
import json
import math
import os
import socket
import threading
import time
from pathlib import Path

import paramiko
from fastapi import HTTPException

from . import events, fleet, iam, secure_audit, secure_store

NOT_FOUND = "data tidak ditemukan"
PROTOCOLS = ("ssh", "rdp")
OPEN = ("pending", "pending_second")
USED = "Akses ini sudah dipakai. Ajukan permintaan baru."
IN_USE = "Akses ini sedang dipakai di terminal lain. Tutup terminal itu dulu."
SETTINGS = {
    # The client has not decided how long access lasts: 8 hours until they do.
    "default_hours": float(os.environ.get("PAM_DEFAULT_HOURS", "8")),
    "max_hours": float(os.environ.get("PAM_MAX_HOURS", "72")),
    "request_ttl_hours": float(os.environ.get("PAM_REQUEST_TTL_HOURS", "24")),
}
_LIMITS = {"default_hours": (0.25, 720), "max_hours": (0.25, 720), "request_ttl_hours": (0.25, 720)}
CONNECT_TIMEOUT = int(os.environ.get("PAM_CONNECT_TIMEOUT", "15"))
REC_MAX_BYTES = int(float(os.environ.get("PAM_RECORDING_MAX_MB", "50")) * 1024 * 1024)
STAFF_VIEW = ("superadmin", "admin", "auditor")  # every request, session and recording


def rec_dir() -> Path:
    return Path(events.DATA_DIR) / "pam_recordings"


def init_db() -> None:
    iam.init_db()
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS pam_targets(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              tenant_id TEXT NOT NULL DEFAULT 'default',
              name TEXT NOT NULL,
              host TEXT NOT NULL,
              port INTEGER NOT NULL DEFAULT 22,
              protocol TEXT NOT NULL DEFAULT 'ssh',
              unit_id INTEGER,
              login_user TEXT NOT NULL DEFAULT '',
              auth_kind TEXT NOT NULL DEFAULT '',
              host_key_fp TEXT,
              require_second INTEGER NOT NULL DEFAULT 0,
              enabled INTEGER NOT NULL DEFAULT 1,
              note TEXT NOT NULL DEFAULT '',
              created_at REAL NOT NULL,
              created_by TEXT NOT NULL DEFAULT '',
              UNIQUE(tenant_id, name));
            CREATE TABLE IF NOT EXISTS pam_secrets(
              target_id INTEGER PRIMARY KEY,
              blob BLOB NOT NULL,
              updated_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS pam_requests(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              tenant_id TEXT NOT NULL DEFAULT 'default',
              target_id INTEGER NOT NULL,
              user_id INTEGER NOT NULL,
              username TEXT NOT NULL,
              unit_id INTEGER,
              reason TEXT NOT NULL,
              start_at REAL NOT NULL,
              end_at REAL NOT NULL,
              need_second INTEGER NOT NULL DEFAULT 0,
              status TEXT NOT NULL DEFAULT 'pending',
              created_at REAL NOT NULL,
              expires_at REAL NOT NULL,
              decided_at REAL);
            CREATE INDEX IF NOT EXISTS idx_pam_requests_status ON pam_requests(status, expires_at);
            CREATE INDEX IF NOT EXISTS idx_pam_requests_user ON pam_requests(user_id, id);
            CREATE TABLE IF NOT EXISTS pam_approvals(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              request_id INTEGER NOT NULL,
              layer INTEGER NOT NULL,
              approver_id INTEGER NOT NULL,
              approver TEXT NOT NULL,
              decision TEXT NOT NULL,
              note TEXT NOT NULL DEFAULT '',
              ts REAL NOT NULL);
            CREATE INDEX IF NOT EXISTS idx_pam_approvals_req ON pam_approvals(request_id);
            CREATE TABLE IF NOT EXISTS pam_sessions(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              tenant_id TEXT NOT NULL DEFAULT 'default',
              request_id INTEGER NOT NULL,
              target_id INTEGER NOT NULL,
              user_id INTEGER NOT NULL,
              username TEXT NOT NULL,
              started_at REAL NOT NULL,
              ended_at REAL,
              end_reason TEXT NOT NULL DEFAULT '',
              bytes_in INTEGER NOT NULL DEFAULT 0,
              bytes_out INTEGER NOT NULL DEFAULT 0,
              recording TEXT NOT NULL DEFAULT '',
              stop_requested INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS pam_settings(
              tenant_id TEXT NOT NULL,
              key TEXT NOT NULL,
              value TEXT NOT NULL,
              PRIMARY KEY(tenant_id, key));
            """
        )
        # CAKRA-41: a target is "ready" only after a successful Uji koneksi; moving it
        # (address, port, login, reset pin) makes it untested again. Older rows that are
        # already pinned and have a credential passed a test before, so they count as tested.
        cols = {r[1] for r in c.execute("PRAGMA table_info(pam_targets)")}
        if "tested_at" not in cols:
            c.execute("ALTER TABLE pam_targets ADD COLUMN tested_at REAL")
            c.execute("UPDATE pam_targets SET tested_at=created_at "
                      "WHERE host_key_fp IS NOT NULL AND auth_kind<>''")
        # CAKRA-51: one approval opens one terminal session. used_at = when it was
        # claimed. An approved request that already had a session before this change is
        # used up; one that never had a session keeps its single use.
        cols = {r[1] for r in c.execute("PRAGMA table_info(pam_requests)")}
        if "used_at" not in cols:
            c.execute("ALTER TABLE pam_requests ADD COLUMN used_at REAL")
            c.execute("UPDATE pam_requests SET used_at=(SELECT MIN(s.started_at) FROM pam_sessions s "
                      "WHERE s.request_id=pam_requests.id) WHERE EXISTS "
                      "(SELECT 1 FROM pam_sessions s WHERE s.request_id=pam_requests.id)")
            c.execute("UPDATE pam_requests SET status='used' WHERE status='approved' "
                      "AND used_at IS NOT NULL")
        # CAKRA-61: operating system of a target, typed by the admin or read over SSH.
        cols = {r[1] for r in c.execute("PRAGMA table_info(pam_targets)")}
        for col, ddl in (("os_name", "TEXT NOT NULL DEFAULT ''"), ("os_version", "TEXT NOT NULL DEFAULT ''"),
                         ("os_detected_at", "REAL")):
            if col not in cols:
                c.execute("ALTER TABLE pam_targets ADD COLUMN %s %s" % (col, ddl))
        # CAKRA-62: scheduled password rotation (see pam_rotation.py). rotate_lease = a
        # rotation of this target is running since then; pending_blob = a new password
        # that was sent to the server but not confirmed yet (recovered on the next run).
        for col, ddl in (("rotate_schedule", "TEXT NOT NULL DEFAULT 'off'"), ("rotate_next_at", "REAL"),
                         ("rotate_last_at", "REAL"), ("rotate_last_ok", "INTEGER"),
                         ("rotate_last_error", "TEXT NOT NULL DEFAULT ''"), ("rotate_lease", "REAL")):
            if col not in cols:
                c.execute("ALTER TABLE pam_targets ADD COLUMN %s %s" % (col, ddl))
        if "pending_blob" not in {r[1] for r in c.execute("PRAGMA table_info(pam_secrets)")}:
            c.execute("ALTER TABLE pam_secrets ADD COLUMN pending_blob BLOB")
        # CAKRA-73: direct = an admin opened the terminal from the Server tab without a
        # request: the row is approved by its own creator and its reason is the admin's.
        if "direct" not in {r[1] for r in c.execute("PRAGMA table_info(pam_requests)")}:
            c.execute("ALTER TABLE pam_requests ADD COLUMN direct INTEGER NOT NULL DEFAULT 0")
        # a restart stops every running rotation (one process; pending_blob stays)
        c.execute("UPDATE pam_targets SET rotate_lease=NULL WHERE rotate_lease IS NOT NULL")
        # A server restart ends every live terminal: close their rows, and the requests
        # they used are used up (also a claim whose session never started).
        c.execute("UPDATE pam_sessions SET ended_at=?, end_reason='server restart' "
                  "WHERE ended_at IS NULL", (time.time(),))
        c.execute("UPDATE pam_requests SET status='used' WHERE status='approved' "
                  "AND used_at IS NOT NULL")


def audit(actor: str, action: str, tenant: str, user: str = "", ip: str = "", **detail) -> None:
    secure_audit.append(actor or "system", action, {"tenant": tenant, "user": user or actor, **detail},
                        target=user or actor, ip=ip)


# ── settings ──────────────────────────────────────────────────────────────
def settings(tenant: str) -> dict:
    out = dict(SETTINGS)
    with events.db() as c:
        for r in c.execute("SELECT key, value FROM pam_settings WHERE tenant_id=?", (tenant,)):
            if r["key"] in out:
                try:
                    out[r["key"]] = float(r["value"])
                except ValueError:
                    pass
    return out


def set_settings(tenant: str, values: dict, actor: str) -> dict:
    clean = {}
    for key, raw in (values or {}).items():
        if key not in _LIMITS or raw in (None, ""):
            continue
        lo, hi = _LIMITS[key]
        try:
            val = float(raw)
        except (TypeError, ValueError):
            raise HTTPException(400, "nilai %s harus angka" % key)
        if not lo <= val <= hi:
            raise HTTPException(400, "%s harus antara %s dan %s jam" % (key, lo, hi))
        clean[key] = val
    merged = {**settings(tenant), **clean}
    if merged["default_hours"] > merged["max_hours"]:
        raise HTTPException(400, "durasi bawaan tidak boleh melebihi durasi maksimal")
    with events.db() as c:
        for key, val in clean.items():
            c.execute("INSERT INTO pam_settings(tenant_id,key,value) VALUES(?,?,?) "
                      "ON CONFLICT(tenant_id,key) DO UPDATE SET value=excluded.value",
                      (tenant, key, str(val)))
    audit(actor, "PAM_SETTINGS", tenant, **clean)
    return merged


# ── targets ───────────────────────────────────────────────────────────────
_TARGET_COLS = ("id", "tenant_id", "name", "host", "port", "protocol", "unit_id", "login_user",
                "auth_kind", "host_key_fp", "require_second", "enabled", "note", "created_at",
                "created_by", "tested_at", "os_name", "os_version", "os_detected_at",
                "rotate_schedule", "rotate_next_at", "rotate_last_at", "rotate_last_ok", "rotate_last_error")
ROTATE_SCHEDULES = {"off": 0, "weekly": 7 * 86400, "monthly": 30 * 86400}  # CAKRA-62


def rotate_reason(protocol: str, auth_kind: str, login_user: str) -> str:
    """Why a target's password cannot be rotated; "" = it can (SSH with a password login)."""
    if protocol != "ssh":
        return "rotasi password RDP/Windows belum tersedia"
    if auth_kind == "key":
        return "login memakai private key, tidak ada password untuk dirotasi"
    if auth_kind != "password":
        return "kredensial belum diisi"
    if not login_user:
        return "akun login server belum diisi"
    return ""
NOT_READY = "server belum siap dipakai; minta admin menjalankan Uji koneksi"
NOT_READY_USER = "Server belum siap dipakai. Hubungi admin."


def _ready(row) -> bool:
    """A requester may use the target: SSH, enabled, a credential, a pinned host key and a
    successful Uji koneksi since it last moved."""
    return bool(row["protocol"] == "ssh" and row["enabled"] and row["auth_kind"]
                and row["host_key_fp"] and row["tested_at"])


def _public_target(row) -> dict:
    """What the browser may see of a target: never the secret."""
    t = {k: row[k] for k in _TARGET_COLS}
    t["has_credential"] = bool(row["auth_kind"])
    t["ready"] = _ready(row)
    t["rotate_reason"] = rotate_reason(row["protocol"], row["auth_kind"], row["login_user"])
    t["rotate_running"] = bool(row["rotate_lease"])
    t["direct_block"] = direct_block(t)     # CAKRA-84: why "Buka terminal" is off here
    return t


def list_targets(tenant: str) -> list[dict]:
    with events.db() as c:
        rows = c.execute("SELECT t.*, u.name AS unit_name FROM pam_targets t "
                         "LEFT JOIN iam_units u ON u.id=t.unit_id WHERE t.tenant_id=? "
                         "ORDER BY t.name", (tenant,)).fetchall()
    return [{**_public_target(r), "unit_name": r["unit_name"] or ""} for r in rows]


def get_target(tenant: str, target_id) -> dict:
    with events.db() as c:
        row = c.execute("SELECT * FROM pam_targets WHERE id=? AND tenant_id=?",
                        (target_id, tenant)).fetchone()
    if not row:
        raise HTTPException(404, NOT_FOUND)
    return _public_target(row)


def _target_fields(tenant: str, body: dict, old: dict | None) -> dict:
    old = old or {}
    out = {}
    if "name" in body or not old:
        out["name"] = iam._clean_name(body.get("name"))
    if "host" in body or not old:
        host = str(body.get("host") or "").strip()
        if not host or len(host) > 253 or any(ch.isspace() or ch in "/@" for ch in host):
            raise HTTPException(400, "alamat server tidak valid")
        out["host"] = host
    if "protocol" in body or not old:
        proto = str(body.get("protocol") or "ssh").lower()
        if proto not in PROTOCOLS:
            raise HTTPException(400, "protokol harus ssh atau rdp")
        out["protocol"] = proto
    if "port" in body or not old:
        default = 3389 if out.get("protocol", old.get("protocol")) == "rdp" else 22
        try:
            port = int(body.get("port") or default)
        except (TypeError, ValueError):
            raise HTTPException(400, "port harus angka")
        if not 1 <= port <= 65535:
            raise HTTPException(400, "port harus 1-65535")
        out["port"] = port
    if "unit_id" in body:
        uid = body.get("unit_id")
        if uid in (None, "", 0):
            out["unit_id"] = None
        else:
            try:
                uid = int(uid)
            except (TypeError, ValueError):
                raise HTTPException(400, "unit_id harus angka")
            out["unit_id"] = iam.get_unit(tenant, uid)["id"]
    if "login_user" in body:
        user = str(body.get("login_user") or "").strip()
        if len(user) > 64 or any(ch.isspace() for ch in user):
            raise HTTPException(400, "user login tidak valid")
        out["login_user"] = user
    for flag in ("require_second", "enabled"):
        if flag in body:
            out[flag] = int(bool(body.get(flag)))
    if "note" in body:
        out["note"] = str(body.get("note") or "")[:500]
    for key in ("os_name", "os_version"):  # CAKRA-61: free text, the page offers a short list
        if key in body:
            out[key] = _clean_os(body.get(key))
    if not old and not out.get("os_name") and out.get("protocol") == "rdp":
        out["os_name"] = "Windows"
    if "rotate_schedule" in body:
        sched = str(body.get("rotate_schedule") or "off").lower()
        if sched not in ROTATE_SCHEDULES:
            raise HTTPException(400, "jadwal rotasi harus off, weekly atau monthly")
        out["rotate_schedule"] = sched
    if body.get("reset_host_key"):
        out["host_key_fp"] = None
    return out


OS_CHOICES = ("Ubuntu", "CentOS", "Windows")  # the dropdown; any other name is kept as typed


def _clean_os(value) -> str:
    text = " ".join(str(value or "").split())
    if len(text) > 64 or any(ord(ch) < 32 for ch in text):
        raise HTTPException(400, "nama atau versi OS tidak valid (maksimal 64 karakter)")
    return text


def _check_secret(kind: str, secret) -> None:
    """The checks of set_secret, without a target: create_target runs them before it
    stores anything, so a bad key leaves no half-made server behind."""
    if kind not in ("password", "key"):
        raise HTTPException(400, "jenis kredensial harus password atau key")
    secret = str(secret or "")
    if not secret or len(secret) > 16384:
        raise HTTPException(400, "kredensial kosong atau terlalu panjang")
    if kind == "key":
        _load_key(secret)


def create_target(tenant: str, body: dict, actor: str) -> dict:
    fields = _target_fields(tenant, body, None)
    if body.get("secret"):
        _check_secret(body.get("auth_kind") or "password", body["secret"])
    fields.setdefault("enabled", 1)
    _schedule_rotation(fields, {}, body, moved=False)
    try:
        with events.db() as c:
            cols = ["tenant_id", "created_at", "created_by", *fields]
            cur = c.execute("INSERT INTO pam_targets(%s) VALUES(%s)" % (",".join(cols), ",".join("?" * len(cols))),
                            (tenant, time.time(), actor, *fields.values()))
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(409, "nama server sudah dipakai")
        raise
    tid = int(cur.lastrowid)
    audit(actor, "PAM_TARGET_CREATE", tenant, target=fields["name"], target_id=tid,
          host=fields["host"], protocol=fields["protocol"])
    if body.get("secret"):
        set_secret(tenant, tid, body.get("auth_kind") or "password", body["secret"], actor)
    return get_target(tenant, tid)


def update_target(tenant: str, target_id: int, body: dict, actor: str) -> dict:
    old = get_target(tenant, target_id)
    fields = _target_fields(tenant, body, old)
    if body.get("secret"):
        _check_secret(body.get("auth_kind") or "password", body["secret"])
    # The stored login must never follow a target to another place: a changed address,
    # port or login user, or a reset pin, drops the secret and the admin types it again.
    moved = (any(k in fields and fields[k] != old.get(k) for k in ("host", "port", "login_user"))
             or bool(body.get("reset_host_key")))
    _schedule_rotation(fields, old, body, moved)
    if fields:
        try:
            with events.db() as c:
                c.execute("UPDATE pam_targets SET %s WHERE id=?" % ",".join("%s=?" % k for k in fields),
                          (*fields.values(), target_id))
                if moved:
                    c.execute("DELETE FROM pam_secrets WHERE target_id=?", (target_id,))
                    c.execute("UPDATE pam_targets SET auth_kind='', tested_at=NULL WHERE id=?",
                              (target_id,))
        except Exception as exc:
            if "UNIQUE" in str(exc):
                raise HTTPException(409, "nama server sudah dipakai")
            raise
        audit(actor, "PAM_TARGET_UPDATE", tenant, target=old["name"], target_id=target_id,
              changed=sorted(fields))
        if moved:
            audit(actor, "PAM_CREDENTIAL_CLEARED", tenant, target=old["name"], target_id=target_id)
        if "rotate_schedule" in fields:  # CAKRA-62
            audit(actor, "PAM_ROTATE_SCHEDULE", tenant, target=old["name"], target_id=target_id,
                  schedule=fields["rotate_schedule"], next_at=fields.get("rotate_next_at"))
    if body.get("secret"):
        set_secret(tenant, target_id, body.get("auth_kind") or "password", body["secret"], actor)
    return get_target(tenant, target_id)


def _schedule_rotation(fields: dict, old: dict, body: dict, moved: bool) -> None:
    """CAKRA-62: a schedule is only accepted for a target whose password can be rotated
    after this change; turning it on or changing it sets the next run one period ahead."""
    sched = fields.get("rotate_schedule")
    if sched is None:
        return
    if sched == old.get("rotate_schedule", "off"):
        fields.pop("rotate_schedule")
        return
    if sched == "off":
        fields["rotate_next_at"] = None
        return
    auth_kind = (body.get("auth_kind") or "password") if body.get("secret") else \
        ("" if moved else old.get("auth_kind", ""))
    why = rotate_reason(fields.get("protocol", old.get("protocol", "ssh")), auth_kind,
                        fields.get("login_user", old.get("login_user", "")))
    if why:
        raise HTTPException(400, "rotasi tidak bisa dijadwalkan: " + why)
    fields["rotate_next_at"] = time.time() + ROTATE_SCHEDULES[sched]


def delete_target(tenant: str, target_id: int, actor: str) -> None:
    old = get_target(tenant, target_id)
    with events.db(write=True) as c:
        if c.execute("SELECT 1 FROM pam_sessions WHERE target_id=? AND ended_at IS NULL",
                     (target_id,)).fetchone():
            raise HTTPException(409, "masih ada sesi aktif ke server ini")
        c.execute("UPDATE pam_requests SET status='revoked', decided_at=? "
                  "WHERE target_id=? AND status IN ('pending','pending_second','approved')",
                  (time.time(), target_id))
        c.execute("DELETE FROM pam_secrets WHERE target_id=?", (target_id,))
        c.execute("DELETE FROM pam_targets WHERE id=?", (target_id,))
    audit(actor, "PAM_TARGET_DELETE", tenant, target=old["name"], target_id=target_id)


def _aad(target_id: int) -> bytes:
    return b"pam-target:%d" % int(target_id)


def set_secret(tenant: str, target_id: int, kind: str, secret: str, actor: str) -> None:
    """Store the login of a target. Write only: there is no way to read it back."""
    target = get_target(tenant, target_id)
    if kind not in ("password", "key"):
        raise HTTPException(400, "jenis kredensial harus password atau key")
    secret = str(secret or "")
    if not secret or len(secret) > 16384:
        raise HTTPException(400, "kredensial kosong atau terlalu panjang")
    if kind == "key":
        _load_key(secret)  # refuse a key paramiko cannot read now, not at login time
    # A different login has not been tried yet: the server is "belum diuji" again until
    # Uji koneksi passes. Typing the same login again changes nothing.
    try:
        old = _secret(target_id)
    except Exception:  # noqa: BLE001 - unreadable old blob: treat it as a new login
        old = None
    same = bool(old) and old.get("kind") == kind and hmac.compare_digest(
        str(old.get("secret", "")).encode(), secret.encode())
    blob = secure_store.seal(json.dumps({"kind": kind, "secret": secret}).encode(), _aad(target_id))
    with events.db() as c:
        # an admin who types the login also drops a pending rotation password (CAKRA-62)
        c.execute("INSERT INTO pam_secrets(target_id,blob,updated_at) VALUES(?,?,?) "
                  "ON CONFLICT(target_id) DO UPDATE SET blob=excluded.blob, updated_at=excluded.updated_at, "
                  "pending_blob=NULL", (target_id, blob, time.time()))
        if same:
            c.execute("UPDATE pam_targets SET auth_kind=? WHERE id=?", (kind, target_id))
        else:
            c.execute("UPDATE pam_targets SET auth_kind=?, tested_at=NULL WHERE id=?", (kind, target_id))
    audit(actor, "PAM_CREDENTIAL_SET", tenant, target=target["name"], target_id=target_id, kind=kind)


def _secret(target_id: int) -> dict | None:
    with events.db() as c:
        row = c.execute("SELECT blob FROM pam_secrets WHERE target_id=?", (target_id,)).fetchone()
    if not row:
        return None
    return json.loads(secure_store.open_sealed(bytes(row["blob"]), _aad(target_id)).decode())


def _load_key(text: str) -> paramiko.PKey:
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(text))
        except Exception:
            continue
    raise HTTPException(400, "private key tidak terbaca (OpenSSH/PEM tanpa passphrase)")


def connect(target: dict, cred: dict | None = None) -> paramiko.SSHClient:
    """SSH client logged in to a target with its stored secret (or `cred`, used by the
    password rotation to try a new one). The host key must match the pinned fingerprint;
    with none pinned yet (first test) it is recorded."""
    cred = cred or _secret(int(target["id"]))
    if not cred:
        raise RuntimeError("kredensial server belum diisi")
    if not _allowed_host(target["host"]):
        raise RuntimeError("alamat server di luar PAM_TARGET_ALLOW_CIDRS")
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(fleet._PinnedHostKeyPolicy(target.get("host_key_fp")))
    kw = {"password": cred["secret"]} if cred["kind"] == "password" else {"pkey": _load_key(cred["secret"])}
    try:
        cli.connect(target["host"], port=int(target["port"]), username=target["login_user"],
                    timeout=CONNECT_TIMEOUT, banner_timeout=CONNECT_TIMEOUT,
                    auth_timeout=CONNECT_TIMEOUT, look_for_keys=False, allow_agent=False, **kw)
    except BaseException:
        cli.close()
        raise
    return cli


def _allowed_host(host: str) -> bool:
    """PAM_TARGET_ALLOW_CIDRS (comma list, empty = any address): every address the host
    resolves to must sit inside one of the networks, so a test cannot probe other ranges."""
    nets = []
    for part in os.environ.get("PAM_TARGET_ALLOW_CIDRS", "").replace(";", ",").split(","):
        if part.strip():
            try:
                nets.append(ipaddress.ip_network(part.strip(), strict=False))
            except ValueError:
                continue
    if not nets:
        return True
    try:
        addrs = {ipaddress.ip_address(i[4][0]) for i in socket.getaddrinfo(host, None)}
    except (OSError, ValueError):
        return False
    return bool(addrs) and all(any(a in n for n in nets) for a in addrs)


def _safe_error(exc: BaseException) -> str:
    """One of a few fixed messages; the exception text itself never leaves the server."""
    if isinstance(exc, paramiko.AuthenticationException):
        return "login ditolak"
    if isinstance(exc, (paramiko.BadHostKeyException,)) or "host key" in str(exc).lower():
        return "host key berubah"
    if isinstance(exc, RuntimeError) and "kredensial" in str(exc):
        return "kredensial server belum diisi"
    return "tidak bisa tersambung"


def test_target(tenant: str, target_id: int, actor: str) -> dict:
    """Log in once. Pins the host key when none is pinned yet (trust on first use)."""
    target = get_target(tenant, target_id)
    if target["protocol"] != "ssh":
        raise HTTPException(400, "uji koneksi hanya untuk SSH")
    if not _allowed_host(target["host"]):
        audit(actor, "PAM_TARGET_TEST", tenant, target=target["name"], target_id=target_id,
              ok=False, error="OutsideAllowedCidrs")
        return {"ok": False, "error": "alamat server di luar jaringan yang diizinkan"}
    try:
        cli = connect(target)
    except Exception as exc:
        audit(actor, "PAM_TARGET_TEST", tenant, target=target["name"], target_id=target_id,
              ok=False, error=type(exc).__name__)
        return {"ok": False, "error": _safe_error(exc)}
    fp = getattr(cli, "_garuda_new_fp", None)
    cli.close()
    with events.db() as c:
        c.execute("UPDATE pam_targets SET host_key_fp=COALESCE(?, host_key_fp), tested_at=? "
                  "WHERE id=?", (fp, time.time(), target_id))
    audit(actor, "PAM_TARGET_TEST", tenant, target=target["name"], target_id=target_id, ok=True,
          pinned=fp or target["host_key_fp"])
    return {"ok": True, "host_key_fp": fp or target["host_key_fp"], "pinned_now": bool(fp)}


def _run(cli: paramiko.SSHClient, command: str, stdin: str = "", timeout: float | None = None,
         limit: int = 65536) -> tuple[int, str]:
    """Run one command on a logged-in client: (exit status, first `limit` bytes of stdout).
    Secrets go in through stdin only, never on the command line (process list, shell
    history). -1 = no exit status in time."""
    timeout = CONNECT_TIMEOUT if timeout is None else timeout
    chan = cli.get_transport().open_session(timeout=timeout)
    try:
        chan.settimeout(timeout)
        chan.exec_command(command)
        if stdin:
            chan.sendall(stdin.encode())
        chan.shutdown_write()
        out = b""
        deadline = time.monotonic() + timeout
        while len(out) < limit and time.monotonic() < deadline:
            try:
                part = chan.recv(4096)
            except socket.timeout:
                break
            if not part:
                break
            out += part
        if not chan.status_event.wait(max(0.0, deadline - time.monotonic())):
            return -1, out[:limit].decode(errors="replace")
        return chan.recv_exit_status(), out[:limit].decode(errors="replace")
    finally:
        chan.close()


def parse_os(text: str) -> tuple[str, str]:
    """(name, version) from /etc/os-release, or from `uname -sr` when that file is missing.
    Ubuntu and CentOS get the names of the dropdown; other systems keep their NAME."""
    kv = {}
    for line in (text or "").splitlines():
        key, sep, val = line.partition("=")
        if sep and key.strip().isidentifier():
            kv[key.strip().upper()] = val.strip().strip('"').strip("'")
    if kv:
        ident = kv.get("ID", "").lower()
        name = {"ubuntu": "Ubuntu", "centos": "CentOS"}.get(ident) or kv.get("NAME") or kv.get("PRETTY_NAME") or ident
        version = kv.get("VERSION_ID") or kv.get("VERSION") or ""
        return " ".join(name.split())[:64], " ".join(version.split())[:64]
    first = (text or "").strip().splitlines()[0] if (text or "").strip() else ""
    name, _, version = first.partition(" ")
    return name[:64], version.strip()[:64]


def detect_os(tenant: str, target_id: int, actor: str) -> dict:
    """CAKRA-61: log in with the stored login, read the OS and store it. SSH only, and only
    to a pinned host key (run Uji koneksi first), so it never trusts a new key itself."""
    target = get_target(tenant, target_id)
    if target["protocol"] != "ssh":
        raise HTTPException(400, "deteksi OS hanya untuk SSH; isi OS server RDP secara manual")
    if not target["host_key_fp"]:
        raise HTTPException(400, "jalankan Uji koneksi dulu agar host key server disematkan")
    try:
        cli = connect(target)
        try:
            code, out = _run(cli, "cat /etc/os-release 2>/dev/null || uname -sr")
        finally:
            cli.close()
        name, version = parse_os(out) if code == 0 else ("", "")
    except Exception as exc:
        audit(actor, "PAM_TARGET_OS_DETECT", tenant, target=target["name"], target_id=target_id,
              ok=False, error=type(exc).__name__)
        return {"ok": False, "error": _safe_error(exc)}
    if not name:
        audit(actor, "PAM_TARGET_OS_DETECT", tenant, target=target["name"], target_id=target_id,
              ok=False, error="NoOsInfo")
        return {"ok": False, "error": "OS tidak terbaca dari server"}
    with events.db() as c:
        c.execute("UPDATE pam_targets SET os_name=?, os_version=?, os_detected_at=? WHERE id=?",
                  (name, version, time.time(), target_id))
    audit(actor, "PAM_TARGET_OS_DETECT", tenant, target=target["name"], target_id=target_id, ok=True,
          os=("%s %s" % (name, version)).strip())
    return {"ok": True, "os_name": name, "os_version": version}


# ── requests ──────────────────────────────────────────────────────────────
def _row(c, request_id: int, tenant: str | None = None):
    sql = ("SELECT r.*, t.name AS target_name, t.host AS target_host, t.protocol, t.port, "
           "t.enabled AS target_enabled, t.auth_kind AS target_auth, t.host_key_fp AS target_fp, "
           "t.tested_at AS target_tested, u.name AS unit_name FROM pam_requests r "
           "LEFT JOIN pam_targets t ON t.id=r.target_id LEFT JOIN iam_units u ON u.id=r.unit_id "
           "WHERE r.id=?")
    args: list = [request_id]
    if tenant is not None:
        sql += " AND r.tenant_id=?"
        args.append(tenant)
    return c.execute(sql, args).fetchone()


def _row_ready(row) -> bool:
    return bool(row["target_name"] is not None and row["protocol"] == "ssh" and row["target_enabled"]
                and row["target_auth"] and row["target_fp"] and row["target_tested"])


def _view(c, row, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    out = dict(row)
    out["target_ready"] = _row_ready(row)
    for k in ("target_auth", "target_fp", "target_tested"):
        out.pop(k, None)
    out["approvals"] = [dict(a) for a in c.execute(
        "SELECT layer, approver, decision, note, ts FROM pam_approvals WHERE request_id=? ORDER BY id",
        (row["id"],))]
    if out["status"] == "approved":
        out["phase"] = ("upcoming" if now < out["start_at"] else "ended" if now >= out["end_at"]
                        else "in_session" if out.get("used_at") else "active")
    else:
        out["phase"] = out["status"]
    return out


def create_request(tenant: str, who: dict, target_id: int, reason: str, start_at=None,
                   end_at=None, hours=None, ip: str = "") -> dict:
    prof = iam.profile(int(who["id"]))
    if not prof["can_request"]:
        raise HTTPException(403, "jabatan Anda tidak boleh mengajukan akses; minta admin mengatur unit dan jabatan")
    if not prof["unit_id"]:
        raise HTTPException(403, "Anda belum masuk unit mana pun; minta admin mengatur unit")
    target = get_target(tenant, target_id)
    if not target["enabled"]:
        raise HTTPException(400, "server sedang dinonaktifkan")
    if not target["ready"]:
        raise HTTPException(409, NOT_READY_USER)
    if target["unit_id"] and not iam.covers(target["unit_id"], prof["unit_id"]):
        raise HTTPException(403, "server ini hanya untuk unit pemiliknya dan sub-unitnya")
    reason = " ".join(str(reason or "").split())
    if len(reason) < 5 or len(reason) > 1000:
        raise HTTPException(400, "alasan wajib diisi (5-1000 karakter)")
    cfg, now = settings(tenant), time.time()
    try:
        start = float(start_at) if start_at not in (None, "") else now
        end_given = float(end_at) if end_at not in (None, "") else None
        hours_given = float(hours) if hours not in (None, "", 0) else None
    except (TypeError, ValueError):
        raise HTTPException(400, "waktu atau jam tidak valid")
    if not all(v is None or math.isfinite(v) for v in (start, end_given, hours_given)):
        raise HTTPException(400, "waktu atau jam tidak valid")
    start = max(start, now)  # a window starting in the past starts now
    if start > now + 30 * 86400:
        raise HTTPException(400, "mulai paling lambat 30 hari dari sekarang")
    if end_given is not None:
        end = end_given
    else:
        end = start + 3600 * (hours_given if hours_given is not None else cfg["default_hours"])
    if end <= start:
        raise HTTPException(400, "waktu selesai harus setelah waktu mulai")
    if end - start > cfg["max_hours"] * 3600 + 1:
        raise HTTPException(400, "jendela akses maksimal %g jam" % cfg["max_hours"])
    expires = min(now + cfg["request_ttl_hours"] * 3600, end)
    need_second = int(bool(target["require_second"]))
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO pam_requests(tenant_id,target_id,user_id,username,unit_id,reason,start_at,"
            "end_at,need_second,status,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (tenant, target["id"], who["id"], who["username"], prof["unit_id"], reason, start, end,
             need_second, "pending", now, expires))
        rid = int(cur.lastrowid)
    audit(who["username"], "PAM_REQUEST", tenant, ip=ip, request_id=rid, target=target["name"],
          start_at=start, end_at=end, reason=reason, layers=1 + need_second)
    return get_request(tenant, rid)


DIRECT_ROLES = ("superadmin", "admin")  # = access.ADMIN, the roles that manage servers
DIRECT_RDP = "Desktop RDP di browser belum tersedia"
# CAKRA-84 (N6): a direct open is for right now. Not opened within this time = expired.
DIRECT_OPEN_SECONDS = int(os.environ.get("PAM_DIRECT_OPEN_SECONDS", "600"))
DIRECT_ALERT_RULE = "PAM-DIRECT-001"
DIRECT_TWO_LAYER = "Server ini wajib dua lapis persetujuan. Ajukan permintaan akses."
DIRECT_UNIT = "Server ini milik unit dan memakai alur persetujuan unit. Ajukan permintaan akses."


def direct_block(target: dict) -> str:
    """CAKRA-84 (N7): why an admin may not open this server directly ('' = allowed).
    Servers with two layers or a unit rule keep the normal request flow."""
    if target.get("require_second"):
        return DIRECT_TWO_LAYER
    if target.get("unit_id"):
        return DIRECT_UNIT
    return ""


def _role_now(user_id: int) -> str:
    """The role in the database right now ('' when the user is gone or disabled)."""
    from . import auth
    if not auth.AUTH_ENABLED and int(user_id) == 0:
        return "superadmin"      # dev mode without login (auth._DEV_IDENTITY)
    with events.db() as c:
        row = c.execute("SELECT role, is_active FROM users WHERE id=?", (int(user_id),)).fetchone()
    return str(row["role"]) if row and row["is_active"] else ""


def _direct_alert(tenant: str, who: dict, target: dict, rid: int, reason: str, ip: str) -> None:
    """Every direct open is an alert for the Super Admin (Alerts page)."""
    try:
        from . import detect, siem
        det = detect._det(DIRECT_ALERT_RULE, "%s @ %s #%d" % (who["username"], target["name"], rid),
                          {"request_id": rid, "user": who["username"], "role": who.get("role"),
                           "target_id": target["id"], "target": target["name"],
                           "host": target["host"], "reason": reason[:300], "ip": ip},
                          ts=time.time(), confidence=0.99,
                          title="Terminal server dibuka langsung oleh %s" % who["username"])
        siem.store_detection(det, source="pam-direct", tenant=tenant, window=1)
    except Exception as exc:  # noqa: BLE001 - the audit entry is already written
        events.audit("system", "PAM_DIRECT_ALERT_ERROR", type(exc).__name__)


def open_direct(tenant: str, who: dict, target_id: int, reason: str, ip: str = "") -> dict:
    """CAKRA-73: an admin opens the web terminal of a tested SSH server straight from the
    Server tab. It is a request approved at once (by the admin, for themselves), so the
    terminal, the recording, the window, the one-session rule and the lists all stay the
    same. Window = the default duration. Credentials never leave the server."""
    if who.get("role") not in DIRECT_ROLES:
        audit(who.get("username", ""), "PAM_DIRECT_DENIED", tenant, ip=ip, target_id=target_id,
              why="bukan admin")
        raise HTTPException(403, "hanya admin yang boleh membuka terminal langsung; ajukan permintaan akses")
    target = get_target(tenant, target_id)
    reason = " ".join(str(reason or "").split())
    if target["protocol"] != "ssh":
        why, code = DIRECT_RDP, 400
    elif not target["enabled"]:
        why, code = "server sedang dinonaktifkan", 400
    elif not target["ready"]:
        why, code = NOT_READY, 409
    elif direct_block(target):
        why, code = direct_block(target), 403
    elif not 5 <= len(reason) <= 1000:
        why, code = "alasan wajib diisi (5-1000 karakter)", 400
    else:
        why, code = "", 0
    if why:
        audit(who["username"], "PAM_DIRECT_DENIED", tenant, ip=ip, target=target["name"],
              target_id=target_id, why=why)
        raise HTTPException(code, why)
    now = time.time()
    end = now + 3600 * settings(tenant)["default_hours"]
    unit = iam.profile(int(who["id"]))["unit_id"]
    with events.db(write=True) as c:
        # N6: one open direct request per admin per server; an older unopened one ends
        old = [int(r["id"]) for r in c.execute(
            "SELECT id FROM pam_requests WHERE direct=1 AND user_id=? AND target_id=? AND "
            "status='approved' AND used_at IS NULL", (who["id"], target["id"]))]
        for oid in old:
            c.execute("UPDATE pam_requests SET status='expired', decided_at=? WHERE id=?",
                      (now, oid))
        cur = c.execute(
            "INSERT INTO pam_requests(tenant_id,target_id,user_id,username,unit_id,reason,start_at,"
            "end_at,need_second,status,created_at,expires_at,decided_at,direct) "
            "VALUES(?,?,?,?,?,?,?,?,0,'approved',?,?,?,1)",
            (tenant, target["id"], who["id"], who["username"], unit, reason, now, end, now, now, now))
        rid = int(cur.lastrowid)
        c.execute("INSERT INTO pam_approvals(request_id,layer,approver_id,approver,decision,note,ts) "
                  "VALUES(?,1,?,?,'direct',?,?)",
                  (rid, who["id"], who["username"], "dibuka langsung oleh admin", now))
    for oid in old:
        audit(who["username"], "PAM_EXPIRE", tenant, ip=ip, request_id=oid, target=target["name"],
              why="diganti buka terminal langsung yang baru")
    audit(who["username"], "PAM_DIRECT_OPEN", tenant, ip=ip, request_id=rid, target=target["name"],
          target_id=target["id"], host=target["host"], reason=reason, start_at=now, end_at=end,
          open_within=DIRECT_OPEN_SECONDS)
    _direct_alert(tenant, who, target, rid, reason, ip)
    return get_request(tenant, rid)


def get_request(tenant: str, request_id: int) -> dict:
    with events.db() as c:
        row = _row(c, request_id, tenant)
        if not row:
            raise HTTPException(404, NOT_FOUND)
        return _view(c, row)


def _layer(row) -> int:
    return 2 if row["status"] == "pending_second" else 1


def may_approve(tenant: str, who: dict, row) -> str:
    """'' when `who` may decide the open layer of the request, else why not."""
    if row["tenant_id"] != tenant:
        return "beda tenant"
    if row["status"] not in OPEN:
        return "permintaan tidak menunggu persetujuan"
    if int(row["user_id"]) == int(who["id"]):
        return "tidak boleh menyetujui permintaan sendiri"
    layer = _layer(row)
    prof = iam.profile(int(who["id"]))
    if prof["approve_layer"] != layer:
        return "jabatan Anda bukan penyetuju lapis %d" % layer
    if not iam.covers(prof["unit_id"], row["unit_id"]):
        return "Anda bukan penyetuju untuk unit pemohon"
    with events.db() as c:
        if c.execute("SELECT 1 FROM pam_approvals WHERE request_id=? AND approver_id=?",
                     (row["id"], who["id"])).fetchone():
            return "satu orang tidak boleh menyetujui dua lapis"
    return ""


def decide(tenant: str, who: dict, request_id: int, approve: bool, note: str = "",
           ip: str = "") -> dict:
    sweep()
    note = str(note or "").strip()[:500]
    if not approve and not note:
        raise HTTPException(400, "alasan penolakan wajib diisi")
    with events.db(write=True) as c:
        row = _row(c, request_id, tenant)
        if not row:
            raise HTTPException(404, NOT_FOUND)
        why = may_approve(tenant, who, row)
        if why:
            audit(who["username"], "PAM_APPROVE_DENIED", tenant, user=row["username"], ip=ip,
                  approver=who["username"], request_id=request_id, why=why)
            raise HTTPException(403, why)
        if approve and not _row_ready(row):
            audit(who["username"], "PAM_APPROVE_DENIED", tenant, user=row["username"], ip=ip,
                  approver=who["username"], request_id=request_id, why="server belum siap")
            raise HTTPException(409, NOT_READY)
        layer, now = _layer(row), time.time()
        c.execute("INSERT INTO pam_approvals(request_id,layer,approver_id,approver,decision,note,ts) "
                  "VALUES(?,?,?,?,?,?,?)", (request_id, layer, who["id"], who["username"],
                                            "approve" if approve else "reject", note, now))
        if not approve:
            status = "rejected"
        elif layer == 1 and row["need_second"]:
            status = "pending_second"
        else:
            status = "approved"
        c.execute("UPDATE pam_requests SET status=?, decided_at=? WHERE id=?",
                  (status, now if status != "pending_second" else None, request_id))
    audit(who["username"], "PAM_APPROVE" if approve else "PAM_REJECT", tenant, user=row["username"],
          ip=ip, approver=who["username"], request_id=request_id, layer=layer, status=status,
          target=row["target_name"], note=note)
    return get_request(tenant, request_id)


def cancel(tenant: str, who: dict, request_id: int) -> dict:
    with events.db(write=True) as c:
        row = _row(c, request_id, tenant)
        if not row or int(row["user_id"]) != int(who["id"]):
            raise HTTPException(404, NOT_FOUND)
        if row["status"] not in (*OPEN, "approved"):
            raise HTTPException(409, "permintaan sudah selesai")
        c.execute("UPDATE pam_requests SET status='cancelled', decided_at=? WHERE id=?",
                  (time.time(), request_id))
    stop_sessions(request_id)
    audit(who["username"], "PAM_CANCEL", tenant, request_id=request_id, target=row["target_name"])
    return get_request(tenant, request_id)


def revoke(tenant: str, actor: str, request_id: int, note: str = "") -> dict:
    with events.db(write=True) as c:
        row = _row(c, request_id, tenant)
        if not row:
            raise HTTPException(404, NOT_FOUND)
        if row["status"] not in (*OPEN, "approved"):
            raise HTTPException(409, "permintaan sudah selesai")
        c.execute("UPDATE pam_requests SET status='revoked', decided_at=? WHERE id=?",
                  (time.time(), request_id))
    stop_sessions(request_id)
    audit(actor, "PAM_REVOKE", tenant, user=row["username"], request_id=request_id,
          target=row["target_name"], note=str(note or "")[:500])
    return get_request(tenant, request_id)


def sweep(now: float | None = None) -> int:
    """Expire requests nobody decided in time. Returns how many."""
    now = time.time() if now is None else now
    with events.db(write=True) as c:
        rows = c.execute("SELECT r.id, r.tenant_id, r.username, t.name AS target_name FROM pam_requests r "
                         "LEFT JOIN pam_targets t ON t.id=r.target_id "
                         "WHERE r.status IN ('pending','pending_second') AND r.expires_at<=?",
                         (now,)).fetchall()
        rows += c.execute("SELECT r.id, r.tenant_id, r.username, t.name AS target_name "
                          "FROM pam_requests r LEFT JOIN pam_targets t ON t.id=r.target_id "
                          "WHERE r.direct=1 AND r.status='approved' AND r.used_at IS NULL AND "
                          "r.created_at<=?", (now - DIRECT_OPEN_SECONDS,)).fetchall()
        for r in rows:
            c.execute("UPDATE pam_requests SET status='expired', decided_at=? WHERE id=?", (now, r["id"]))
    for r in rows:
        audit("system", "PAM_EXPIRE", r["tenant_id"], user=r["username"], request_id=r["id"],
              target=r["target_name"])
    return len(rows)


def list_requests(tenant: str, who: dict, scope: str = "mine", limit: int = 200) -> list[dict]:
    """scope: mine | approve (waiting for me) | all (staff that may see everything)."""
    sweep()
    limit = max(1, min(int(limit or 200), 500))
    with events.db() as c:
        if scope == "mine":
            rows = c.execute("SELECT id FROM pam_requests WHERE tenant_id=? AND user_id=? "
                             "ORDER BY id DESC LIMIT ?", (tenant, who["id"], limit)).fetchall()
        elif scope == "all":
            if who["role"] not in STAFF_VIEW:
                raise HTTPException(403, "Akses ditolak: role tidak berwenang")
            rows = c.execute("SELECT id FROM pam_requests WHERE tenant_id=? ORDER BY id DESC LIMIT ?",
                             (tenant, limit)).fetchall()
        elif scope == "approve":
            rows = c.execute("SELECT id FROM pam_requests WHERE tenant_id=? AND status IN "
                             "('pending','pending_second') ORDER BY id LIMIT 500", (tenant,)).fetchall()
        else:
            raise HTTPException(400, "scope tidak dikenal")
        out = []
        for r in rows:
            row = _row(c, r["id"])
            if scope == "approve" and may_approve(tenant, who, row):
                continue
            out.append(_view(c, row))
    return out


def approvers_for(tenant: str, request: dict) -> list[str]:
    layer = 2 if request["status"] == "pending_second" else 1
    done = {a["approver"] for a in request.get("approvals", [])}
    return [a["username"] for a in iam.approvers(tenant, request["unit_id"], layer)
            if a["username"] not in done and a["id"] != request["user_id"]]


# ── login through the PAM ─────────────────────────────────────────────────
class Denied(Exception):
    pass


class NotReady(Denied):
    """The target was never tested (or moved since): the user gets one plain sentence."""


class Used(Denied):
    """The single session of this approval is in use or over: one plain sentence."""


def check_login(who: dict, request_id: int, ip: str = "") -> tuple[dict, dict]:
    """(request, target) when `who` may open a session now; else audit and raise Denied."""
    tenant = who["tenant_id"]
    with events.db() as c:
        row = _row(c, request_id)
    why = ""
    if not row or (row["tenant_id"] != tenant and who["role"] != "superadmin"):
        why = "permintaan tidak ditemukan"
    elif int(row["user_id"]) != int(who["id"]):
        why = "permintaan milik user lain"
    elif row["status"] == "used":
        why = USED
    elif row["status"] == "approved" and row["used_at"]:
        why = IN_USE
    elif row["status"] != "approved":
        why = "permintaan belum/tidak disetujui (%s)" % row["status"]
    elif time.time() < row["start_at"]:
        why = "di luar jendela akses (belum mulai)"
    elif time.time() >= row["end_at"]:
        why = "di luar jendela akses (sudah berakhir)"
    elif not row["target_enabled"]:
        why = "server dinonaktifkan"
    elif row["protocol"] != "ssh":
        why = "protokol %s belum didukung lewat web" % row["protocol"]
    elif row["direct"] and _role_now(who["id"]) not in DIRECT_ROLES:
        why = "akses langsung hanya untuk admin; peran Anda sudah berubah"     # N6
    elif row["direct"] and not row["used_at"] and \
            time.time() > float(row["created_at"]) + DIRECT_OPEN_SECONDS:
        why = "akses langsung kedaluwarsa; tekan Buka terminal lagi"
    if why:
        audit(who["username"], "PAM_LOGIN_DENIED", row["tenant_id"] if row else tenant, ip=ip,
              request_id=request_id, target=row["target_name"] if row else "", why=why)
        raise Used(why) if why in (USED, IN_USE) else Denied(why)
    target = get_target(row["tenant_id"], row["target_id"])
    if not target["host_key_fp"]:
        why = "host key server belum disematkan; admin perlu menjalankan uji koneksi"
    elif not target["has_credential"]:
        why = "kredensial server belum diisi"
    elif not target["ready"]:
        why = "server belum lulus uji koneksi sejak terakhir diubah"
    if why:
        audit(who["username"], "PAM_LOGIN_DENIED", row["tenant_id"], ip=ip, request_id=request_id,
              target=row["target_name"], why=why)
        raise NotReady(NOT_READY_USER)
    return dict(row), target


def claim(who: dict, request_id: int, ip: str = "") -> tuple[dict, dict, float]:
    """check_login, then take the single use of the request. The UPDATE only matches
    an approved, unclaimed request inside its window, so of two opens at the same time
    exactly one gets a row; the other is refused like a request already in use."""
    req, target = check_login(who, request_id, ip)
    now = time.time()
    with events.db(write=True) as c:
        won = c.execute("UPDATE pam_requests SET used_at=? WHERE id=? AND user_id=? AND "
                        "status='approved' AND used_at IS NULL AND start_at<=? AND end_at>?",
                        (now, request_id, who["id"], now, now)).rowcount == 1
    if not won:
        audit(who["username"], "PAM_LOGIN_DENIED", req["tenant_id"], ip=ip, request_id=request_id,
              target=req["target_name"], why=IN_USE)
        raise Used(IN_USE)
    return req, target, now


def release(request_id: int, claimed_at: float) -> None:
    """Undo a claim whose login to the server failed: no session ran, the approval was
    not used. Only that very claim, and only while the request is still approved."""
    with events.db(write=True) as c:
        c.execute("UPDATE pam_requests SET used_at=NULL WHERE id=? AND used_at=? AND status='approved' "
                  "AND NOT EXISTS (SELECT 1 FROM pam_sessions WHERE request_id=?)",
                  (request_id, claimed_at, request_id))


def start_session(req: dict, target: dict, who: dict, ip: str = "") -> int:
    with events.db() as c:
        cur = c.execute("INSERT INTO pam_sessions(tenant_id,request_id,target_id,user_id,username,"
                        "started_at) VALUES(?,?,?,?,?,?)",
                        (req["tenant_id"], req["id"], target["id"], who["id"], who["username"], time.time()))
        sid = int(cur.lastrowid)
        c.execute("UPDATE pam_sessions SET recording=? WHERE id=?", ("%d.rec" % sid, sid))
    audit(who["username"], "PAM_SESSION_START", req["tenant_id"], ip=ip, session_id=sid,
          request_id=req["id"], target=target["name"], host=target["host"])
    return sid


def end_session(sid: int, why: str, bytes_in: int, bytes_out: int) -> None:
    with events.db(write=True) as c:
        row = c.execute("SELECT * FROM pam_sessions WHERE id=?", (sid,)).fetchone()
        c.execute("UPDATE pam_sessions SET ended_at=?, end_reason=?, bytes_in=?, bytes_out=? "
                  "WHERE id=? AND ended_at IS NULL", (time.time(), why, bytes_in, bytes_out, sid))
        # CAKRA-51: the approval is used up; cancelled/revoked keep their own status.
        c.execute("UPDATE pam_requests SET status='used' WHERE id=? AND status='approved'",
                  (row["request_id"],))
        target = c.execute("SELECT name FROM pam_targets WHERE id=?", (row["target_id"],)).fetchone()
    audit(row["username"], "PAM_SESSION_END", row["tenant_id"], session_id=sid,
          request_id=row["request_id"], target=target["name"] if target else "", why=why,
          seconds=round(time.time() - row["started_at"]), bytes_in=bytes_in, bytes_out=bytes_out)


def session_should_stop(sid: int) -> str:
    """'' while the session may go on, else why it must end now."""
    with events.db() as c:
        row = c.execute("SELECT s.stop_requested, s.user_id, r.status, r.end_at, r.direct "
                        "FROM pam_sessions s JOIN pam_requests r ON r.id=s.request_id "
                        "WHERE s.id=?", (sid,)).fetchone()
    if not row:
        return "sesi hilang"
    if row["direct"] and _role_now(row["user_id"]) not in DIRECT_ROLES:
        return "peran pemilik akses langsung berubah"     # N6: demoted = live shell ends
    if row["status"] != "approved":
        return "akses dicabut (%s)" % row["status"]
    if row["stop_requested"]:
        return "dihentikan admin"
    if time.time() >= row["end_at"]:
        return "jendela akses berakhir"
    return ""


def stop_sessions(request_id: int) -> None:
    with events.db() as c:
        c.execute("UPDATE pam_sessions SET stop_requested=1 WHERE request_id=? AND ended_at IS NULL",
                  (request_id,))


def stop_session(tenant: str, sid: int, actor: str) -> dict:
    with events.db(write=True) as c:
        row = c.execute("SELECT * FROM pam_sessions WHERE id=? AND tenant_id=?", (sid, tenant)).fetchone()
        if not row:
            raise HTTPException(404, NOT_FOUND)
        c.execute("UPDATE pam_sessions SET stop_requested=1 WHERE id=?", (sid,))
    audit(actor, "PAM_SESSION_KILL", tenant, user=row["username"], session_id=sid,
          request_id=row["request_id"])
    return {"ok": True, "id": sid, "live": row["ended_at"] is None}


def list_sessions(tenant: str, who: dict, user: str = "", limit: int = 200) -> list[dict]:
    limit = max(1, min(int(limit or 200), 500))
    sql = ("SELECT s.*, t.name AS target_name, t.host AS target_host, "
           "COALESCE(r.direct, 0) AS direct FROM pam_sessions s "
           "LEFT JOIN pam_targets t ON t.id=s.target_id "
           "LEFT JOIN pam_requests r ON r.id=s.request_id WHERE s.tenant_id=?")
    args: list = [tenant]
    if who["role"] not in STAFF_VIEW:
        sql += " AND s.user_id=?"
        args.append(who["id"])
    elif user:
        sql += " AND LOWER(s.username)=?"
        args.append(user.strip().lower())
    sql += " ORDER BY s.id DESC LIMIT ?"
    args.append(limit)
    with events.db() as c:
        rows = [dict(r) for r in c.execute(sql, args)]
    for r in rows:
        r.pop("recording", None)
        r["has_recording"] = (rec_dir() / ("%d.rec" % r["id"])).exists()
    return rows


# ── recordings: asciicast v2, one sealed line per event ───────────────────
class Recorder:
    """Input and output of one terminal session, kept on the server. Each line is
    sealed on its own, so a crash loses at most the last line and the file never holds
    clear text (keystrokes can contain passwords typed on the target)."""

    def __init__(self, sid: int, cols: int, rows: int, meta: dict) -> None:
        rec_dir().mkdir(parents=True, exist_ok=True)
        self.sid, self.t0, self.size, self.full = sid, time.monotonic(), 0, False
        self._lock = threading.Lock()
        path = rec_dir() / ("%d.rec" % sid)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self._f = os.fdopen(fd, "ab")
        self._line({"version": 2, "width": cols, "height": rows, "timestamp": int(time.time()), **meta})

    def _line(self, value) -> None:
        raw = json.dumps(value, ensure_ascii=False).encode()
        blob = base64.b64encode(secure_store.seal(raw, b"pam-rec:%d" % self.sid)) + b"\n"
        with self._lock:
            if self._f.closed or self.full:
                return
            if self.size + len(blob) > REC_MAX_BYTES:
                self.full = True
                blob = base64.b64encode(secure_store.seal(json.dumps(
                    [round(time.monotonic() - self.t0, 4), "m", "rekaman penuh"]).encode(),
                    b"pam-rec:%d" % self.sid)) + b"\n"
            self._f.write(blob)
            self._f.flush()
            self.size += len(blob)

    def event(self, kind: str, data: bytes) -> bool:
        """Record one event. False once the recording is full: the caller must then end
        the session, never let it go on unrecorded."""
        if self.full:
            return False
        self._line([round(time.monotonic() - self.t0, 4), kind, data.decode("utf-8", "replace")])
        return not self.full

    def close(self) -> None:
        with self._lock:
            if not self._f.closed:
                self._f.close()


def read_recording(tenant: str, sid: int, actor: str) -> str:
    """The recording as asciicast v2 text (staff only; the read itself is audited)."""
    with events.db() as c:
        row = c.execute("SELECT * FROM pam_sessions WHERE id=? AND tenant_id=?", (sid, tenant)).fetchone()
    path = rec_dir() / ("%d.rec" % sid)
    if not row or not path.exists():
        raise HTTPException(404, NOT_FOUND)
    lines = []
    with path.open("rb") as fh:
        raws = [ln.rstrip(b"\r\n") for ln in fh if ln.strip()]
    for raw in raws:
        try:
            lines.append(secure_store.open_sealed(base64.b64decode(raw), b"pam-rec:%d" % sid).decode())
        except Exception:
            lines.append(json.dumps([0, "m", "baris rekaman rusak"]))
    audit(actor, "PAM_RECORDING_VIEW", tenant, user=row["username"], session_id=sid)
    return "\n".join(lines) + "\n"


# ── audit view per user ───────────────────────────────────────────────────
def audit_log(tenant: str, user: str = "", limit: int = 200) -> list[dict]:
    """PAM_* and IAM_* rows of a tenant; with `user`, those by or about that user."""
    limit = max(1, min(int(limit or 200), 1000))
    sql = ("SELECT id, ts, actor, action, target, ip, detail_json FROM audit_log "
           "WHERE (action>='IAM_' AND action<'IAM`' OR action>='PAM_' AND action<'PAM`') "
           "AND json_extract(detail_json,'$.tenant')=?")
    args: list = [tenant]
    if user:
        u = user.strip().lower()
        sql += " AND (LOWER(actor)=? OR LOWER(COALESCE(json_extract(detail_json,'$.user'),''))=?)"
        args += [u, u]
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    with events.db() as c:
        rows = [dict(r) for r in c.execute(sql, args)]
    for r in rows:
        r["detail"] = json.loads(r.pop("detail_json") or "{}")
    return rows
