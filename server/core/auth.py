"""Auth panel — token Bearer, Argon2id, RBAC & Multi-User Management.

Menghadirkan sistem otentikasi lengkap:
  - Super Admin default ('admin' & 'superadmin') dengan kredensial ter-hash Argon2id.
  - Multi-user dengan Role-Based Access Control (superadmin, admin, operator, auditor).
  - Manajemen User lengkap: Tambah, Ubah, Ganti Password, Status Aktif, & Hapus.
  - Rate-limit progresif anti brute-force per-IP dan per-akun.
  - Audit trail ketat untuk setiap aksi autentikasi dan manajemen user.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import threading
import time
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, VerificationError
from fastapi import Header, HTTPException

from . import events

ADMIN_PASSWORD = os.environ.get("GARUDA_ADMIN_PASSWORD", "")
TOKEN_TTL = float(os.environ.get("GARUDA_TOKEN_TTL", "28800"))  # legacy opaque token
ACCESS_TTL = max(60, min(int(os.environ.get("PAM_ACCESS_TTL", "3600")), 3600))
REFRESH_TTL = int(os.environ.get("PAM_REFRESH_TTL", "604800"))
JWT_ISSUER = "cakra-siaga"
VALID_ROLES = {"superadmin", "admin", "operator", "auditor", "supervisor", "investigator", "user"}
MFA_ROLES = {"admin", "supervisor", "investigator"}
AUTH_ENABLED = bool(ADMIN_PASSWORD)
BREAK_GLASS = "break_glass"
_JWT_KEY: bytes | None = None
_JWT_LOCK = threading.Lock()

if not AUTH_ENABLED and os.environ.get("GARUDA_DEMO_MODE", "") not in ("1", "true", "yes"):
    import sys
    sys.stderr.write(
        "\n[FATAL] GARUDA_ADMIN_PASSWORD kosong → auth akan OFF. Ditolak.\n"
        "  Set GARUDA_ADMIN_PASSWORD=<password kuat>, atau GARUDA_DEMO_MODE=1 untuk lab terisolasi.\n\n"
    )
    sys.exit(3)

# PasswordHasher memakai Argon2id dengan memory-cost & parallelism teruji
_ph = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=1)
_PWHASH: str | None = _ph.hash(ADMIN_PASSWORD) if AUTH_ENABLED else None


# ── JWT access token / refresh session helpers ───────────────
def _jwt_key() -> bytes:
    global _JWT_KEY
    if _JWT_KEY is not None:
        return _JWT_KEY
    with _JWT_LOCK:
        if _JWT_KEY is not None:
            return _JWT_KEY
        path = Path(events.DATA_DIR) / "pam_jwt.key"
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                key = path.read_bytes()
            else:
                key = secrets.token_bytes(32)
                path.write_bytes(key)
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass
        except OSError:
            key = hashlib.sha256((ADMIN_PASSWORD or "cakra-dev").encode()).digest()
        _JWT_KEY = key
        return key


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_dec(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))


def _jwt_encode(payload: dict) -> str:
    header = _b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = _b64u(json.dumps(payload, separators=(",", ":"), default=str).encode())
    sig = hmac.new(_jwt_key(), f"{header}.{body}".encode("ascii"), hashlib.sha256).digest()
    return f"{header}.{body}.{_b64u(sig)}"


def _jwt_decode(token: str) -> dict | None:
    if not token or token.count(".") != 2:
        return None
    try:
        header_b64, body_b64, sig_b64 = token.split(".")
        header = json.loads(_b64u_dec(header_b64))
        if header.get("alg") != "HS256" or header.get("typ") != "JWT":
            return None
        expected = hmac.new(_jwt_key(), f"{header_b64}.{body_b64}".encode("ascii"), hashlib.sha256).digest()
        if not hmac.compare_digest(_b64u_dec(sig_b64), expected):
            return None
        payload = json.loads(_b64u_dec(body_b64))
        if payload.get("iss") != JWT_ISSUER:
            return None
        if float(payload.get("exp", 0)) <= time.time() - 5:
            return None
        if not payload.get("sub") or not payload.get("jti"):
            return None
        return payload
    except (ValueError, TypeError, KeyError):
        return None


def _is_jwt(token: str) -> bool:
    return bool(token) and token.count(".") == 2 and token.startswith("eyJ")


def _session_valid(payload: dict) -> bool:
    with events.db() as c:
        row = c.execute(
            "SELECT s.revoked_at, s.expires_at, u.is_active "
            "FROM sessions s JOIN users u ON u.id=s.user_id "
            "WHERE s.token_jti=?",
            (payload.get("jti"),),
        ).fetchone()
    if not row:
        return False
    return (row["revoked_at"] is None and float(row["expires_at"]) > time.time()
            and bool(row["is_active"]))


def create_session(user: dict, ip: str = "", user_agent: str = "", ttl: int | None = None,
                   kind: str = "login", reason: str = "") -> dict:
    now = time.time()
    lifetime = int(ttl or ACCESS_TTL)
    expires_at = now + lifetime
    jti = secrets.token_urlsafe(24)
    if kind == BREAK_GLASS:  # T1: emergency access ends at its own expiry
        refresh, refresh_hash, refresh_expires = "", "", None
    else:
        refresh = secrets.token_urlsafe(48)
        refresh_hash = hashlib.sha256(refresh.encode()).hexdigest()
        refresh_expires = now + REFRESH_TTL
    payload = {
        "iss": JWT_ISSUER, "sub": user["username"], "uid": user["id"],
        "role": user["role"], "jti": jti, "iat": int(now), "exp": int(expires_at),
        "kind": kind,
    }
    token = _jwt_encode(payload)
    with events.db() as c:
        c.execute(
            "INSERT INTO sessions(ts, user_id, token_jti, issued_at, expires_at, revoked_at, "
            "ip, user_agent, refresh_hash, refresh_expires_at, kind, reason) "
            "VALUES (?,?,?,?,?,NULL,?,?,?,?,?,?)",
            (now, user["id"], jti, now, expires_at, ip, user_agent,
             refresh_hash, refresh_expires, kind, reason),
        )
    return {"token": token, "refresh_token": refresh, "expires_in": lifetime,
            "expires_at": expires_at, "jti": jti, "kind": kind}


def revoke_session(token: str) -> int:
    if not token:
        return 0
    if _is_jwt(token):
        payload = _jwt_decode(token)
        if not payload:
            return 0
        with events.db() as c:
            cur = c.execute("UPDATE sessions SET revoked_at=? WHERE token_jti=? AND revoked_at IS NULL",
                            (time.time(), payload.get("jti")))
        return int(cur.rowcount or 0)
    th = hashlib.sha256(token.encode()).hexdigest()
    with events.db() as c:
        cur = c.execute("DELETE FROM tokens WHERE token_hash=?", (th,))
    return int(cur.rowcount or 0)


def revoke_all_sessions(user_id: int) -> int:
    with events.db() as c:
        cur = c.execute("UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL",
                        (time.time(), user_id))
    return int(cur.rowcount or 0)


def refresh_session(refresh_token: str, ip: str = "", user_agent: str = "") -> dict:
    th = hashlib.sha256(str(refresh_token or "").encode()).hexdigest()
    with events.db() as c:
        row = c.execute(
            "SELECT * FROM sessions WHERE refresh_hash=? AND revoked_at IS NULL AND refresh_expires_at>?",
            (th, time.time()),
        ).fetchone()
    # kind check: break-glass sessions from older versions still own one
    if not refresh_token or not row or row["kind"] == BREAK_GLASS:
        raise HTTPException(401, "Refresh token tidak valid atau kedaluwarsa")
    user = get_user_by_id(int(row["user_id"]))
    if not user or not user.get("is_active"):
        raise HTTPException(403, "Akun tidak aktif")
    with events.db() as c:
        c.execute("UPDATE sessions SET revoked_at=? WHERE id=?", (time.time(), row["id"]))
    return create_session(user, ip=ip, user_agent=user_agent,
                          kind=row["kind"] or "login", reason=row["reason"] or "")


def list_sessions(user_id: int, active_only: bool = True) -> list[dict]:
    sql = ("SELECT id, issued_at, expires_at, revoked_at, ip, user_agent, kind, reason "
           "FROM sessions WHERE user_id=?")
    if active_only:
        sql += " AND revoked_at IS NULL AND expires_at>?"
        params: tuple = (user_id, time.time())
    else:
        params = (user_id,)
    sql += " ORDER BY issued_at DESC LIMIT 50"
    with events.db() as c:
        rows = c.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


# ── audit_log (durable PAM/security audit, separate from legacy events.audit) ──
def audit_event(actor: str, action: str, target: str = "", detail=None,
                ip: str = "", user_agent: str = "", actor_id: int | None = None) -> None:
    if actor_id is None and actor:
        user = get_user_by_username(actor)
        actor_id = int(user["id"]) if user else None
    try:
        from . import secure_audit
        secure_audit.append(actor or "", action, detail or {}, actor_id=actor_id,
                            target=target or "", ip=ip or "", user_agent=user_agent or "")
    except Exception as exc:
        events.audit("auth", "AUDIT_LOG_ERROR", f"{type(exc).__name__}: {exc}"[:240])


def list_audit(limit: int = 200, actor: str = "", action: str = "", since: float | None = None) -> list[dict]:
    n = max(1, min(int(limit or 200), 1000))
    sql = "SELECT * FROM audit_log WHERE 1=1"
    params: list = []
    if actor:
        sql += " AND LOWER(actor)=?"
        params.append(actor.strip().lower())
    if action:
        sql += " AND action=?"
        params.append(action)
    if since:
        sql += " AND ts>=?"
        params.append(float(since))
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(n)
    with events.db() as c:
        rows = c.execute(sql, tuple(params)).fetchall()
    out = []
    for row in rows:
        item = dict(row)
        try:
            item["detail"] = json.loads(item.get("detail_json") or "{}")
        except (TypeError, ValueError):
            item["detail"] = {"text": item.get("detail_json") or ""}
        item["timestamp"] = item.get("ts")
        out.append(item)
    return out


class IdentityProvider:
    """Interface adapter; local auth is the default provider."""

    name = "local"

    def authenticate(self, username: str, password: str, mfa_code: str = "", client: str = "") -> dict:
        return login(username, password, client, mfa_code)

    def get_user(self, username: str) -> dict | None:
        return get_user_by_username(username)


LOCAL_IDENTITY_PROVIDER = IdentityProvider()


# ── rate-limit / lockout progresif ────────────────────────────
class _Limiter:
    def __init__(self, base: int = 5, cap: int = 300) -> None:
        self.base, self.cap = base, cap
        self.hits: dict[str, dict] = {}

    def blocked(self, key: str) -> bool:
        h = self.hits.get(key)
        return bool(h and time.time() < h["until"])

    def fail(self, key: str) -> None:
        h = self.hits.setdefault(key, {"n": 0, "until": 0.0})
        h["n"] += 1
        h["until"] = time.time() + min(self.cap, self.base * (2 ** min(h["n"], 6)))

    def reset(self, key: str) -> None:
        self.hits.pop(key, None)


_login_lim = _Limiter()

_PANEL_SIEM_SOURCE = "default/cakra-panel"
_AUTH_SIEM_ACTION = {
    "LOGIN_FAIL": "failed",
    "LOGIN_LOCKED": "locked",
    "LOGIN_DENIED": "denied",
    "LOGIN_SUCCESS": "success",
}
_AUTH_SIEM_STATUS = {
    "LOGIN_FAIL": 401,
    "LOGIN_LOCKED": 429,
    "LOGIN_DENIED": 403,
    "LOGIN_SUCCESS": 200,
}
_LOCKOUT_WINDOW = 60.0
_LOCKOUT_MAX_EVENTS = 8
_lockout_hits: dict[str, list[float]] = {}
_lockout_lock = threading.Lock()


def _should_ingest_lockout(client: str) -> bool:
    """Batasi event 429 per IP/60s: cukup untuk threshold, tidak jadi log flood."""
    now = time.time()
    with _lockout_lock:
        hits = [t for t in _lockout_hits.get(client, [])
                if now - t < _LOCKOUT_WINDOW]
        if len(hits) >= _LOCKOUT_MAX_EVENTS:
            _lockout_hits[client] = hits
            return False
        hits.append(now)
        _lockout_hits[client] = hits
        if len(_lockout_hits) > 2048:
            stale = [k for k, v in _lockout_hits.items()
                     if not v or v[-1] < now - 300]
            for k in stale:
                _lockout_hits.pop(k, None)
        return True


def _auth_event(action: str, username: str, client: str, detail: str) -> None:
    """Audit lokal + umpan SIEM agar lockout panel masuk live alert."""
    events.audit("auth", action, detail)
    if action == "LOGIN_LOCKED" and not _should_ingest_lockout(str(client)):
        return
    try:
        from . import siem
        siem.ingest(_PANEL_SIEM_SOURCE, [{
            "ts": time.time(),
            "type": "auth",
            "action": _AUTH_SIEM_ACTION.get(action, action.lower()),
            "src_ip": str(client),
            "user": str(username),
            "service": "panel",
            "host": "cakra",
            "status": _AUTH_SIEM_STATUS.get(action, 0),
            "detail": str(detail)[:512],
        }], actor="auth")
    except Exception as exc:
        events.audit("auth", "SIEM_BRIDGE_ERROR",
                     f"{type(exc).__name__}: {exc}"[:240])


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(hash_str: str, candidate: str) -> bool:
    if not hash_str or not candidate:
        return False
    try:
        return _ph.verify(hash_str, candidate)
    except (VerificationError, Argon2Error):
        return False


# ── User Repository & Super Admin Seeding ──────────────────────
def init_db() -> None:
    """Tambah kolom MFA dan tabel sesi/audit PAM; idempoten untuk SQLite lama."""
    try:
        from . import secure_audit
        secure_audit.init_db()
    except Exception:
        pass
    with events.db() as c:
        for ddl in (
            "ALTER TABLE users ADD COLUMN mfa_secret TEXT",
            "ALTER TABLE users ADD COLUMN mfa_enabled INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE users ADD COLUMN mfa_verified_at REAL",
            "ALTER TABLE users ADD COLUMN mfa_last_step INTEGER",
            "ALTER TABLE users ADD COLUMN mfa_required INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE audit_log ADD COLUMN actor_id INTEGER",
            "ALTER TABLE audit_log ADD COLUMN target TEXT DEFAULT ''",
            "ALTER TABLE audit_log ADD COLUMN ip TEXT DEFAULT ''",
            "ALTER TABLE audit_log ADD COLUMN user_agent TEXT DEFAULT ''",
            "ALTER TABLE audit_log ADD COLUMN detail TEXT DEFAULT '{}'",
            "ALTER TABLE audit_log ADD COLUMN timestamp REAL",
        ):
            try:
                c.execute(ddl)
            except Exception:
                pass
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS sessions(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL NOT NULL,
              user_id INTEGER NOT NULL,
              token_jti TEXT NOT NULL UNIQUE,
              issued_at REAL NOT NULL,
              expires_at REAL NOT NULL,
              revoked_at REAL,
              ip TEXT DEFAULT '',
              user_agent TEXT DEFAULT '',
              refresh_hash TEXT DEFAULT '',
              refresh_expires_at REAL,
              kind TEXT NOT NULL DEFAULT 'login',
              reason TEXT DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, revoked_at);
            CREATE INDEX IF NOT EXISTS idx_sessions_refresh ON sessions(refresh_hash);
            CREATE INDEX IF NOT EXISTS idx_audit_actor_id ON audit_log(actor_id, ts);
            """
        )


def ensure_superadmin() -> None:
    """Pastikan setidaknya ada 1 akun superadmin di tabel users."""
    events.init_db()
    with events.db() as c:
        row = c.execute("SELECT id FROM users WHERE role='superadmin' AND is_active=1 LIMIT 1").fetchone()
        if row:
            return
        pw = ADMIN_PASSWORD or "GarudaOpsec#2026"
        pwhash = _ph.hash(pw)
        now = time.time()
        # Seed 'admin'
        c.execute(
            """
            INSERT OR REPLACE INTO users(ts, username, password_hash, role, full_name, email, is_active, created_at)
            VALUES (?, 'admin', ?, 'superadmin', 'Super Administrator', 'admin@garudaopsec.local', 1, ?)
            """,
            (now, pwhash, now),
        )
        # Seed alias 'superadmin'
        c.execute(
            """
            INSERT OR REPLACE INTO users(ts, username, password_hash, role, full_name, email, is_active, created_at)
            VALUES (?, 'superadmin', ?, 'superadmin', 'Super Administrator', 'superadmin@garudaopsec.local', 1, ?)
            """,
            (now, pwhash, now),
        )
    events.audit("auth", "SUPERADMIN_SEEDED", "Akun Super Admin (admin / superadmin) berhasil diinisialisasi")


def get_user_by_username(username: str) -> dict | None:
    u = username.strip().lower()
    with events.db() as c:
        row = c.execute("SELECT * FROM users WHERE LOWER(username)=?", (u,)).fetchone()
    return dict(row) if row else None


def get_user_by_id(user_id: int) -> dict | None:
    with events.db() as c:
        row = c.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    return dict(row) if row else None


def is_superadmin(username: str) -> bool:
    user = get_user_by_username(username)
    return bool(user and user.get("role") == "superadmin")


def list_users() -> list[dict]:
    with events.db() as c:
        rows = c.execute(
            "SELECT id, ts, username, role, full_name, email, is_active, created_at, last_login, "
            "mfa_enabled, mfa_required FROM users ORDER BY id ASC"
        ).fetchall()
    return [dict(r) for r in rows]


def create_user(
    username: str,
    password: str,
    role: str = "operator",
    full_name: str = "",
    email: str = "",
    is_active: bool = True,
    actor: str = "superadmin",
) -> dict:
    u = username.strip().lower()
    if not re.match(r"^[a-zA-Z0-9_\-\.]{3,32}$", u):
        raise HTTPException(400, "Username harus berupa alfanumerik 3-32 karakter (boleh _, -, .)")
    if len(password) < 6:
        raise HTTPException(400, "Password minimal 6 karakter")
    valid_roles = VALID_ROLES
    if role.lower() not in valid_roles:
        raise HTTPException(400, f"Role tidak valid. Pilihan: {', '.join(sorted(valid_roles))}")
    if role.lower() == "superadmin" and not is_superadmin(actor):
        raise HTTPException(403, "Hanya Super Admin yang dapat membuat akun Super Admin")

    if get_user_by_username(u):
        raise HTTPException(409, f"Username '{u}' sudah terdaftar")

    now = time.time()
    pwhash = _ph.hash(password)
    mfa_secret = totp_secret() if role.lower() in MFA_ROLES else None
    with events.db() as c:
        cur = c.execute(
            """
            INSERT INTO users(ts, username, password_hash, role, full_name, email, is_active,
                              created_at, mfa_secret, mfa_enabled, mfa_required)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (now, u, pwhash, role.lower(), full_name.strip(), email.strip(),
             1 if is_active else 0, now, mfa_secret, 1 if role.lower() in MFA_ROLES else 0),
        )
        new_id = cur.lastrowid

    audit_event(actor, "user_created", target=u,
                detail={"user_id": new_id, "role": role.lower(), "mfa_required": role.lower() in MFA_ROLES})
    events.audit(actor, "USER_CREATED", f"id={new_id} username={u} role={role.lower()}")
    out = {
        "id": new_id,
        "username": u,
        "role": role.lower(),
        "full_name": full_name.strip(),
        "email": email.strip(),
        "is_active": 1 if is_active else 0,
        "created_at": now,
        "last_login": None,
        "mfa_enabled": 0,
        "mfa_required": role.lower() in MFA_ROLES,
    }
    if mfa_secret:
        out["mfa_secret"] = mfa_secret
        out["mfa_otpauth"] = _otpauth_uri(u, mfa_secret)
    return out


def update_user(
    user_id: int,
    password: str | None = None,
    role: str | None = None,
    full_name: str | None = None,
    email: str | None = None,
    is_active: bool | None = None,
    actor: str = "superadmin",
) -> dict:
    user = get_user_by_id(user_id)
    if not user:
        raise HTTPException(404, "User tidak ditemukan")
    if (user["role"] == "superadmin" or (role and role.lower() == "superadmin")) \
            and not is_superadmin(actor):
        raise HTTPException(403, "Hanya Super Admin yang dapat mengubah akun Super Admin")

    # Mencegah deaktifasi / demosi satu-satunya superadmin aktif
    if user["role"] == "superadmin":
        if (role and role.lower() != "superadmin") or (is_active is False):
            with events.db() as c:
                count = c.execute("SELECT COUNT(*) FROM users WHERE role='superadmin' AND is_active=1 AND id!=?", (user_id,)).fetchone()[0]
            if count == 0:
                raise HTTPException(400, "Tidak dapat menonaktifkan atau mengubah role Super Admin terakhir")

    updates = []
    params = []
    if full_name is not None:
        updates.append("full_name = ?")
        params.append(full_name.strip())
    if email is not None:
        updates.append("email = ?")
        params.append(email.strip())
    if role is not None:
        valid_roles = VALID_ROLES
        if role.lower() not in valid_roles:
            raise HTTPException(400, f"Role tidak valid. Pilihan: {', '.join(sorted(valid_roles))}")
        updates.append("role = ?")
        params.append(role.lower())
        updates.append("mfa_required = ?")
        params.append(1 if role.lower() in MFA_ROLES else 0)
        if role.lower() in MFA_ROLES and not user.get("mfa_secret"):
            updates.append("mfa_secret = ?")
            params.append(totp_secret())
            updates.append("mfa_enabled = 0")
    if is_active is not None:
        updates.append("is_active = ?")
        params.append(1 if is_active else 0)
    if password:
        if len(password) < 6:
            raise HTTPException(400, "Password baru minimal 6 karakter")
        updates.append("password_hash = ?")
        params.append(_ph.hash(password))

    if updates:
        params.append(user_id)
        with events.db() as c:
            c.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?", tuple(params))
        changed = {}
        if role is not None:
            changed["role"] = role.lower()
        if is_active is not None:
            changed["is_active"] = bool(is_active)
        audit_event(actor, "user_updated", target=user["username"],
                    detail={"user_id": user_id, **changed})
        events.audit(actor, "USER_UPDATED", f"id={user_id} username={user['username']}")

    return get_user_by_id(user_id)


def delete_user(user_id: int, actor: str = "superadmin") -> bool:
    user = get_user_by_id(user_id)
    if not user:
        raise HTTPException(404, "User tidak ditemukan")
    if user["role"] == "superadmin" and not is_superadmin(actor):
        raise HTTPException(403, "Hanya Super Admin yang dapat menghapus akun Super Admin")

    # Mencegah self-deletion
    if user["username"].lower() == actor.lower():
        raise HTTPException(400, "Tidak dapat menghapus akun sendiri yang sedang aktif")

    # Mencegah penghapusan superadmin terakhir
    if user["role"] == "superadmin":
        with events.db() as c:
            count = c.execute("SELECT COUNT(*) FROM users WHERE role='superadmin' AND id!=?", (user_id,)).fetchone()[0]
        if count == 0:
            raise HTTPException(400, "Tidak dapat menghapus Super Admin terakhir")

    with events.db() as c:
        c.execute("DELETE FROM users WHERE id=?", (user_id,))
    events.audit(actor, "USER_DELETED", f"id={user_id} username={user['username']}")
    return True


# ── TOTP MFA (RFC 6238, SHA-1, 6 digit, 30 detik) ─────────────
def _b32decode(secret: str) -> bytes:
    s = str(secret or "").strip().replace(" ", "").upper()
    pad = "=" * ((8 - len(s) % 8) % 8)
    return base64.b32decode(s + pad, casefold=True)


def totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _otpauth_uri(username: str, secret: str) -> str:
    return ("otpauth://totp/CAKRA%%20SIAGA:%s?secret=%s&issuer=CAKRA%%20SIAGA&digits=6&period=30"
            % (username, secret))


def totp_code(secret: str, at: float | None = None, step: int = 30, digits: int = 6) -> str:
    counter = int((time.time() if at is None else at) // step)
    digest = hmac.new(_b32decode(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    num = (struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(num).zfill(digits)


def verify_totp(secret: str, code: str, at: float | None = None,
                window: int = 1, step: int = 30) -> int | None:
    code = re.sub(r"\s+", "", str(code or ""))
    if not re.fullmatch(r"\d{6}", code):
        return None
    now = time.time() if at is None else at
    counter = int(now // step)
    try:
        key = _b32decode(secret)
    except (ValueError, TypeError):
        return None
    for drift in range(-window, window + 1):
        step_no = counter + drift
        digest = hmac.new(key, struct.pack(">Q", step_no), hashlib.sha1).digest()
        off = digest[-1] & 0x0F
        num = (struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000
        if hmac.compare_digest(str(num).zfill(6), code):
            return step_no
    return None


def mfa_status(username: str) -> dict:
    u = get_user_by_username(username)
    if not u:
        raise HTTPException(404, "User tidak ditemukan")
    return {"username": u["username"], "role": u["role"],
            "enabled": bool(u.get("mfa_enabled")),
            "required": u["role"] in MFA_ROLES,
            "verified_at": u.get("mfa_verified_at")}


def mfa_enroll(actor: str) -> dict:
    user = get_user_by_username(actor)
    if not user:
        raise HTTPException(404, "User tidak ditemukan")
    secret = totp_secret()
    with events.db() as c:
        c.execute("UPDATE users SET mfa_secret=?, mfa_enabled=0, mfa_verified_at=NULL, "
                  "mfa_last_step=NULL WHERE id=?", (secret, user["id"]))
    uri = _otpauth_uri(user["username"], secret)
    audit_event(actor, "mfa_enrolled", target=user["username"], detail={"secret_created": True})
    events.audit(actor, "MFA_ENROLLED", "secret dibuat, menunggu konfirmasi kode")
    return {"ok": True, "secret": secret, "mfa_secret": secret,
            "otpauth": uri, "mfa_enabled": False, "mfa_required": user["role"] in MFA_ROLES,
            "note": "Scan QR/otpauth lalu konfirmasi dengan kode 6 digit"}


def mfa_confirm(actor: str, code: str) -> dict:
    user = get_user_by_username(actor)
    if not user or not user.get("mfa_secret"):
        raise HTTPException(400, "Belum ada enrollment MFA")
    step_no = verify_totp(user["mfa_secret"], code)
    if step_no is None:
        raise HTTPException(401, "Kode MFA salah")
    now = time.time()
    with events.db() as c:
        c.execute("UPDATE users SET mfa_enabled=1, mfa_verified_at=?, mfa_last_step=? WHERE id=?",
                  (now, step_no, user["id"]))
    events.audit(actor, "MFA_ENABLED", "TOTP dikonfirmasi")
    return {"ok": True, "enabled": True, "mfa_enabled": True}


def mfa_reset(user_id: int, actor: str) -> dict:
    user = get_user_by_id(user_id)
    if not user:
        raise HTTPException(404, "User tidak ditemukan")
    if user["role"] == "superadmin" and not is_superadmin(actor):
        raise HTTPException(403, "Hanya Super Admin yang dapat mereset MFA Super Admin")
    secret = totp_secret()
    with events.db() as c:
        c.execute("UPDATE users SET mfa_secret=?, mfa_enabled=0, mfa_verified_at=NULL, "
                  "mfa_last_step=NULL WHERE id=?", (secret, user_id))
    audit_event(actor, "mfa_reset", target=user["username"],
                detail={"user_id": user_id, "secret_created": True})
    events.audit(actor, "MFA_RESET", "id=%s username=%s" % (user_id, user["username"]))
    return {"ok": True, "user_id": user_id, "username": user["username"],
            "secret": secret, "otpauth": _otpauth_uri(user["username"], secret),
            "mfa_enabled": False}


def mfa_disable(actor: str, code: str = "", force: bool = False) -> dict:
    user = get_user_by_username(actor)
    if not user:
        raise HTTPException(404, "User tidak ditemukan")
    if not force:
        step_no = verify_totp(user.get("mfa_secret") or "", code)
        if step_no is None:
            raise HTTPException(401, "Kode MFA salah")
    with events.db() as c:
        c.execute("UPDATE users SET mfa_secret=NULL, mfa_enabled=0, mfa_verified_at=NULL, "
                  "mfa_last_step=NULL WHERE id=?", (user["id"],))
    events.audit(actor, "MFA_DISABLED", "force" if force else "kode diverifikasi")
    return {"ok": True, "enabled": False}


# ── Token & Sesi ──────────────────────────────────────────────
def issue_token(actor: str = "admin") -> str:
    token = secrets.token_urlsafe(32)
    th = hashlib.sha256(token.encode()).hexdigest()
    events.insert("tokens", ts=time.time(), token_hash=th, actor=actor, expires=time.time() + TOKEN_TTL)
    events.audit("auth", "TOKEN_ISSUED", f"actor={actor}")
    return token


def validate_token(token: str) -> bool:
    if not AUTH_ENABLED:
        return True
    if not token:
        return False
    if _is_jwt(token):
        payload = _jwt_decode(token)
        return bool(payload and _session_valid(payload))
    th = hashlib.sha256(token.encode()).hexdigest()
    with events.db() as c:
        row = c.execute("SELECT expires FROM tokens WHERE token_hash=?", (th,)).fetchone()
    if not row or time.time() > float(row["expires"]):
        return False
    return True


def get_token_payload(token: str) -> dict | None:
    if not token or not _is_jwt(token):
        return None
    payload = _jwt_decode(token)
    if not payload or not _session_valid(payload):
        return None
    return payload


def get_token_actor(token: str) -> str:
    if not AUTH_ENABLED:
        return "admin"
    if not token:
        return ""
    if _is_jwt(token):
        payload = get_token_payload(token)
        return str(payload.get("sub") or "") if payload else ""
    th = hashlib.sha256(token.encode()).hexdigest()
    with events.db() as c:
        row = c.execute("SELECT actor, expires FROM tokens WHERE token_hash=?", (th,)).fetchone()
    if not row or time.time() > float(row["expires"]):
        return ""
    return row["actor"] or "admin"


# ── Dependency Proteksi API ────────────────────────────────────
def require_auth(authorization: str = Header(default="")) -> str:
    """Dependency: proteksi rute API. Mengembalikan username actor."""
    if not AUTH_ENABLED:
        return "admin"
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "butuh Bearer token — silakan login terlebih dahulu")
    token = authorization.split(" ", 1)[1].strip()
    actor = get_token_actor(token)
    if not actor:
        raise HTTPException(401, "token tidak valid atau telah kedaluwarsa")
    return actor


def require_roles(*roles: str):
    allowed = set(roles)

    def dependency(authorization: str = Header(default="")) -> str:
        actor = require_auth(authorization)
        if not AUTH_ENABLED:
            return "admin"
        user = get_user_by_username(actor)
        if not user or user.get("role") not in allowed:
            raise HTTPException(403, "Akses ditolak: role tidak berwenang")
        return actor

    return dependency


def require_superadmin(authorization: str = Header(default="")) -> str:
    """Dependency: proteksi rute Super Admin / Admin."""
    actor = require_auth(authorization)
    if not AUTH_ENABLED:
        return "admin"
    user = get_user_by_username(actor)
    # Super Admin dan Admin sama-sama boleh mengelola user/dashboard.
    if not user or user.get("role") not in ("superadmin", "admin"):
        raise HTTPException(403, "Akses ditolak: Hanya Super Admin / Admin yang berhak")
    return actor


# ── Login Endpoint Controller ─────────────────────────────────
def login(username: str = "admin", password: str = "", client: str = "panel",
          mfa_code: str = "", user_agent: str = "") -> dict:
    """Verifikasi kredensial username & password → terbitkan JWT Bearer."""
    if not AUTH_ENABLED:
        return {
            "ok": True,
            "token": "dev-mode-no-auth",
            "user": {"username": "admin", "role": "superadmin", "full_name": "Dev Superadmin"},
            "note": "auth dimatikan (dev/playback)",
        }

    uname = (username or "admin").strip()
    lim_key = f"{client}:{uname}"
    if _login_lim.blocked(lim_key) or _login_lim.blocked(client):
        _auth_event("LOGIN_LOCKED", uname, client, f"user={uname} client={client} terkunci rate-limit")
        raise HTTPException(429, "Terlalu banyak percobaan gagal — silakan coba beberapa saat lagi")

    # Pastikan superadmin ter-seed
    user = get_user_by_username(uname)
    if not user and uname.lower() in ("admin", "superadmin"):
        ensure_superadmin()
        user = get_user_by_username(uname)

    # Fallback verifikasi password admin global bila belum ada record di DB
    if not user:
        if uname.lower() in ("admin", "superadmin") and _PWHASH and verify_password(_PWHASH, password):
            ensure_superadmin()
            user = get_user_by_username(uname)

    if not user:
        _login_lim.fail(lim_key)
        _login_lim.fail(client)
        _auth_event("LOGIN_FAIL", uname, client, f"user={uname} not_found client={client}")
        raise HTTPException(401, "Username atau password salah")

    if not user.get("is_active", 1):
        _auth_event("LOGIN_DENIED", uname, client, f"user={uname} inactive client={client}")
        raise HTTPException(403, "Akun Anda telah dinonaktifkan oleh Administrator")

    # Verifikasi password kandidat via Argon2id
    valid = verify_password(user["password_hash"], password)
    # Fallback ke password admin global bila password lokal belum terupdate
    if not valid and user["role"] == "superadmin" and _PWHASH:
        valid = verify_password(_PWHASH, password)
        if valid:
            # Otomatis update password_hash user agar sinkron
            with events.db() as c:
                c.execute("UPDATE users SET password_hash=? WHERE id=?", (_ph.hash(password), user["id"]))

    if not valid:
        _login_lim.fail(lim_key)
        _login_lim.fail(client)
        _auth_event("LOGIN_FAIL", uname, client, f"user={uname} invalid_pw client={client}")
        raise HTTPException(401, "Username atau password salah")

    if user.get("role") in MFA_ROLES or user.get("mfa_enabled"):
        if not user.get("mfa_secret"):
            _auth_event("LOGIN_DENIED", uname, client, f"user={uname} mfa_not_enrolled")
            raise HTTPException(403, "MFA wajib diaktifkan untuk role ini sebelum login")
        if not (mfa_code or "").strip():
            _auth_event("LOGIN_DENIED", uname, client, f"user={uname} mfa_required")
            raise HTTPException(403, "MFA wajib: masukkan kode 6 digit")
        step_no = verify_totp(user["mfa_secret"], mfa_code)
        if step_no is None:
            _login_lim.fail(lim_key)
            _login_lim.fail(client)
            _auth_event("LOGIN_FAIL", uname, client, f"user={uname} invalid_mfa")
            raise HTTPException(401, "Kode MFA salah atau kedaluwarsa")
        last = user.get("mfa_last_step")
        if last is not None and int(step_no) <= int(last):
            _auth_event("LOGIN_FAIL", uname, client, f"user={uname} mfa_replay")
            raise HTTPException(401, "Kode MFA sudah dipakai")
        with events.db() as c:
            c.execute("UPDATE users SET mfa_last_step=?, mfa_verified_at=? WHERE id=?",
                      (int(step_no), time.time(), user["id"]))

    _login_lim.reset(lim_key)
    _login_lim.reset(client)

    now = time.time()
    with events.db() as c:
        c.execute("UPDATE users SET last_login=? WHERE id=?", (now, user["id"]))

    session = create_session(user, ip=client, user_agent=user_agent)
    _auth_event("LOGIN_SUCCESS", user["username"], client, f"user={user['username']} role={user['role']} client={client}")
    audit_event(user["username"], "login", target=user["username"],
                detail={"role": user["role"], "jti": session["jti"], "kind": "login"},
                ip=client, user_agent=user_agent, actor_id=user["id"])

    return {
        "ok": True,
        "token": session["token"],
        "access_token": session["token"],
        "token_type": "Bearer",
        "expires_in": session["expires_in"],
        "refresh_token": session["refresh_token"],
        "user": {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"],
            "full_name": user.get("full_name") or user["username"],
            "email": user.get("email") or "",
            "mfa_enabled": bool(user.get("mfa_enabled")),
        },
        "mfa_required": user.get("role") in MFA_ROLES,
    }


def audit_startup() -> None:
    init_db()
    if not AUTH_ENABLED:
        events.audit("auth", "AUTH_DISABLED", "GARUDA_ADMIN_PASSWORD kosong — mode dev/playback, endpoint terbuka")
    else:
        ensure_superadmin()
