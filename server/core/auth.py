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
from collections import OrderedDict
from contextlib import contextmanager
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, VerificationError
from fastapi import Header, HTTPException

from . import events, keyfile, tenancy

ADMIN_PASSWORD = os.environ.get("GARUDA_ADMIN_PASSWORD", "")
ACCESS_TTL = max(60, min(int(os.environ.get("PAM_ACCESS_TTL", "3600")), 3600))
REFRESH_TTL = int(os.environ.get("PAM_REFRESH_TTL", "604800"))
LOGIN_MAX_AGE = int(os.environ.get("PAM_LOGIN_MAX_AGE", str(30 * 86400)))  # T23: then log in again
# T5, T7: demo servers only. The .env password keeps working for a Super Admin, who
# may also log in without MFA. Never set this in production.
RELAXED_LOGIN = os.environ.get("GARUDA_RELAXED_LOGIN", "").strip().lower() in ("1", "true", "yes")
# T6: tabs that refresh together (or retry after a lost response) present the
# same refresh token; inside this window they all get the same new session.
REFRESH_GRACE = 30.0
JWT_ISSUER = "cakra-siaga"
VALID_ROLES = {"superadmin", "admin", "operator", "auditor", "supervisor", "investigator", "user"}
MFA_ROLES = {"admin", "supervisor", "investigator"} | (set() if RELAXED_LOGIN else {"superadmin"})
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
# T4: verified for unknown usernames so the response time does not reveal them.
_DUMMY_HASH: str = _ph.hash(secrets.token_hex(16))


# ── JWT access token / refresh session helpers ───────────────
def _jwt_key() -> bytes:
    global _JWT_KEY
    if _JWT_KEY is not None:
        return _JWT_KEY
    with _JWT_LOCK:
        if _JWT_KEY is not None:
            return _JWT_KEY
        try:
            key = keyfile.load_or_create(Path(events.DATA_DIR) / "pam_jwt.key")
        except OSError as exc:
            key = secrets.token_bytes(32)  # sessions end with this process
            events.audit("auth", "JWT_KEY_NOT_SAVED", str(exc)[:200])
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


# T12: every request checks its session, some several times. Entries are dropped by
# any revocation in this process (_bump_revocations: logout, password, role, tenant or
# status change), so those work at once; the age limit only covers writes by others.
SESSION_CACHE_S = 5.0
_session_cache: OrderedDict[str, tuple[int, float, float, dict]] = OrderedDict()


def _session_user(payload: dict) -> dict | None:
    """{id, username, role, tenant_id} behind a token, None when it is not valid now."""
    jti, now = str(payload.get("jti")), time.time()
    epoch = revocation_epoch()  # before the read: a revocation during it wins
    hit = _session_cache.get(jti)
    if hit and hit[0] == epoch and 0 <= time.monotonic() - hit[1] < SESSION_CACHE_S:
        return dict(hit[3]) if hit[2] > now else None
    with events.db() as c:
        row = c.execute(
            "SELECT s.revoked_at, s.expires_at, u.is_active, u.id, u.username, u.role, u.tenant_id "
            "FROM sessions s JOIN users u ON u.id=s.user_id "
            "WHERE s.token_jti=?", (jti,)).fetchone()
    if not (row and row["revoked_at"] is None and float(row["expires_at"]) > now
            and row["is_active"]):
        return None
    user = _identity_of(row)
    with _epoch_lock:
        _session_cache.pop(jti, None)
        _session_cache[jti] = (epoch, time.monotonic(), float(row["expires_at"]), user)
        while len(_session_cache) > 1000:
            _session_cache.popitem(last=False)
    return dict(user)


def _identity_of(row) -> dict:
    return {"id": int(row["id"]), "username": row["username"], "role": row["role"],
            "tenant_id": row["tenant_id"] or tenancy.DEFAULT_TENANT}


def _session_valid(payload: dict) -> bool:
    return _session_user(payload) is not None


# T3: bumped on every revocation in this process. Long-lived connections poll
# it (no DB work) and re-check their session as soon as it changes.
_revocation_epoch = 0
_epoch_lock = threading.Lock()


def revocation_epoch() -> int:
    return _revocation_epoch


def _bump_revocations() -> None:
    global _revocation_epoch
    with _epoch_lock:
        _revocation_epoch += 1


def _refresh_hash(refresh_token: str) -> str:
    return hashlib.sha256(str(refresh_token or "").encode()).hexdigest()


def _session_dict(user: dict, jti: str, issued: float, expires_at: float, kind: str,
                  refresh: str) -> dict:
    token = _jwt_encode({
        "iss": JWT_ISSUER, "sub": user["username"], "uid": user["id"],
        "role": user["role"], "jti": jti, "iat": int(issued), "exp": int(expires_at),
        "kind": kind,
    })
    return {"token": token, "refresh_token": refresh,
            "expires_in": max(0, int(round(expires_at - time.time()))),
            "expires_at": expires_at, "jti": jti, "kind": kind}


def _insert_session(c, user: dict, ip: str, user_agent: str, ttl: int | None, kind: str,
                    reason: str, family: str = "", refresh: str = "") -> dict:
    now = time.time()
    expires_at = now + int(ttl or ACCESS_TTL)
    jti = secrets.token_urlsafe(24)
    if kind == BREAK_GLASS:  # T1: emergency access ends at its own expiry
        refresh, refresh_hash, refresh_expires = "", "", None
    else:
        refresh = refresh or secrets.token_urlsafe(48)
        refresh_hash = _refresh_hash(refresh)
        born = c.execute("SELECT MIN(issued_at) FROM sessions WHERE family=?",
                         (family,)).fetchone()[0] if family else None
        refresh_expires = min(now + REFRESH_TTL, float(born or now) + LOGIN_MAX_AGE)
    c.execute(
        "INSERT INTO sessions(ts, user_id, token_jti, issued_at, expires_at, revoked_at, "
        "ip, user_agent, refresh_hash, refresh_expires_at, kind, reason, family) "
        "VALUES (?,?,?,?,?,NULL,?,?,?,?,?,?,?)",
        (now, user["id"], jti, now, expires_at, ip, user_agent,
         refresh_hash, refresh_expires, kind, reason, family or jti),
    )
    return _session_dict(user, jti, now, expires_at, kind, refresh)


def create_session(user: dict, ip: str = "", user_agent: str = "", ttl: int | None = None,
                   kind: str = "login", reason: str = "") -> dict:
    with events.db(write=True) as c:
        return _insert_session(c, user, ip, user_agent, ttl, kind, reason)


def revoke_session(token: str) -> int:
    payload = _jwt_decode(token)
    if not payload:
        return 0
    with events.db() as c:
        cur = c.execute("UPDATE sessions SET revoked_at=? WHERE token_jti=? AND revoked_at IS NULL",
                        (time.time(), payload.get("jti")))
    _bump_revocations()
    return int(cur.rowcount or 0)


def revoke_refresh(refresh_token: str) -> tuple[int, str]:
    """Logout with an expired access token: end the login behind a refresh
    token. Returns (sessions ended, username)."""
    if not refresh_token:
        return 0, ""
    th = _refresh_hash(refresh_token)
    with events.db() as c:
        cur = c.execute("UPDATE sessions SET revoked_at=? WHERE revoked_at IS NULL AND family IN "
                        "(SELECT family FROM sessions WHERE refresh_hash=?)", (time.time(), th))
        row = c.execute("SELECT u.username FROM sessions s JOIN users u ON u.id=s.user_id "
                        "WHERE s.refresh_hash=?", (th,)).fetchone()
    _bump_revocations()
    return int(cur.rowcount or 0), row["username"] if row else ""


def revoke_all_sessions(user_id: int, keep_token: str = "") -> int:
    """End every session of a user, except the login `keep_token` belongs to."""
    keep = (_jwt_decode(keep_token) or {}).get("jti") or ""
    with events.db() as c:
        cur = c.execute(
            "UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL "
            "AND family NOT IN (SELECT family FROM sessions WHERE token_jti=?)",
            (time.time(), user_id, keep))
    _bump_revocations()
    return int(cur.rowcount or 0)


def _next_refresh(refresh_token: str) -> str:
    """The refresh token that replaces `refresh_token`. Derived, not random, so
    callers racing with the same token end up with one shared successor."""
    return _b64u(hmac.new(_jwt_key(), b"refresh:" + refresh_token.encode(), hashlib.sha256).digest())


def refresh_session(refresh_token: str, ip: str = "", user_agent: str = "") -> dict:
    """Rotate a refresh token (T6). Exactly one caller rotates; the same token
    again within REFRESH_GRACE returns the same successor, later reuse ends the
    whole login."""
    raw = str(refresh_token or "")
    now = time.time()
    out, reused = None, None
    with events.db() as c:
        # write first: takes the SQLite write lock before anything is read
        won = raw and c.execute(
            "UPDATE sessions SET revoked_at=?, rotated_at=? WHERE refresh_hash=? AND revoked_at IS NULL "
            "AND refresh_expires_at>? AND kind<>?",  # older versions gave break-glass a token
            (now, now, _refresh_hash(raw), now, BREAK_GLASS)).rowcount == 1
        row = c.execute("SELECT * FROM sessions WHERE refresh_hash=?",
                        (_refresh_hash(raw),)).fetchone() if raw else None
        user = c.execute("SELECT * FROM users WHERE id=?",
                         (row["user_id"],)).fetchone() if row else None
        usable = bool(user and user["is_active"])
        if won and usable:
            out = _insert_session(c, dict(user), ip, user_agent, None, row["kind"] or "login",
                                  row["reason"] or "", row["family"], _next_refresh(raw))
        elif usable and not won:
            while row and row["rotated_at"] and now - float(row["rotated_at"]) <= REFRESH_GRACE:
                raw = _next_refresh(raw)
                row = c.execute("SELECT * FROM sessions WHERE refresh_hash=?",
                                (_refresh_hash(raw),)).fetchone()
                if row and row["revoked_at"] is None:
                    out = _session_dict(dict(user), row["token_jti"], float(row["issued_at"]),
                                        float(row["expires_at"]), row["kind"], raw)
                    break
            if not out and row and row["rotated_at"]:
                if c.execute("UPDATE sessions SET revoked_at=? WHERE family=? AND revoked_at IS NULL",
                             (now, row["family"])).rowcount:
                    reused = row
    if won:  # the replaced access token must not stay valid in _session_cache
        _bump_revocations()
    if out:
        return out
    if reused:
        _bump_revocations()
        audit_event(user["username"], "refresh_reuse", target=user["username"],
                    detail={"jti": reused["token_jti"]}, ip=ip, user_agent=user_agent,
                    actor_id=user["id"])
    if user and not usable:
        raise HTTPException(403, "Akun tidak aktif")
    raise HTTPException(401, "Refresh token tidak valid atau kedaluwarsa")


def session_ref(token: str) -> str:
    """Handle for session_alive(); "" when the token is not valid right now."""
    if not AUTH_ENABLED:
        return "off"
    payload = get_token_payload(token)
    return "jti:" + payload["jti"] if payload else ""


def session_alive(ref: str) -> bool:
    """T3: may a connection opened with this session stay open? A refresh
    replaces the access token, so any live session of the same login counts."""
    kind, _, value = str(ref or "").partition(":")
    if kind == "off":
        return not AUTH_ENABLED
    with events.db() as c:
        row = c.execute(
            "SELECT 1 FROM sessions o JOIN sessions s ON s.family=o.family "
            "JOIN users u ON u.id=s.user_id WHERE o.token_jti=? AND s.revoked_at IS NULL "
            "AND s.expires_at>? AND u.is_active=1 LIMIT 1", (value, time.time())).fetchone()
    return bool(row)


def refresh_belongs_to(refresh_token: str, token: str) -> bool:
    payload = get_token_payload(token)
    if not refresh_token or not payload:
        return False
    with events.db() as c:
        row = c.execute("SELECT 1 FROM sessions WHERE token_jti=? AND refresh_hash=? AND kind<>?",
                        (payload["jti"], _refresh_hash(refresh_token), BREAK_GLASS)).fetchone()
    return bool(row)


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
    """Progressive lockout per key. `free` failures pass before the first block.
    Bounded (T4): idle keys expire, and the oldest go first when it is full."""

    def __init__(self, base: int = 5, cap: int = 300, free: int = 0,
                 ttl: float = 3600.0, max_keys: int = 10000) -> None:
        self.base, self.cap, self.free = base, cap, free
        self.ttl, self.max_keys = ttl, max_keys
        self.hits: OrderedDict[str, dict] = OrderedDict()  # oldest failure first
        self._lock = threading.Lock()

    def blocked(self, key: str) -> bool:
        with self._lock:
            h = self.hits.get(key)
            return bool(h and time.time() < h["until"])

    def fail(self, key: str) -> None:
        now = time.time()
        with self._lock:
            while self.hits:
                oldest = next(iter(self.hits))
                if len(self.hits) < self.max_keys and now - self.hits[oldest]["ts"] <= self.ttl:
                    break
                del self.hits[oldest]
            h = self.hits.setdefault(key, {"n": 0, "until": 0.0})
            h["n"] += 1
            h["ts"] = now
            if h["n"] > self.free:
                h["until"] = now + min(self.cap, self.base * (2 ** min(h["n"] - self.free, 6)))
            self.hits.move_to_end(key)

    def reset(self, key: str) -> None:
        with self._lock:
            self.hits.pop(key, None)


_login_lim = _Limiter()
# T4: guesses on one account spread over many IPs. Addresses the user logged in
# from before are exempt, so nobody can be locked out of their own account.
_account_lim = _Limiter(free=20)
KNOWN_CLIENT_DAYS = 30

# T4: one Argon2 verify needs 64 MiB.
HASH_SLOTS = 2
HASH_QUEUE_MAX = 16
_hash_slots = threading.BoundedSemaphore(HASH_SLOTS)
_hash_waiting = 0
_hash_waiting_lock = threading.Lock()


@contextmanager
def _hash_slot():
    global _hash_waiting
    with _hash_waiting_lock:
        if _hash_waiting >= HASH_QUEUE_MAX:
            raise HTTPException(503, "Server sibuk, coba lagi sebentar")
        _hash_waiting += 1
    try:
        got = _hash_slots.acquire(timeout=10)
    finally:
        with _hash_waiting_lock:
            _hash_waiting -= 1
    if not got:
        raise HTTPException(503, "Server sibuk, coba lagi sebentar")
    try:
        yield
    finally:
        _hash_slots.release()


def _known_client(username: str, client: str) -> bool:
    with events.db() as c:
        return c.execute(
            "SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id "
            "WHERE LOWER(u.username)=? AND s.ip=? AND s.ts>? LIMIT 1",
            (username, client, time.time() - KNOWN_CLIENT_DAYS * 86400)).fetchone() is not None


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
            # T15: existing users keep working in the tenant everybody used so far
            "ALTER TABLE users ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'",
            "ALTER TABLE audit_log ADD COLUMN actor_id INTEGER",
            "ALTER TABLE audit_log ADD COLUMN target TEXT DEFAULT ''",
            "ALTER TABLE audit_log ADD COLUMN ip TEXT DEFAULT ''",
            "ALTER TABLE audit_log ADD COLUMN user_agent TEXT DEFAULT ''",
            "ALTER TABLE audit_log ADD COLUMN detail TEXT DEFAULT '{}'",
            "ALTER TABLE audit_log ADD COLUMN timestamp REAL",
            "ALTER TABLE sessions ADD COLUMN family TEXT",
            "ALTER TABLE sessions ADD COLUMN rotated_at REAL",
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
              reason TEXT DEFAULT '',
              family TEXT,
              rotated_at REAL
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, revoked_at);
            CREATE INDEX IF NOT EXISTS idx_sessions_refresh ON sessions(refresh_hash);
            CREATE INDEX IF NOT EXISTS idx_sessions_family ON sessions(family);
            CREATE INDEX IF NOT EXISTS idx_audit_actor_id ON audit_log(actor_id, ts);
            UPDATE sessions SET family=token_jti WHERE family IS NULL;
            DELETE FROM tokens;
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


def list_users(tenant: str | None = None) -> list[dict]:
    with events.db() as c:
        rows = c.execute(
            "SELECT id, ts, username, role, full_name, email, is_active, created_at, last_login, "
            "mfa_enabled, mfa_required, tenant_id FROM users ORDER BY id ASC"
        ).fetchall()
    return [{**dict(r), "mfa_required": int(r["role"] in MFA_ROLES)}
            for r in rows if tenant is None or r["tenant_id"] == tenant]


def check_can_manage(actor: str, user: dict) -> None:
    """T15: an admin manages the users of their own tenant only; a reset password
    or MFA would otherwise open another tenant."""
    if is_superadmin(actor):
        return
    boss = get_user_by_username(actor)  # None: called by the server itself
    if boss and boss["tenant_id"] != user["tenant_id"]:
        raise HTTPException(404, "User tidak ditemukan")


def _new_tenant(actor: str, value: str | None) -> str:
    """Tenant to store for a user; only a Super Admin may pick a foreign one."""
    boss = get_user_by_username(actor)
    own = boss["tenant_id"] if boss else tenancy.DEFAULT_TENANT
    raw = str(value or "").strip()
    if not raw:
        return own
    name = tenancy.normalize(raw)
    if name != raw:
        raise HTTPException(400, "Nama tenant tidak valid")
    if name != own and not (boss and boss["role"] == "superadmin"):
        raise HTTPException(403, "Hanya Super Admin yang dapat memilih tenant lain")
    if name != own and not tenancy.get_tenant(name):
        raise HTTPException(400, f"Tenant '{name}' tidak ditemukan")
    return name


# T25
PASSWORD_MIN = 8
PASSWORD_MIN_STAFF = 12  # every role except `user`
_COMMON_WORDS = {
    "", "password", "passw0rd", "p@ssw0rd", "p@ssword", "admin", "administrator", "superadmin",
    "root", "qwerty", "qwertyuiop", "asdfgh", "asdfghjkl", "zxcvbn", "zxcvbnm", "letmein",
    "welcome", "iloveyou", "monkey", "dragon", "changeme", "secret", "rahasia", "katasandi",
    "sandi", "indonesia", "jakarta", "merdeka", "bismillah", "sayang", "cakra", "cakrasiaga",
    "garuda", "garudaopsec", "operator", "supervisor", "auditor", "investigator", "user"}


def check_password(password: str, role: str, username: str) -> None:
    need = PASSWORD_MIN if role == "user" else PASSWORD_MIN_STAFF
    if len(password) < need:
        raise HTTPException(400, f"Password minimal {need} karakter")
    low = password.lower()
    # the word that is left without digits and signs around it: Password2026!! -> password
    word = re.sub(r"^[\W\d_]+|[\W\d_]+$", "", low)
    if len(set(low)) < 5 or word in _COMMON_WORDS or word == username.lower():
        raise HTTPException(400, "Password terlalu mudah ditebak")


def create_user(
    username: str,
    password: str,
    role: str = "operator",
    full_name: str = "",
    email: str = "",
    is_active: bool = True,
    actor: str = "superadmin",
    tenant: str = "",
) -> dict:
    u = username.strip().lower()
    if not re.match(r"^[a-zA-Z0-9_\-\.]{3,32}$", u):
        raise HTTPException(400, "Username harus berupa alfanumerik 3-32 karakter (boleh _, -, .)")
    valid_roles = VALID_ROLES
    if role.lower() not in valid_roles:
        raise HTTPException(400, f"Role tidak valid. Pilihan: {', '.join(sorted(valid_roles))}")
    check_password(password, role.lower(), u)
    if role.lower() == "superadmin" and not is_superadmin(actor):
        raise HTTPException(403, "Hanya Super Admin yang dapat membuat akun Super Admin")
    tenant = _new_tenant(actor, tenant)

    if get_user_by_username(u):
        raise HTTPException(409, f"Username '{u}' sudah terdaftar")

    now = time.time()
    pwhash = _ph.hash(password)
    mfa_secret = totp_secret() if role.lower() in MFA_ROLES else None
    with events.db() as c:
        cur = c.execute(
            """
            INSERT INTO users(ts, username, password_hash, role, full_name, email, is_active,
                              created_at, mfa_secret, mfa_enabled, mfa_required, tenant_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (now, u, pwhash, role.lower(), full_name.strip(), email.strip(),
             1 if is_active else 0, now, mfa_secret, 1 if role.lower() in MFA_ROLES else 0, tenant),
        )
        new_id = cur.lastrowid

    audit_event(actor, "user_created", target=u,
                detail={"user_id": new_id, "role": role.lower(), "tenant": tenant,
                        "mfa_required": role.lower() in MFA_ROLES})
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
        "tenant_id": tenant,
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
    keep_token: str = "",
    tenant: str | None = None,
) -> dict:
    user = get_user_by_id(user_id)
    if not user:
        raise HTTPException(404, "User tidak ditemukan")
    check_can_manage(actor, user)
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
    moved = False
    if tenant is not None and str(tenant).strip() != user["tenant_id"]:
        if not str(tenant).strip():
            raise HTTPException(400, "Tenant tidak boleh kosong")
        tenant, moved = _new_tenant(actor, tenant), True
        updates.append("tenant_id = ?")
        params.append(tenant)
    if is_active is not None:
        updates.append("is_active = ?")
        params.append(1 if is_active else 0)
    if password:
        check_password(password, (role or user["role"]).lower(), user["username"])
        updates.append("password_hash = ?")
        params.append(_ph.hash(password))

    if updates:
        params.append(user_id)
        with events.db() as c:
            c.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?", tuple(params))
        changed = {}
        # T9: whoever holds an old session must log in again
        if password or moved or is_active is False or (
                role is not None and role.lower() != user["role"]):
            changed["sessions_revoked"] = revoke_all_sessions(user_id, keep_token=keep_token)
        if role is not None:
            changed["role"] = role.lower()
        if moved:
            changed["tenant"] = tenant
        if is_active is not None:
            changed["is_active"] = bool(is_active)
        audit_event(actor, "user_updated", target=user["username"],
                    detail={"user_id": user_id, **changed})
        events.audit(actor, "USER_UPDATED", f"id={user_id} username={user['username']}")

    out = get_user_by_id(user_id) or {}
    return {k: v for k, v in out.items() if k not in ("password_hash", "mfa_secret")}  # goes to the browser


def delete_user(user_id: int, actor: str = "superadmin") -> bool:
    user = get_user_by_id(user_id)
    if not user:
        raise HTTPException(404, "User tidak ditemukan")
    check_can_manage(actor, user)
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

    revoke_all_sessions(user_id)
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


def _use_totp_step(user: dict, step_no: int, extra: str = "") -> bool:
    """T8: accept a code once. One statement decides, so two requests with the same
    code (or one for a secret replaced meanwhile) cannot both win. `extra`: more
    columns to set together with it."""
    with events.db() as c:
        return c.execute(
            f"UPDATE users SET mfa_last_step=?, mfa_verified_at=?{extra} WHERE id=? AND mfa_secret=? "
            "AND (mfa_last_step IS NULL OR mfa_last_step<?)",
            (int(step_no), time.time(), user["id"], user["mfa_secret"], int(step_no))).rowcount == 1


def mfa_status(username: str) -> dict:
    u = get_user_by_username(username)
    if not u:
        raise HTTPException(404, "User tidak ditemukan")
    return {"username": u["username"], "role": u["role"],
            "enabled": bool(u.get("mfa_enabled")),
            "required": u["role"] in MFA_ROLES,
            "verified_at": u.get("mfa_verified_at")}


def _first_secret(user: dict) -> str:
    """Offered at login to a user who must use MFA but has no secret. Derived, so
    nothing is stored before the first correct code."""
    raw = hmac.new(_jwt_key(), ("mfa:%s:%s" % (user["id"], user["password_hash"])).encode(),
                   hashlib.sha256).digest()[:20]
    return base64.b32encode(raw).decode("ascii")


def mfa_enroll(actor: str, code: str = "") -> dict:
    user = get_user_by_username(actor)
    if not user:
        raise HTTPException(404, "User tidak ditemukan")
    if user.get("mfa_secret") and (user.get("mfa_enabled") or user["role"] in MFA_ROLES):
        # T7: a stolen session is not enough to take over the second factor
        step_no = verify_totp(user["mfa_secret"], code)
        if step_no is None:
            raise HTTPException(403, "Masukkan kode MFA yang sekarang untuk menggantinya")
        if not _use_totp_step(user, step_no):
            raise HTTPException(403, "Kode MFA sudah dipakai")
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
    if not _use_totp_step(user, step_no, ", mfa_enabled=1"):
        raise HTTPException(401, "Kode MFA sudah dipakai")
    events.audit(actor, "MFA_ENABLED", "TOTP dikonfirmasi")
    return {"ok": True, "enabled": True, "mfa_enabled": True}


def mfa_reset(user_id: int, actor: str) -> dict:
    user = get_user_by_id(user_id)
    if not user:
        raise HTTPException(404, "User tidak ditemukan")
    check_can_manage(actor, user)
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
        if not _use_totp_step(user, step_no):
            raise HTTPException(401, "Kode MFA sudah dipakai")
    with events.db() as c:
        c.execute("UPDATE users SET mfa_secret=NULL, mfa_enabled=0, mfa_verified_at=NULL, "
                  "mfa_last_step=NULL WHERE id=?", (user["id"],))
    events.audit(actor, "MFA_DISABLED", "force" if force else "kode diverifikasi")
    return {"ok": True, "enabled": False}


# ── Token & Sesi ──────────────────────────────────────────────
def validate_token(token: str) -> bool:
    if not AUTH_ENABLED:
        return True
    return get_token_payload(token) is not None


def get_token_payload(token: str) -> dict | None:
    payload = _jwt_decode(token)
    if not payload or not _session_valid(payload):
        return None
    return payload


def get_token_actor(token: str) -> str:
    if not AUTH_ENABLED:
        return "admin"
    payload = get_token_payload(token)
    return str(payload.get("sub") or "") if payload else ""


_DEV_IDENTITY = {"id": 0, "username": "admin", "role": "superadmin",
                 "tenant_id": tenancy.DEFAULT_TENANT}


def token_identity(token: str) -> dict | None:
    """Who a session token belongs to, None when it is not valid right now."""
    if not AUTH_ENABLED:
        return dict(_DEV_IDENTITY)
    payload = _jwt_decode(token)
    return _session_user(payload) if payload else None


# ── Dependency Proteksi API ────────────────────────────────────
def identity(authorization: str) -> dict:
    """{id, username, role, tenant_id} for an Authorization header, or 401."""
    if not AUTH_ENABLED:
        return dict(_DEV_IDENTITY)
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "butuh Bearer token — silakan login terlebih dahulu")
    who = token_identity(authorization.split(" ", 1)[1].strip())
    if not who:
        raise HTTPException(401, "token tidak valid atau telah kedaluwarsa")
    return who


def require_auth(authorization: str = Header(default="")) -> str:
    """Dependency: hanya cek login. Mengembalikan username actor. Role dan tenant
    ada di access.py."""
    return identity(authorization)["username"]


def require_roles(*roles: str):
    allowed = set(roles)

    def dependency(authorization: str = Header(default="")) -> str:
        who = identity(authorization)
        if who["role"] not in allowed:
            raise HTTPException(403, "Akses ditolak: role tidak berwenang")
        return who["username"]

    dependency.cakra_access = {"roles": roles, "platform": False}
    return dependency


def require_superadmin(authorization: str = Header(default="")) -> str:
    """Dependency: proteksi rute Super Admin / Admin."""
    who = identity(authorization)
    # Super Admin dan Admin sama-sama boleh mengelola user/dashboard.
    if who["role"] not in ("superadmin", "admin"):
        raise HTTPException(403, "Akses ditolak: Hanya Super Admin / Admin yang berhak")
    return who["username"]


require_superadmin.cakra_access = {"roles": ("superadmin", "admin"), "platform": False}


# ── Login Endpoint Controller ─────────────────────────────────
def _check_login_limits(uname: str, client: str) -> None:
    account = uname.lower()
    if (_login_lim.blocked(f"{client}:{account}") or _login_lim.blocked(client)
            or (_account_lim.blocked(account) and not _known_client(account, client))):
        _auth_event("LOGIN_LOCKED", uname, client, f"user={uname} client={client} terkunci rate-limit")
        raise HTTPException(429, "Terlalu banyak percobaan gagal — silakan coba beberapa saat lagi")


def _check_credentials(uname: str, password: str, mfa_code: str,
                       client: str) -> tuple[dict | None, tuple | None]:
    """(user, None) or (None, (audit action, HTTP status, message, detail)).
    Failures are counted here, before the caller gives up its hash slot."""
    account = uname.lower()

    def wrong(message: str, detail: str):
        _login_lim.fail(f"{client}:{account}")
        _login_lim.fail(client)
        _account_lim.fail(account)
        return None, ("LOGIN_FAIL", 401, message, detail)

    user = get_user_by_username(uname)
    valid = verify_password(user["password_hash"] if user else _DUMMY_HASH, password) and bool(user)
    # Plain compare: a second Argon2 run would reveal who is superadmin.
    if (RELAXED_LOGIN and user and not valid and user["role"] == "superadmin"
            and hmac.compare_digest(password.encode(), ADMIN_PASSWORD.encode())):
        valid = True
        # Otomatis update password_hash user agar sinkron
        with events.db() as c:
            c.execute("UPDATE users SET password_hash=? WHERE id=?", (_ph.hash(password), user["id"]))
    if not valid:
        return wrong("Username atau password salah",
                     f"{'invalid_pw' if user else 'not_found'} client={client}")
    if not user.get("is_active", 1):
        return None, ("LOGIN_DENIED", 403, "Akun Anda telah dinonaktifkan oleh Administrator",
                      f"inactive client={client}")

    if user.get("role") in MFA_ROLES or user.get("mfa_enabled"):
        first = not user.get("mfa_secret")
        if first:
            user["mfa_secret"] = _first_secret(user)
        if first and not (mfa_code or "").strip():
            return None, ("LOGIN_DENIED", 403, "Pasang MFA: masukkan secret ini ke aplikasi "
                          "authenticator, lalu ketik kodenya", "mfa_enroll")
        if not (mfa_code or "").strip():
            return None, ("LOGIN_DENIED", 403, "MFA wajib: masukkan kode 6 digit", "mfa_required")
        step_no = verify_totp(user["mfa_secret"], mfa_code)
        if step_no is None:
            return wrong("Kode MFA salah atau kedaluwarsa", "invalid_mfa")
        if first:
            with events.db() as c:
                c.execute("UPDATE users SET mfa_secret=? WHERE id=? AND mfa_secret IS NULL",
                          (user["mfa_secret"], user["id"]))
        if not _use_totp_step(user, step_no, ", mfa_enabled=1"):
            return None, ("LOGIN_FAIL", 401, "Kode MFA sudah dipakai", "mfa_replay")

    _login_lim.reset(f"{client}:{account}")
    _login_lim.reset(client)
    _account_lim.reset(account)
    return user, None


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

    uname = (username or "admin").strip()[:64]
    _check_login_limits(uname, client)
    # Pastikan superadmin ter-seed
    if uname.lower() in ("admin", "superadmin") and not get_user_by_username(uname):
        ensure_superadmin()
    with _hash_slot():
        # Guesses sent in parallel waited here; they stop at the first failure (T4).
        _check_login_limits(uname, client)
        user, failure = _check_credentials(uname, password, mfa_code, client)
    if failure:
        action, status, message, detail = failure
        _auth_event(action, uname, client, f"user={uname} {detail}")
        refused = HTTPException(status, message)
        if detail in ("mfa_required", "mfa_enroll"):  # the login form asks for the code
            refused.headers = {"X-Cakra-MFA": detail[4:]}
        if detail == "mfa_enroll":  # the password was correct
            owner = get_user_by_username(uname)
            refused.mfa_secret = _first_secret(owner)
            refused.mfa_otpauth = _otpauth_uri(owner["username"], refused.mfa_secret)
        raise refused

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


def _reset_admin() -> None:
    """Lost password or authenticator of `admin`: the password is the one in the
    environment again and MFA starts over. Needs shell access to the server."""
    events.init_db()
    init_db()
    check_password(ADMIN_PASSWORD, "superadmin", "admin")
    with events.db(write=True) as c:
        row = c.execute("SELECT id FROM users WHERE username='admin' AND role='superadmin'").fetchone()
        if not row:
            raise SystemExit("akun admin tidak ada")
        c.execute("UPDATE users SET password_hash=?, is_active=1, mfa_secret=NULL, mfa_enabled=0, "
                  "mfa_last_step=NULL WHERE id=?", (_ph.hash(ADMIN_PASSWORD), row["id"]))
    revoke_all_sessions(row["id"])
    events.audit("system", "ADMIN_RESET", "password dari .env, MFA dikosongkan")


if __name__ == "__main__":
    import sys
    if sys.argv[1:] != ["reset-admin"]:
        raise SystemExit("pakai: python -m server.core.auth reset-admin")
    _reset_admin()
    print("admin: password dari GARUDA_ADMIN_PASSWORD, MFA dipasang lagi saat login")
