"""Auth panel — token Bearer, Argon2id, RBAC & Multi-User Management.

Menghadirkan sistem otentikasi lengkap:
  - Super Admin default ('admin' & 'superadmin') dengan kredensial ter-hash Argon2id.
  - Multi-user dengan Role-Based Access Control (superadmin, admin, operator, auditor).
  - Manajemen User lengkap: Tambah, Ubah, Ganti Password, Status Aktif, & Hapus.
  - Rate-limit progresif anti brute-force per-IP dan per-akun.
  - Audit trail ketat untuk setiap aksi autentikasi dan manajemen user.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import time

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, VerificationError
from fastapi import Header, HTTPException

from . import events

ADMIN_PASSWORD = os.environ.get("GARUDA_ADMIN_PASSWORD", "")
TOKEN_TTL = float(os.environ.get("GARUDA_TOKEN_TTL", "28800"))  # 8 jam
AUTH_ENABLED = bool(ADMIN_PASSWORD)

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


def list_users() -> list[dict]:
    with events.db() as c:
        rows = c.execute(
            "SELECT id, ts, username, role, full_name, email, is_active, created_at, last_login "
            "FROM users ORDER BY id ASC"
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
    valid_roles = {"superadmin", "admin", "operator", "auditor"}
    if role.lower() not in valid_roles:
        raise HTTPException(400, f"Role tidak valid. Pilihan: {', '.join(valid_roles)}")

    if get_user_by_username(u):
        raise HTTPException(409, f"Username '{u}' sudah terdaftar")

    now = time.time()
    pwhash = _ph.hash(password)
    with events.db() as c:
        cur = c.execute(
            """
            INSERT INTO users(ts, username, password_hash, role, full_name, email, is_active, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (now, u, pwhash, role.lower(), full_name.strip(), email.strip(), 1 if is_active else 0, now),
        )
        new_id = cur.lastrowid

    events.audit(actor, "USER_CREATED", f"id={new_id} username={u} role={role.lower()}")
    return {
        "id": new_id,
        "username": u,
        "role": role.lower(),
        "full_name": full_name.strip(),
        "email": email.strip(),
        "is_active": 1 if is_active else 0,
        "created_at": now,
        "last_login": None,
    }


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
        valid_roles = {"superadmin", "admin", "operator", "auditor"}
        if role.lower() not in valid_roles:
            raise HTTPException(400, f"Role tidak valid. Pilihan: {', '.join(valid_roles)}")
        updates.append("role = ?")
        params.append(role.lower())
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
        events.audit(actor, "USER_UPDATED", f"id={user_id} username={user['username']}")

    return get_user_by_id(user_id)


def delete_user(user_id: int, actor: str = "superadmin") -> bool:
    user = get_user_by_id(user_id)
    if not user:
        raise HTTPException(404, "User tidak ditemukan")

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
    th = hashlib.sha256(token.encode()).hexdigest()
    with events.db() as c:
        row = c.execute("SELECT expires FROM tokens WHERE token_hash=?", (th,)).fetchone()
    if not row or time.time() > float(row["expires"]):
        return False
    return True


def get_token_actor(token: str) -> str:
    if not AUTH_ENABLED:
        return "admin"
    if not token:
        return ""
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


def require_superadmin(authorization: str = Header(default="")) -> str:
    """Dependency: proteksi khusus rute Super Admin / Admin."""
    actor = require_auth(authorization)
    if not AUTH_ENABLED:
        return "admin"
    user = get_user_by_username(actor)
    # Jika akun ber-role superadmin atau admin diizinkan
    if not user or user.get("role") not in ("superadmin", "admin"):
        raise HTTPException(403, "Akses ditolak: Hanya Super Admin yang berhak mengelola user")
    return actor


# ── Login Endpoint Controller ─────────────────────────────────
def login(username: str = "admin", password: str = "", client: str = "panel") -> dict:
    """Verifikasi kredensial username & password → terbitkan token Bearer."""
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
        events.audit("auth", "LOGIN_LOCKED", f"user={uname} client={client} terkunci rate-limit")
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
        events.audit("auth", "LOGIN_FAIL", f"user={uname} not_found client={client}")
        raise HTTPException(401, "Username atau password salah")

    if not user.get("is_active", 1):
        events.audit("auth", "LOGIN_DENIED", f"user={uname} inactive client={client}")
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
        events.audit("auth", "LOGIN_FAIL", f"user={uname} invalid_pw client={client}")
        raise HTTPException(401, "Username atau password salah")

    _login_lim.reset(lim_key)
    _login_lim.reset(client)

    now = time.time()
    with events.db() as c:
        c.execute("UPDATE users SET last_login=? WHERE id=?", (now, user["id"]))

    token = issue_token(actor=user["username"])
    events.audit("auth", "LOGIN_SUCCESS", f"user={user['username']} role={user['role']} client={client}")

    return {
        "ok": True,
        "token": token,
        "user": {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"],
            "full_name": user.get("full_name") or user["username"],
            "email": user.get("email") or "",
        },
    }


def audit_startup() -> None:
    if not AUTH_ENABLED:
        events.audit("auth", "AUTH_DISABLED", "GARUDA_ADMIN_PASSWORD kosong — mode dev/playback, endpoint terbuka")
    else:
        ensure_superadmin()
