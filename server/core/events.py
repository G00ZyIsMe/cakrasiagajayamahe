"""Schema & event store — SQLite + JSONL audit mirror (immutable-by-convention).

Perbaikan dari GarudaSecOps:
  - Tambah tabel `credentials` (referensi ke vault terenkripsi — TIDAK menyimpan
    secret plaintext) dan `tokens` (sesi panel, hash-only).
  - `audit()` menulis JSONL DAN SQLite atomik dalam satu lock; baris audit tidak
    pernah di-update/di-delete (append-only).
  - `rows()` membatasi `table`/`cond` ke whitelist untuk mencegah SQL injection
    lewat nama tabel/kolom (defense-in-depth walau dipakai internal).
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import contextmanager
from threading import RLock

DATA_DIR = os.environ.get("DATA_DIR", "/app/data")
DB_PATH = os.path.join(DATA_DIR, "garuda.db")
AUDIT_PATH = os.path.join(DATA_DIR, "audit.jsonl")

# RLock (CAKRA-5 L24): a plain Lock deadlocked the whole worker when a caller
# re-entered db()/audit()/insert() while already inside `with db()` (same thread
# blocks on itself forever). Reentrancy is only a safety net: a nested call still
# opens a SECOND sqlite connection, and if the outer one holds an uncommitted
# write the inner write waits busy-timeout then raises "database is locked".
# Pass the open connection down instead of nesting db() blocks.
_lock = RLock()

# Whitelist identifier yang boleh dipakai di query dinamis (anti SQLi pada nama objek).
_TABLES = {"findings", "assets", "alerts", "actions", "audit", "servers", "tokens",
           "credentials", "patrols", "captures", "patches", "chat_session", "chat_message",
           "sandbox_jobs", "sandbox_results", "users"}
_COLS = {
    "id", "ts", "actor", "action", "detail", "vuln_id", "title", "severity", "confidence",
    "evidence", "description", "kind", "value", "event", "status", "ttl_expires", "name",
    "host", "ssh_port", "user", "key_fp", "host_key_fp", "note", "last_seen", "token_hash",
    "expires", "cred_ref", "path", "verdict", "target",
    "server_id", "summary", "findings_json", "sha256", "analysis",
    "bug", "draft_patch", "verify_status", "status", "kind", "confidence",
    "target", "mode", "service", "ip", "port", "finding", "message", "msg", "agent",
    "src_ip", "classification",
    "session_id", "role", "content", "last",
    "job_id", "filename", "size", "sha512", "source", "submitted_by", "profile",
    "analyzer", "indicators_json", "stages_json", "filetype", "elapsed_ms",
    "custody_hash", "error",
    "username", "password_hash", "full_name", "email", "is_active", "created_at", "last_login",
    "agent_dir",
}


def _con() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA foreign_keys=ON")
    return con


def init_db() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    with _con() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS findings(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, vuln_id TEXT, title TEXT, finding TEXT, severity TEXT,
              agent TEXT, confidence REAL, evidence TEXT, description TEXT);
            CREATE TABLE IF NOT EXISTS assets(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, kind TEXT, value TEXT, service TEXT, ip TEXT, port TEXT, note TEXT);
            CREATE TABLE IF NOT EXISTS alerts(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, src_ip TEXT, event TEXT, severity TEXT, detail TEXT,
              classification TEXT, message TEXT, msg TEXT,
              status TEXT DEFAULT 'open');
            CREATE TABLE IF NOT EXISTS actions(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, kind TEXT, target TEXT, actor TEXT, action TEXT, detail TEXT,
              mode TEXT DEFAULT 'HITL', status TEXT DEFAULT 'proposed', ttl_expires REAL);
            CREATE TABLE IF NOT EXISTS audit(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, actor TEXT, action TEXT, detail TEXT);
            CREATE TABLE IF NOT EXISTS servers(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, name TEXT UNIQUE, host TEXT, ssh_port INTEGER, user TEXT,
              key_fp TEXT, host_key_fp TEXT, cred_ref TEXT, note TEXT, agent_dir TEXT,
              status TEXT DEFAULT 'unknown', last_seen REAL);
            CREATE TABLE IF NOT EXISTS tokens(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, token_hash TEXT UNIQUE, actor TEXT, expires REAL);
            CREATE TABLE IF NOT EXISTS credentials(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, cred_ref TEXT UNIQUE, path TEXT);
            CREATE TABLE IF NOT EXISTS patrols(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, server_id INTEGER, kind TEXT, verdict TEXT, summary TEXT, findings_json TEXT);
            CREATE TABLE IF NOT EXISTS captures(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, server_id INTEGER, path TEXT, sha256 TEXT, kind TEXT, confidence REAL,
              analysis TEXT, status TEXT);
            CREATE TABLE IF NOT EXISTS patches(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, server_id INTEGER, bug TEXT, severity TEXT, draft_patch TEXT,
              verify_status TEXT, status TEXT, detail TEXT);
            CREATE TABLE IF NOT EXISTS chat_session(
              id TEXT PRIMARY KEY,
              ts REAL, agent TEXT, title TEXT, last REAL);
            CREATE TABLE IF NOT EXISTS chat_message(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              session_id TEXT, ts REAL, role TEXT, content TEXT);
            CREATE INDEX IF NOT EXISTS idx_chat_msg ON chat_message(session_id, id);
            CREATE TABLE IF NOT EXISTS sandbox_jobs(
              job_id TEXT PRIMARY KEY,
              ts REAL, filename TEXT, size INTEGER, sha256 TEXT, sha512 TEXT,
              source TEXT, submitted_by TEXT, status TEXT, profile TEXT);
            CREATE TABLE IF NOT EXISTS sandbox_results(
              job_id TEXT PRIMARY KEY,
              ts REAL, sha256 TEXT, analyzer TEXT, profile TEXT, verdict TEXT,
              indicators_json TEXT, stages_json TEXT, filetype TEXT,
              elapsed_ms INTEGER, custody_hash TEXT, status TEXT, error TEXT);
            CREATE INDEX IF NOT EXISTS idx_sandbox_results_sha ON sandbox_results(sha256);
            CREATE TABLE IF NOT EXISTS users(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
              role TEXT NOT NULL DEFAULT 'operator', full_name TEXT, email TEXT,
              is_active INTEGER NOT NULL DEFAULT 1, created_at REAL, last_login REAL);
            CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
            CREATE TABLE IF NOT EXISTS tenants(
              name TEXT PRIMARY KEY, display_name TEXT, status TEXT NOT NULL DEFAULT 'active',
              note TEXT, created_at REAL, updated_at REAL);
            """
        )
        try:
            c.execute("ALTER TABLE servers ADD COLUMN agent_dir TEXT")
        except sqlite3.OperationalError:
            pass


def audit(actor: str, action: str, detail: str) -> None:
    """Append-only audit: JSONL mirror + SQLite. Tidak ada update/delete."""
    ts = time.time()
    line = json.dumps({"ts": ts, "actor": actor, "action": action, "detail": detail})
    with _lock:
        with open(AUDIT_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        with _con() as c:
            c.execute("INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)",
                      (ts, actor, action, detail))


def insert(table: str, **cols) -> int:
    if table not in _TABLES or any(k not in _COLS for k in cols):
        raise ValueError(f"tabel/kolom tidak diizinkan: {table} {list(cols)}")
    keys = ",".join(cols)
    qs = ",".join("?" for _ in cols)
    with _lock, _con() as c:
        cur = c.execute(f"INSERT INTO {table}({keys}) VALUES({qs})", list(cols.values()))
        return int(cur.lastrowid)


def rows(table: str, order: str = "id DESC", limit: int = 100, **eq) -> list[dict]:
    if table not in _TABLES or any(k not in _COLS for k in eq):
        raise ValueError(f"tabel/kolom tidak diizinkan: {table} {list(eq)}")
    # order dibatasi ke pola 'kolom ASC|DESC' dari kolom yang dikenal.
    parts = order.split()
    col = parts[0] if parts and parts[0] in _COLS else "id"
    direction = "ASC" if len(parts) > 1 and parts[1].upper() == "ASC" else "DESC"
    cond = f" WHERE {' AND '.join(f'{k}=?' for k in eq)}" if eq else ""
    with _con() as c:
        cur = c.execute(
            f"SELECT * FROM {table}{cond} ORDER BY {col} {direction} LIMIT ?",
            [*eq.values(), int(limit)],
        )
        return [dict(r) for r in cur.fetchall()]


def exists(table: str, **eq) -> bool:
    if table not in _TABLES or any(k not in _COLS for k in eq):
        raise ValueError(f"tabel/kolom tidak diizinkan: {table} {list(eq)}")
    cond = " AND ".join(f"{k}=?" for k in eq)
    with _con() as c:
        return c.execute(f"SELECT 1 FROM {table} WHERE {cond}", list(eq.values())).fetchone() is not None


@contextmanager
def db():
    with _lock, _con() as c:
        yield c


# ── Chat session memory (multi-turn, kayak opencode) ─────────────────────────

def chat_new_session(agent: str, title: str = "") -> str:
    """Bikin sesi chat baru, kembalikan session_id. Title dari pesan pertama."""
    import uuid
    sid = uuid.uuid4().hex[:12]
    now = time.time()
    with _lock, _con() as c:
        c.execute("INSERT INTO chat_session(id,ts,agent,title,last) VALUES(?,?,?,?,?)",
                  (sid, now, agent, title[:120], now))
    return sid


def chat_add(session_id: str, role: str, content: str) -> None:
    """Simpan satu pesan ke memori sesi + update last-activity."""
    now = time.time()
    with _lock, _con() as c:
        c.execute("INSERT INTO chat_message(session_id,ts,role,content) VALUES(?,?,?,?)",
                  (session_id, now, role, content))
        c.execute("UPDATE chat_session SET last=? WHERE id=?", (now, session_id))


def chat_history(session_id: str, limit: int = 40) -> list[dict]:
    """Muat riwayat pesan sesi (urut kronologis) — untuk konteks multi-turn LLM."""
    with _con() as c:
        cur = c.execute(
            "SELECT role,content FROM chat_message WHERE session_id=? ORDER BY id ASC LIMIT ?",
            (session_id, int(limit)))
        return [{"role": r["role"], "content": r["content"]} for r in cur.fetchall()]


def chat_sessions(agent: str | None = None, limit: int = 30) -> list[dict]:
    """Daftar sesi chat terbaru (untuk sidebar/dropdown di UI)."""
    cond = "WHERE agent=?" if agent else ""
    args = [agent, int(limit)] if agent else [int(limit)]
    with _con() as c:
        cur = c.execute(
            f"SELECT id,ts,agent,title,last FROM chat_session {cond} ORDER BY last DESC LIMIT ?",
            args)
        return [dict(r) for r in cur.fetchall()]
