"""Schema & event store — SQLite + JSONL audit mirror (immutable-by-convention).

Perbaikan dari GarudaSecOps:
  - Tambah tabel `credentials` (referensi ke vault terenkripsi — TIDAK menyimpan
    secret plaintext) dan `tokens` (sesi panel, hash-only).
  - `audit()` menulis JSONL DAN SQLite; baris audit tidak pernah
    di-update/di-delete (append-only).
  - `rows()` membatasi `table`/`cond` ke whitelist untuk mencegah SQL injection
    lewat nama tabel/kolom (defense-in-depth walau dipakai internal).
"""
from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import time
import weakref
from contextlib import contextmanager
from threading import RLock, local

DATA_DIR = os.environ.get("DATA_DIR", "/app/data")
DB_PATH = os.path.join(DATA_DIR, "garuda.db")
AUDIT_PATH = os.path.join(DATA_DIR, "audit.jsonl")

# Write lock (CAKRA-11 L1): one writer at a time per process, so writers queue here
# instead of polling SQLite's busy handler. Readers never take it: WAL gives every
# SELECT its own snapshot. RLock because a writer may call audit()/db() again.
_lock = RLock()
_BUSY_SECONDS = 30  # only other processes can make us wait on SQLite itself
_log = logging.getLogger("garuda.events")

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


_READ_WORDS = ("SELECT", "PRAGMA", "EXPLAIN", "VALUES")
# Transaction control written by the caller, and statements that cannot run
# inside a transaction: take the lock, but do not BEGIN for them.
_NO_BEGIN_WORDS = ("BEGIN", "COMMIT", "END", "ROLLBACK", "SAVEPOINT", "RELEASE",
                   "VACUUM", "ATTACH", "DETACH")
_CTE_WRITE = re.compile(r"\b(INSERT|UPDATE|DELETE|REPLACE)\b", re.I)


class _Cursor(sqlite3.Cursor):
    def execute(self, sql, *args):
        self.connection._before(sql, self)
        return super().execute(sql, *args)

    def executemany(self, sql, *args):
        self.connection._before(sql, self)
        return super().executemany(sql, *args)

    def executescript(self, script):
        self.connection._take_lock()
        return super().executescript(script)

    def fetchall(self):
        out = super().fetchall()
        self.connection._reading.discard(self)
        return out


class _Connection(sqlite3.Connection):
    """Pooled connection that becomes a writer on its first write statement.

    `_before` runs ahead of every statement: reads go straight through, a write
    takes `_lock` and opens the transaction with BEGIN IMMEDIATE. The snapshot is
    therefore always fresh, and SQLITE_BUSY_SNAPSHOT (a read transaction that is
    upgraded after somebody else committed) cannot happen.
    """

    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        self.path = ""
        self.file_id = None
        self.in_block = False
        self.has_lock = False
        self.depth = 0
        self.after_rollback: list = []
        self._reading: weakref.WeakSet = weakref.WeakSet()

    def cursor(self, factory=_Cursor):
        return super().cursor(factory)

    # The C shortcuts do not call an overridden Cursor.execute: go through it here.
    def execute(self, sql, *args):
        return self.cursor().execute(sql, *args)

    def executemany(self, sql, *args):
        return self.cursor().executemany(sql, *args)

    def executescript(self, script):
        return self.cursor().executescript(script)

    def raw(self, sql: str) -> None:
        sqlite3.Cursor(self).execute(sql)

    def _take_lock(self) -> None:
        if not self.in_block:
            raise sqlite3.ProgrammingError("tulis database hanya boleh di dalam blok events.db()")
        if not self.has_lock:
            _lock.acquire()
            self.has_lock = True

    def begin_write(self) -> None:
        self._take_lock()
        if not self.in_transaction:
            self.raw("BEGIN IMMEDIATE")

    def _before(self, sql: str, cur: _Cursor) -> None:
        word = sql.lstrip()[:9].upper()
        if word.startswith(_READ_WORDS) or (
                word.startswith("WITH") and not _CTE_WRITE.search(sql)):
            self._reading.add(cur)
        elif word.startswith(_NO_BEGIN_WORDS):
            self._take_lock()
        else:
            self.begin_write()


class _FreeList(list):
    def __del__(self) -> None:  # thread ended: its thread-local values are dropped
        for con in self:
            try:
                con.close()
            except Exception:
                pass


class _Pool(local):
    """Per-thread connections. `active` holds the open db() blocks, innermost last."""

    def __init__(self) -> None:
        self.active: list[_Connection] = []
        self.free: list[_Connection] = _FreeList()


_pool = _Pool()


def _file_id(path: str):
    try:
        st = os.stat(path)
        return st.st_dev, st.st_ino
    except OSError:
        return None


def _con() -> _Connection:
    # check_same_thread=False: a connection is only used by its own thread, but the
    # garbage collector may close it from another one after that thread ended.
    con = sqlite3.connect(DB_PATH, timeout=_BUSY_SECONDS, factory=_Connection,
                          isolation_level=None, check_same_thread=False)
    con.row_factory = sqlite3.Row
    if str(con.execute("PRAGMA journal_mode").fetchone()[0]).lower() != "wal":
        with _lock:
            con.raw("PRAGMA journal_mode=WAL")
    con.raw("PRAGMA synchronous=NORMAL")
    con.raw("PRAGMA temp_store=MEMORY")
    con.raw("PRAGMA foreign_keys=ON")
    con.path, con.file_id = DB_PATH, _file_id(DB_PATH)
    return con


def _checkout() -> _Connection:
    """Reuse this thread's connection unless the database file was switched
    (DATA_DIR changed in tests) or replaced on disk (restored backup)."""
    now = _file_id(DB_PATH)
    while _pool.free:
        con = _pool.free.pop()
        if now and con.path == DB_PATH and con.file_id == now:
            return con
        con.close()
    return _con()


def _checkin(con: _Connection) -> None:
    con.in_block = False
    # A cursor that is still alive may hold an old snapshot open. Such a connection
    # is left to the garbage collector instead of being handed to the next block.
    if len(con._reading) or con.in_transaction or len(_pool.free) >= 2:
        return
    _pool.free.append(con)


def _run_hooks(hooks: list) -> None:
    for fn in hooks:
        try:
            fn()
        except Exception:
            _log.exception("after_rollback hook failed")


def keep_on_rollback(fn) -> None:
    """Audit rows written inside somebody else's transaction must survive when that
    transaction is rolled back: `fn` writes them again. No-op outside a transaction."""
    if _pool.active and _pool.active[-1].in_transaction:
        _pool.active[-1].after_rollback.append(fn)


@contextmanager
def db(write: bool = False):
    """Transaction block: commit on success, rollback on error.

    Reads never wait. The first write statement takes the write lock.
    Pass write=True when the block reads a value and then writes based on it, so
    that nobody can change that value in between (test_phase3_db checks this).

    A nested block joins the open transaction of the same thread, or gets its own
    connection when the outer block has not written anything yet.
    """
    outer = _pool.active[-1] if _pool.active else None
    if outer is not None and outer.in_transaction:
        with _savepoint(outer) as c:
            yield c
        return
    con = _checkout()
    con.in_block = True
    _pool.active.append(con)
    hooks: list = []
    try:
        if write:
            con.begin_write()
        yield con
        if con.in_transaction:
            con.raw("COMMIT")
    except BaseException:
        hooks = con.after_rollback
        if con.in_transaction:
            con.raw("ROLLBACK")
        raise
    finally:
        con.after_rollback = []
        if con.has_lock:
            con.has_lock = False
            _lock.release()
        _pool.active.remove(con)
        _checkin(con)
        _run_hooks(hooks)


@contextmanager
def _savepoint(con: _Connection):
    con.depth += 1
    name, mark = "nested_%d" % con.depth, len(con.after_rollback)
    con.raw("SAVEPOINT " + name)
    try:
        yield con
        if con.in_transaction:  # executescript() commits by itself
            con.raw("RELEASE " + name)
    except BaseException:
        hooks = con.after_rollback[mark:]
        del con.after_rollback[mark:]
        if con.in_transaction:
            con.raw("ROLLBACK TO " + name)
            con.raw("RELEASE " + name)
        _run_hooks(hooks)
        raise
    finally:
        con.depth -= 1


def init_db() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    with db(write=True) as c:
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


def audit_line(ts: float, actor: str, action: str, detail: str) -> None:
    line = json.dumps({"ts": ts, "actor": actor, "action": action, "detail": detail})
    with _lock, open(AUDIT_PATH, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def audit_row(c, ts: float, actor: str, action: str, detail: str) -> None:
    c.execute("INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)",
              (ts, actor, action, detail))


def audit(actor: str, action: str, detail: str) -> None:
    """Append-only audit: JSONL mirror + SQLite. Tidak ada update/delete."""
    ts = time.time()

    def store() -> None:
        with db() as c:
            audit_row(c, ts, actor, action, detail)
        keep_on_rollback(store)

    audit_line(ts, actor, action, detail)
    store()


def insert(table: str, **cols) -> int:
    if table not in _TABLES or any(k not in _COLS for k in cols):
        raise ValueError(f"tabel/kolom tidak diizinkan: {table} {list(cols)}")
    keys = ",".join(cols)
    qs = ",".join("?" for _ in cols)
    with db() as c:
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
    with db() as c:
        cur = c.execute(
            f"SELECT * FROM {table}{cond} ORDER BY {col} {direction} LIMIT ?",
            [*eq.values(), int(limit)],
        )
        return [dict(r) for r in cur.fetchall()]


def exists(table: str, **eq) -> bool:
    if table not in _TABLES or any(k not in _COLS for k in eq):
        raise ValueError(f"tabel/kolom tidak diizinkan: {table} {list(eq)}")
    cond = " AND ".join(f"{k}=?" for k in eq)
    with db() as c:
        return c.execute(f"SELECT 1 FROM {table} WHERE {cond}", list(eq.values())).fetchone() is not None


# ── Chat session memory (multi-turn, kayak opencode) ─────────────────────────

def chat_new_session(agent: str, title: str = "") -> str:
    """Bikin sesi chat baru, kembalikan session_id. Title dari pesan pertama."""
    import uuid
    sid = uuid.uuid4().hex[:12]
    now = time.time()
    with db() as c:
        c.execute("INSERT INTO chat_session(id,ts,agent,title,last) VALUES(?,?,?,?,?)",
                  (sid, now, agent, title[:120], now))
    return sid


def chat_add(session_id: str, role: str, content: str) -> None:
    """Simpan satu pesan ke memori sesi + update last-activity."""
    now = time.time()
    with db() as c:
        c.execute("INSERT INTO chat_message(session_id,ts,role,content) VALUES(?,?,?,?)",
                  (session_id, now, role, content))
        c.execute("UPDATE chat_session SET last=? WHERE id=?", (now, session_id))


def fit_json(value, limit: int) -> str:
    """JSON of at most `limit` characters that can always be read back (L31): long
    texts and lists get shorter, numbers and flags stay."""
    raw = json.dumps(value, ensure_ascii=False, default=str)
    for size in (2000, 500, 120, 30):
        if len(raw) <= limit:
            return raw
        raw = json.dumps(_shorten(value, size), ensure_ascii=False, default=str)
    return raw if len(raw) <= limit else '{"truncated": true}'


def _shorten(value, size: int):
    if isinstance(value, str):
        return value if len(value) <= size else value[:size] + "…"
    if isinstance(value, dict):
        return {str(k)[:120]: _shorten(v, size) for k, v in list(value.items())[:200]}
    if isinstance(value, (list, tuple)):
        return [_shorten(v, size) for v in value[:max(5, size // 10)]]
    return value


def chat_history(session_id: str, limit: int = 40) -> list[dict]:
    """Muat riwayat pesan sesi (urut kronologis) — untuk konteks multi-turn LLM."""
    with db() as c:
        cur = c.execute(
            "SELECT role,content FROM chat_message WHERE session_id=? ORDER BY id DESC LIMIT ?",
            (session_id, int(limit)))
        return [{"role": r["role"], "content": r["content"]} for r in reversed(cur.fetchall())]


def chat_sessions(agent: str | None = None, limit: int = 30) -> list[dict]:
    """Daftar sesi chat terbaru (untuk sidebar/dropdown di UI)."""
    cond = "WHERE agent=?" if agent else ""
    args = [agent, int(limit)] if agent else [int(limit)]
    with db() as c:
        cur = c.execute(
            f"SELECT id,ts,agent,title,last FROM chat_session {cond} ORDER BY last DESC LIMIT ?",
            args)
        return [dict(r) for r in cur.fetchall()]
