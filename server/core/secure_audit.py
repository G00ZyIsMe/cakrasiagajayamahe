"""Append-only hash-chained audit log for DLP A/B sensitive actions.

The legacy `events.audit()` table remains for the rest of the SOC.  This module
adds the `audit_log` table required by the data-protection features: every row
binds the previous row's hash, so deletion or a mid-chain edit is detectable
with `verify_chain()`.

`verify_chain()` is incremental: it remembers (in memory only, so the database
cannot vouch for itself) the last row it verified and continues from there. The
first call after a restart, `full=True`, and a background pass once per
CHAIN_FULL_SECONDS re-hash every row, which is what detects edits to old rows.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time

from . import events, obs

_log = obs.get_logger("secure_audit")
_GENESIS = "0" * 64


def _seconds(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, default)))
    except ValueError:
        return default


CHAIN_FULL_SECONDS = _seconds("AUDIT_CHAIN_FULL_SECONDS", 3600)
ACCESS_WINDOW_SECONDS = _seconds("AUDIT_ACCESS_WINDOW_SECONDS", 300)


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS audit_log(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL NOT NULL,
              actor TEXT NOT NULL,
              action TEXT NOT NULL,
              detail_json TEXT NOT NULL DEFAULT '{}',
              correlation_id TEXT,
              prev_hash TEXT NOT NULL,
              hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log(ts);
            CREATE INDEX IF NOT EXISTS idx_audit_log_action ON audit_log(action, ts);
            """
        )
        for ddl in (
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


def _canonical(detail) -> str:
    if isinstance(detail, str):
        detail = {"text": detail}
    return json.dumps(detail or {}, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), default=str)


def _hash(prev_hash: str, ts: float, actor: str, action: str, detail_json: str) -> str:
    material = "\n".join((prev_hash, "%.6f" % ts, actor, action, detail_json))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def append(actor: str, action: str, detail=None, correlation_id: str = "",
           actor_id: int | None = None, target: str = "", ip: str = "",
           user_agent: str = "", mirror: bool = True) -> dict:
    """Add one row to the chain. mirror=True also writes the legacy audit table (same
    transaction) and audit.jsonl."""
    ts = time.time()
    # Hash exactly what is stored, otherwise a long name breaks the chain.
    actor, action = str(actor)[:128], str(action)[:128]
    detail_json = _canonical(detail)
    legacy = (ts, actor, action, detail_json[:1000])
    cid = observation_id(correlation_id)
    out: dict = {}

    def store() -> None:
        # write=True: the previous hash must not change before our row is in.
        with events.db(write=True) as c:
            row = c.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev = row["hash"] if row else _GENESIS
            h = _hash(prev, ts, actor, action, detail_json)
            cur = c.execute(
                "INSERT INTO audit_log(ts,actor,action,detail_json,correlation_id,prev_hash,hash,"
                "actor_id,target,ip,user_agent,detail,timestamp) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (ts, actor, action, detail_json, cid, prev, h, actor_id,
                 str(target or "")[:300], str(ip or "")[:64],
                 str(user_agent or "")[:300], detail_json, ts),
            )
            out.update(id=int(cur.lastrowid), hash=h, prev_hash=prev)
            if mirror:
                events.audit_row(c, *legacy)
        events.keep_on_rollback(store)

    store()
    if mirror:
        try:
            events.audit_line(*legacy)
        except Exception:
            pass
    obs.log(_log, "audit_append", actor=actor, action=action, audit_id=out["id"])
    return dict(out)


# ── read access: one row per window instead of one per request (L7) ──────────
_access_lock = threading.Lock()
_access: dict[tuple, dict] = {}
_access_timer: threading.Timer | None = None
_ACCESS_MAX_KEYS = 4096


def record_access(actor: str, method: str, path: str, status: int, query: str = "",
                  ip: str = "", user_agent: str = "", actor_id: int | None = None) -> None:
    """Audit a read request. The first one is written at once; identical ones within
    the window are counted and written as one `repeat` row when the window closes."""
    global _access_timer
    key = (actor, method, path, status, query, ip)
    now = time.time()
    with _access_lock:
        seen = _access.get(key)
        if seen and now - seen["start"] < ACCESS_WINDOW_SECONDS:
            seen["repeat"] += 1
            seen["first_ts"] = seen["first_ts"] or now
            seen["last_ts"] = now
            if _access_timer is None:
                _access_timer = threading.Timer(ACCESS_WINDOW_SECONDS, _access_tick)
                _access_timer.daemon = True
                _access_timer.start()
            return
        due = _take_access(now, everything=len(_access) >= _ACCESS_MAX_KEYS)
        _access[key] = {"start": now, "repeat": 0, "first_ts": 0.0, "last_ts": 0.0,
                        "user_agent": user_agent, "actor_id": actor_id}
    _write_access(due)
    append(actor, "sensitive_access", {"method": method, "status": status, "query": query},
           actor_id=actor_id, target=path, ip=ip, user_agent=user_agent, mirror=False)


def _take_access(now: float, everything: bool = False) -> list[tuple]:
    """Remove closed windows; call with _access_lock held."""
    done = [k for k, v in _access.items()
            if everything or now - v["start"] >= ACCESS_WINDOW_SECONDS]
    return [(k, v) for k in done if (v := _access.pop(k))["repeat"]]


def _write_access(due: list[tuple]) -> None:
    for (actor, method, path, status, query, ip), v in due:
        append(actor, "sensitive_access",
               {"method": method, "status": status, "query": query, "repeat": v["repeat"],
                "first_ts": round(v["first_ts"], 3), "last_ts": round(v["last_ts"], 3)},
               actor_id=v["actor_id"], target=path, ip=ip, user_agent=v["user_agent"],
               mirror=False)


def _access_tick() -> None:
    global _access_timer
    with _access_lock:
        _access_timer = None
        due = _take_access(time.time())
        if any(v["repeat"] for v in _access.values()):
            _access_timer = threading.Timer(ACCESS_WINDOW_SECONDS, _access_tick)
            _access_timer.daemon = True
            _access_timer.start()
    _write_access(due)


def flush_access() -> None:
    """Write all pending repeat counts now (shutdown)."""
    with _access_lock:
        due = _take_access(time.time(), everything=True)
    _write_access(due)


def observation_id(cid: str = "") -> str:
    return (cid or obs.correlation_id())[:64]


# ── verification ─────────────────────────────────────────────────────────────
_verify_lock = threading.Lock()
_checkpoint: dict | None = None  # last verified row + when every row was last hashed
_full_running = False
_CHUNK = 2000


def _walk(after_id: int, prev: str, checked: int, limit: int = 0, pause: float = 0) -> dict:
    """Verify rows after `after_id` in chunks, so no snapshot is held for long."""
    last = after_id
    while not limit or checked < limit:
        n = min(_CHUNK, limit - checked) if limit else _CHUNK
        with events.db() as c:
            rows = c.execute(
                "SELECT id,ts,actor,action,detail_json,prev_hash,hash FROM audit_log "
                "WHERE id>? ORDER BY id ASC LIMIT ?", (last, n)).fetchall()
        for row in rows:
            expect = _hash(prev, float(row["ts"]), row["actor"], row["action"],
                           row["detail_json"])
            if row["prev_hash"] != prev or row["hash"] != expect:
                return {"ok": False, "checked": checked, "broken_id": row["id"],
                        "expected_hash": expect, "stored_hash": row["hash"]}
            prev, last = row["hash"], row["id"]
            checked += 1
        if len(rows) < n:
            break
        if pause:
            time.sleep(pause)
    return {"ok": True, "checked": checked, "head": prev, "last_id": last}


def _known_head_missing(cp: dict) -> dict | None:
    """The last verified row must still be there unchanged; otherwise the end of the
    chain was cut off or rewritten."""
    if not cp["id"]:
        return None
    with events.db() as c:
        row = c.execute("SELECT hash FROM audit_log WHERE id=?", (cp["id"],)).fetchone()
    if row is not None and row["hash"] == cp["hash"]:
        return None
    return {"ok": False, "checked": 0, "broken_id": cp["id"],
            "expected_hash": cp["hash"], "stored_hash": row["hash"] if row else ""}


def _verify(full: bool) -> dict:
    """Call with _verify_lock held."""
    global _checkpoint
    cp = _checkpoint
    if cp is not None and cp["path"] != events.DB_PATH:
        cp = None
    bad_head = _known_head_missing(cp) if cp else None
    if bad_head:
        found = _walk(0, _GENESIS, 0)  # report the first bad row if there is one
        return found if not found["ok"] else {**bad_head, "checked": found["checked"]}
    # full_at == 0: the last pass found a bad row, so stay on full passes
    if full or cp is None or not cp["full_at"]:
        full_at = time.time()
        res = _walk(0, _GENESIS, 0)
    else:
        full_at = cp["full_at"]
        res = _walk(cp["id"], cp["hash"], cp["checked"])
    if res["ok"]:
        _checkpoint = {"path": events.DB_PATH, "id": res.pop("last_id"), "hash": res["head"],
                       "checked": res["checked"], "full_at": full_at}
        res["full_checked_at"] = full_at
    elif cp is not None:
        _checkpoint = {**cp, "full_at": 0.0}
    return res


def verify_chain(limit: int = 0, full: bool = False) -> dict:
    """Verify the chain. limit checks only the first N rows; full re-hashes everything."""
    global _full_running
    if limit:
        res = _walk(0, _GENESIS, 0, limit)
        res.pop("last_id", None)
        return res
    with _verify_lock:
        res = _verify(full)
        start = (res["ok"] and not _full_running
                 and time.time() - res["full_checked_at"] >= CHAIN_FULL_SECONDS)
        if start:
            _full_running = True
    if start:
        threading.Thread(target=_background_full, daemon=True, name="audit-verify").start()
    return res


def _background_full() -> None:
    """Re-hash every row without blocking the views (no lock during the walk)."""
    global _checkpoint, _full_running
    try:
        started, path = time.time(), events.DB_PATH
        res = _walk(0, _GENESIS, 0, pause=0.01)
        with _verify_lock:
            if _checkpoint is not None and _checkpoint["path"] == path:
                _checkpoint = {**_checkpoint, "full_at": started if res["ok"] else 0.0}
        if not res["ok"]:
            events.audit("audit", "AUDIT_CHAIN_BROKEN", "id=%s" % res["broken_id"])
    except Exception as exc:
        obs.log(_log, "audit_verify_error", level="warning", error=str(exc)[:200])
    finally:
        _full_running = False


def list_log(limit: int = 200, action: str = "", actor: str = "",
             prefix: str = "") -> list[dict]:
    clauses, args = [], []
    if action:
        clauses.append("action=?")
        args.append(action)
    if prefix:
        clauses.append("action>=? AND action<?")
        args += [prefix, prefix + "\uffff"]
    if actor:
        clauses.append("actor=?")
        args.append(actor)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM audit_log%s ORDER BY id DESC LIMIT ?" % where,
            [*args, max(1, min(int(limit or 200), 1000))]).fetchall()]
    for r in rows:
        try:
            r["detail"] = json.loads(r["detail_json"] or "{}")
        except ValueError:
            r["detail"] = {"text": r["detail_json"]}
    return rows
