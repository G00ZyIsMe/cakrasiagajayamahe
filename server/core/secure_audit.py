"""Append-only hash-chained audit log for DLP A/B sensitive actions.

The legacy `events.audit()` table remains for the rest of the SOC.  This module
adds the `audit_log` table required by the data-protection features: every row
binds the previous row's hash, so deletion or a mid-chain edit is detectable
with `verify_chain()`.

Rows are signed over every column with a key that is not in the database (audit.key,
hash prefix "2:"), so somebody who can only write the database cannot rebuild the
chain. Rows from before CAKRA-23 have a plain hash over the main columns.
audit_anchor.json remembers where signed rows start and the last verified row: after
restoring an older database, delete that file.

`verify_chain()` is incremental: it remembers (in memory only, so the database
cannot vouch for itself) the last row it verified and continues from there. The
first call after a restart, `full=True`, and a background pass once per
CHAIN_FULL_SECONDS re-hash every row, which is what detects edits to old rows.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from pathlib import Path

from . import events, keyfile, obs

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
            CREATE INDEX IF NOT EXISTS idx_audit_log_actor ON audit_log(LOWER(actor));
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


_SIGNED = "2:"
_SIGNED_COLS = ("actor", "action", "detail_json", "correlation_id", "actor_id", "target",
                "ip", "user_agent")
_keys: dict[str, bytes] = {}


def _key() -> bytes:
    path = os.path.join(os.path.dirname(events.DB_PATH), "audit.key")
    if path not in _keys:
        _keys[path] = keyfile.load_or_create(Path(path))
    return _keys[path]


def _sign(prev_hash: str, row) -> str:
    material = json.dumps([prev_hash, "%.6f" % float(row["ts"]), *(row[k] for k in _SIGNED_COLS)],
                          ensure_ascii=False)
    return _SIGNED + hmac.new(_key(), material.encode("utf-8"), hashlib.sha256).hexdigest()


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
    new = {"ts": ts, "actor": actor, "action": action, "detail_json": detail_json,
           "correlation_id": observation_id(correlation_id), "actor_id": actor_id,
           "target": str(target or "")[:300], "ip": str(ip or "")[:64],
           "user_agent": str(user_agent or "")[:300]}
    _key()  # created before the write lock is taken
    out: dict = {}

    def store() -> None:
        # write=True: the previous hash must not change before our row is in.
        with events.db(write=True) as c:
            row = c.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev = row["hash"] if row else _GENESIS
            h = _sign(prev, new)
            cur = c.execute(
                "INSERT INTO audit_log(ts,%s,prev_hash,hash,detail,timestamp) "
                "VALUES(%s)" % (",".join(_SIGNED_COLS), ",".join("?" * (len(_SIGNED_COLS) + 5))),
                (ts, *(new[k] for k in _SIGNED_COLS), prev, h, detail_json, ts))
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


def _anchor_path() -> str:
    return os.path.join(os.path.dirname(events.DB_PATH), "audit_anchor.json")


def _read_anchor() -> dict:
    """{since, id, hash}: first signed row, last verified row. Empty when unknown."""
    try:
        with open(_anchor_path(), encoding="utf-8") as f:
            a = json.load(f)
        return {"since": int(a["since"]), "id": int(a["id"]), "hash": str(a["hash"])}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def _write_anchor(since: int, last_id: int, head: str) -> None:
    new = {"since": since, "id": last_id, "hash": head}
    if not since or new == _read_anchor():
        return
    try:
        tmp = _anchor_path() + ".tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(new, f)
        os.replace(tmp, _anchor_path())
    except OSError as exc:
        obs.log(_log, "audit_anchor_error", level="warning", error=str(exc)[:200])


def _walk(after_id: int, prev: str, checked: int, limit: int = 0, pause: float = 0) -> dict:
    """Verify rows after `after_id` in chunks, so no snapshot is held for long."""
    last = after_id
    since = _read_anchor().get("since", 0)
    while not limit or checked < limit:
        n = min(_CHUNK, limit - checked) if limit else _CHUNK
        with events.db() as c:
            rows = c.execute(
                "SELECT id,ts,%s,prev_hash,hash FROM audit_log "
                "WHERE id>? ORDER BY id ASC LIMIT ?" % ",".join(_SIGNED_COLS), (last, n)).fetchall()
        for row in rows:
            if row["hash"].startswith(_SIGNED) or (since and row["id"] >= since):
                since = since or row["id"]  # from here on every row must be signed
                expect = _sign(prev, row)
            else:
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
    return {"ok": True, "checked": checked, "head": prev, "last_id": last, "since": since}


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
    known = cp or _read_anchor()
    bad_head = _known_head_missing(known) if known else None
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
        _write_anchor(res.pop("since"), _checkpoint["id"], res["head"])
    elif cp is not None:
        _checkpoint = {**cp, "full_at": 0.0}
    return res


def verify_chain(limit: int = 0, full: bool = False) -> dict:
    """Verify the chain. limit checks only the first N rows; full re-hashes everything."""
    global _full_running
    if limit:
        res = _walk(0, _GENESIS, 0, limit)
        res.pop("last_id", None)
        res.pop("since", None)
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
        clauses.append("LOWER(actor)=?")  # the expression of idx_audit_log_actor
        args.append(actor.strip().lower())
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
