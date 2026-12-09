"""Append-only hash-chained audit log for DLP A/B sensitive actions.

The legacy `events.audit()` table remains for the rest of the SOC.  This module
adds the `audit_log` table required by the data-protection features: every row
binds the previous row's hash, so deletion or a mid-chain edit is detectable
with `verify_chain()`.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time

from . import events, obs

_lock = threading.RLock()
_log = obs.get_logger("secure_audit")
_GENESIS = "0" * 64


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
           user_agent: str = "") -> dict:
    ts = time.time()
    detail_json = _canonical(detail)
    with _lock, events.db() as c:
        row = c.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else _GENESIS
        h = _hash(prev, ts, str(actor), str(action), detail_json)
        cur = c.execute(
            "INSERT INTO audit_log(ts,actor,action,detail_json,correlation_id,prev_hash,hash,"
            "actor_id,target,ip,user_agent,detail,timestamp) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (ts, str(actor)[:128], str(action)[:128], detail_json,
             observation_id(correlation_id), prev, h, actor_id,
             str(target or "")[:300], str(ip or "")[:64],
             str(user_agent or "")[:300], detail_json, ts),
        )
        rid = int(cur.lastrowid)
    try:
        events.audit(actor, action, detail_json[:1000])
    except Exception:
        pass
    obs.log(_log, "audit_append", actor=actor, action=action, audit_id=rid)
    return {"id": rid, "hash": h, "prev_hash": prev}


def observation_id(cid: str = "") -> str:
    return (cid or obs.correlation_id())[:64]


def verify_chain(limit: int = 0) -> dict:
    sql = "SELECT * FROM audit_log ORDER BY id ASC"
    args: tuple = ()
    with events.db() as c:
        rows = [dict(r) for r in c.execute(sql, args).fetchall()]
    prev = _GENESIS
    checked = 0
    for row in rows:
        expect = _hash(prev, float(row["ts"]), row["actor"], row["action"],
                       row["detail_json"])
        if row["prev_hash"] != prev or row["hash"] != expect:
            return {"ok": False, "checked": checked, "broken_id": row["id"],
                    "expected_hash": expect, "stored_hash": row["hash"]}
        prev = row["hash"]
        checked += 1
        if limit and checked >= limit:
            break
    return {"ok": True, "checked": checked, "head": prev}


def list_log(limit: int = 200, action: str = "", actor: str = "") -> list[dict]:
    clauses, args = [], []
    if action:
        clauses.append("action=?")
        args.append(action)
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
