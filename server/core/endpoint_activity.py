"""CAKRA-64: endpoint activity (visibility events) shipped by the PC agent.

The visibility collector of agent 2.7 (endpoint_visibility.py) records what happens
on a PC: processes started and stopped, files made, changed, renamed and deleted,
clipboard changes (counts only, never the text), user active/idle, USB drives.
The agent sends them in batches to POST /api/dlp/activity/ingest with its per-PC
endpoint token (CAKRA-53); they land in `endpoint_activity`, one row per event.

Rules
  * Only endpoint tokens. A per-PC token decides the PC: every PC name in the
    request must be that PC (dlp_token_bind.enforce), the stored host is the
    token's PC, never the one in the payload.
  * Idempotent on (tenant, event_id): the agent may send a batch again after a
    timeout; repeats are counted as `duplicates`, not stored twice.
  * One bad event does not fail the batch: it is listed in `rejected` with its
    index and reason, the others are stored. The agent drops accepted, duplicate
    and rejected events from its queue alike (a rejected one never gets better).
  * Limits: MAX_BATCH events and MAX_BODY bytes per request, a per-token rate
    (requests and events per minute, separate from the DLP ingest rate).
  * PII: like DLP evidence, the server does not trust the agent. Paths are kept
    (the investigator needs them, the same as the DLP path column), but e-mail
    addresses and long digit runs (NIK, phone, card and account numbers, also in
    file names) are masked in every text field, `extra` keeps only known keys, and
    clipboard events never carry text.
  * Retention: rows older than the tenant's `retention_days` (default 90) are
    deleted by the ops scheduler, in small batches.
"""
from __future__ import annotations

import csv
import io
import json
import math
import os
import re
import threading
import time

from . import dlp_token_bind, events, tenancy

MAX_BATCH = 500
MAX_BODY = 2 * 1024 * 1024
DEFAULT_RETENTION_DAYS = 90
RETENTION_MIN, RETENTION_MAX = 7, 730
FUTURE_SKEW = 86400            # an event may be at most one day ahead of the server clock
EXPORT_MAX = 50000
PAGE_MAX = 200
OFFSET_MAX = 10000
PURGE_BATCH = 5000
PURGE_EVERY = 3600.0

SEVERITIES = ("info", "low", "medium", "high", "critical")
_TYPE = re.compile(r"^[a-z][a-z0-9_]{0,23}(\.[a-z0-9_]{1,32}){1,2}$")
_EVENT_ID = re.compile(r"^[A-Za-z0-9_.:\-]{8,64}$")
_SHA256 = re.compile(r"^[A-Fa-f0-9]{64}$")
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_EMAIL = re.compile(r"([A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]*@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")
_DIGITS = re.compile(r"\d(?:[ .\-]?\d){7,}")

# What `extra` (the agent's `raw`) may keep, per key: max length of a string value.
_EXTRA_KEYS = {
    "create_time": 0, "duration": 0, "publisher": 128, "idle_seconds": 0,
    "threshold_seconds": 0, "mtime_ns": 0, "origin": 32, "hwnd": 0, "title": 200,
    "window_class": 64, "formats": 128, "files": 0, "text_chars": 0, "drive": 16,
    "label": 64, "serial": 64, "filesystem": 16, "total": 0, "free": 0,
    "device_type": 32, "event_id": 0, "record_id": 0, "logon_type": 8,
}
_TEXT_FIELDS = {  # field: max length
    "user": 128, "session_id": 64, "process_name": 256, "process_path": 1024,
    "path": 1024, "old_path": 1024, "destination": 1024, "source": 32, "detail": 600,
}
CSV_COLUMNS = ("time_utc", "host", "user", "event_type", "severity", "process_name", "pid",
               "path", "old_path", "destination", "size", "sha256", "source", "detail",
               "event_id")


class IngestError(ValueError):
    """The whole request is refused (400)."""


class RateLimited(Exception):
    def __init__(self, retry_after: int, detail: str) -> None:
        super().__init__(detail)
        self.retry_after, self.detail = retry_after, detail


# ── schema ────────────────────────────────────────────────────────────────
def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS endpoint_activity(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              tenant_id TEXT NOT NULL DEFAULT 'default',
              event_id TEXT NOT NULL, ts REAL NOT NULL, received REAL NOT NULL,
              token_id INTEGER, host TEXT NOT NULL DEFAULT '', user TEXT NOT NULL DEFAULT '',
              session_id TEXT, event_type TEXT NOT NULL, pid INTEGER, ppid INTEGER,
              process_name TEXT, process_path TEXT, path TEXT, old_path TEXT,
              destination TEXT, size INTEGER NOT NULL DEFAULT 0, sha256 TEXT, source TEXT,
              severity TEXT NOT NULL DEFAULT 'info', sensitive INTEGER NOT NULL DEFAULT 0,
              detail TEXT, extra_json TEXT);
            CREATE UNIQUE INDEX IF NOT EXISTS uq_epact_event ON endpoint_activity(tenant_id, event_id);
            CREATE INDEX IF NOT EXISTS idx_epact_ts ON endpoint_activity(tenant_id, ts);
            CREATE INDEX IF NOT EXISTS idx_epact_host ON endpoint_activity(tenant_id, host COLLATE NOCASE, ts);
            CREATE INDEX IF NOT EXISTS idx_epact_user ON endpoint_activity(tenant_id, user, ts);
            CREATE INDEX IF NOT EXISTS idx_epact_type ON endpoint_activity(tenant_id, event_type, ts);
            CREATE TABLE IF NOT EXISTS endpoint_activity_settings(
              tenant_id TEXT PRIMARY KEY, retention_days INTEGER NOT NULL,
              updated REAL, updated_by TEXT);
            """
        )


# ── settings ──────────────────────────────────────────────────────────────
def retention_days(tenant: str) -> int:
    with events.db() as c:
        r = c.execute("SELECT retention_days FROM endpoint_activity_settings WHERE tenant_id=?",
                      (tenancy.normalize(tenant),)).fetchone()
    return int(r["retention_days"]) if r else DEFAULT_RETENTION_DAYS


def settings(tenant: str) -> dict:
    return {"ok": True, "retention_days": retention_days(tenant),
            "default_retention_days": DEFAULT_RETENTION_DAYS,
            "min_days": RETENTION_MIN, "max_days": RETENTION_MAX,
            "max_batch": MAX_BATCH, "max_body": MAX_BODY}


def set_retention(tenant: str, days, actor: str) -> dict:
    try:
        days = int(days)
    except (TypeError, ValueError):
        raise ValueError("retensi harus angka hari") from None
    if not RETENTION_MIN <= days <= RETENTION_MAX:
        raise ValueError("retensi %d sampai %d hari" % (RETENTION_MIN, RETENTION_MAX))
    t = tenancy.normalize(tenant)
    old = retention_days(t)
    with events.db() as c:
        c.execute("INSERT INTO endpoint_activity_settings(tenant_id,retention_days,updated,updated_by) "
                  "VALUES(?,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET "
                  "retention_days=excluded.retention_days, updated=excluded.updated, "
                  "updated_by=excluded.updated_by", (t, days, time.time(), actor))
    events.audit(actor, "ENDPOINT_ACTIVITY_RETENTION", "%s %d -> %d hari" % (t, old, days))
    return settings(t)


# ── rate limit (per token, sliding minute; separate from the DLP ingest rate) ─
_RL_LOCK = threading.Lock()
_RL: dict[int, dict] = {}


def _limits() -> tuple[int, int]:
    def env(name, default):
        try:
            return max(1, int(os.environ.get(name, default)))
        except (TypeError, ValueError):
            return default
    return env("ACTIVITY_INGEST_RPM", 30), env("ACTIVITY_INGEST_EVENTS_PM", 6000)


def check_rate(token_id: int, n: int) -> None:
    rpm, epm = _limits()
    with _RL_LOCK:
        now = time.monotonic()
        st = _RL.setdefault(int(token_id), {"start": now, "req": 0, "ev": 0, "preq": 0, "pev": 0})
        age = now - st["start"]
        if age >= 60:
            old = age < 120
            st.update(preq=st["req"] if old else 0, pev=st["ev"] if old else 0, req=0, ev=0,
                      start=st["start"] + 60 if old else now)
            age = now - st["start"]
        left = 1 - age / 60
        wait = max(1, math.ceil(60 - age))
        if st["preq"] * left + st["req"] + 1 > rpm:
            raise RateLimited(wait, "rate limit request aktivitas: %d/menit" % rpm)
        if st["pev"] * left + st["ev"] + n > epm:
            raise RateLimited(wait, "rate limit event aktivitas: %d/menit" % epm)
        st["req"] += 1
        st["ev"] += n
        if len(_RL) > 20000:
            _RL.clear()


# ── cleaning ──────────────────────────────────────────────────────────────
def mask_text(raw) -> str:
    """E-mail -> a***@domain, a run of 8+ digits -> first 2 and last 2 digits."""
    s = _CTRL.sub(" ", str(raw or ""))
    s = _EMAIL.sub(lambda m: "%s***@%s" % (m.group(1), m.group(2)), s)

    def digits(m):
        d = re.sub(r"\D", "", m.group(0))
        return d[:2] + "*" * (len(d) - 4) + d[-2:]
    return _DIGITS.sub(digits, s)


def _text(ev: dict, key: str) -> str:
    v = ev.get(key)
    if v is None or isinstance(v, (dict, list)):
        return ""
    return mask_text(v).strip()[:_TEXT_FIELDS[key]]


def _int(v, lo=None, hi=None):
    if v is None or v == "" or isinstance(v, bool):
        return None
    try:
        n = int(float(v))
    except (TypeError, ValueError, OverflowError):
        return None
    if lo is not None and n < lo or hi is not None and n > hi:
        return None
    return n


def _extra(raw) -> str:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return ""
    if not isinstance(raw, dict):
        return ""
    out = {}
    for k, cap in _EXTRA_KEYS.items():
        v = raw.get(k)
        if v is None or isinstance(v, (dict, list)):
            continue
        if isinstance(v, bool) or isinstance(v, (int, float)):
            if isinstance(v, float) and not math.isfinite(v):
                continue
            out[k] = v
        elif cap:
            out[k] = mask_text(v)[:cap]
    return json.dumps(out, ensure_ascii=False, separators=(",", ":")) if out else ""


def clean_event(ev, now: float) -> dict:
    """One stored row from one agent event, or ValueError with a short reason."""
    if not isinstance(ev, dict):
        raise ValueError("event harus objek")
    eid = str(ev.get("event_id") or "").strip()
    if not _EVENT_ID.match(eid):
        raise ValueError("event_id wajib, 8-64 karakter A-Z a-z 0-9 _ . : -")
    etype = str(ev.get("event_type") or "").strip().lower()
    if not _TYPE.match(etype):
        raise ValueError("event_type tidak valid")
    try:
        ts = float(ev.get("ts"))
    except (TypeError, ValueError):
        raise ValueError("ts wajib (epoch detik)") from None
    if not math.isfinite(ts) or ts <= 946684800:  # before 2000: not an epoch in seconds
        raise ValueError("ts tidak valid")
    if ts > now + FUTURE_SKEW:
        raise ValueError("ts di masa depan")
    sev = str(ev.get("severity") or "info").strip().lower()
    sha = str(ev.get("sha256") or "").strip()
    row = {"event_id": eid, "event_type": etype, "ts": ts,
           "severity": sev if sev in SEVERITIES else "info",
           "sha256": sha.lower() if _SHA256.match(sha) else "",
           "pid": _int(ev.get("pid"), 0, 2 ** 32), "ppid": _int(ev.get("ppid"), 0, 2 ** 32),
           "size": _int(ev.get("size"), 0, 2 ** 62) or 0,
           "sensitive": 1 if ev.get("sensitive") in (True, 1, "1", "true") else 0,
           "host": dlp_token_bind.clean_host(ev.get("host"))}
    for key in _TEXT_FIELDS:
        row[key] = _text(ev, key)
    row["extra_json"] = _extra(ev.get("raw", ev.get("extra")))
    if etype.startswith("clipboard."):  # never the clipboard text, only counts
        row["sha256"] = ""  # CAKRA-71: an unsalted hash of a short copied value is the value
        row["detail"] = re.sub(r"[^A-Za-z0-9_=,;:. \-]", "", row["detail"])[:120] \
            if re.match(r"^(formats=|clipboard empty)", row["detail"]) else ""
    return row


_NULLABLE = {"session_id", "process_name", "process_path", "path", "old_path", "destination",
             "sha256", "source", "detail", "extra_json"}


# ── ingest ────────────────────────────────────────────────────────────────
_PURGE_LOCK = threading.Lock()
_LAST_PURGE = [0.0]


def ingest(evs, tok: dict, header_host: str = "", now: float | None = None) -> dict:
    """Store one batch sent with endpoint token `tok`. Raises IngestError (400),
    dlp_token_bind.HostMismatch / SharedRefused (403)."""
    now = time.time() if now is None else now
    if not isinstance(evs, list) or not evs:
        raise IngestError("events wajib berupa daftar dan tidak kosong")
    if len(evs) > MAX_BATCH:
        raise IngestError("maksimal %d event per kiriman" % MAX_BATCH)
    bound = dlp_token_bind.enforce(tok, header_host, [e for e in evs if isinstance(e, dict)])
    tenant = tenancy.normalize(tok.get("tenant_id") or "default")
    fallback = dlp_token_bind.clean_host(header_host)
    rows, rejected, seen = [], [], set()
    for i, ev in enumerate(evs):
        try:
            row = clean_event(ev, now)
        except ValueError as e:
            eid = ev.get("event_id") if isinstance(ev, dict) else None
            rejected.append({"index": i, "event_id": str(eid or "")[:64], "error": str(e)})
            continue
        if row["event_id"] in seen:
            continue
        seen.add(row["event_id"])
        row["host"] = bound or row["host"] or fallback
        rows.append(row)
    cols = ("tenant_id", "event_id", "ts", "received", "token_id", "host", "user",
            "session_id", "event_type", "pid", "ppid", "process_name", "process_path", "path",
            "old_path", "destination", "size", "sha256", "source", "severity", "sensitive",
            "detail", "extra_json")
    accepted = 0
    if rows:
        sql = "INSERT OR IGNORE INTO endpoint_activity(%s) VALUES(%s)" % (
            ",".join(cols), ",".join("?" * len(cols)))
        with events.db() as c:
            for r in rows:
                r.update(tenant_id=tenant, received=now, token_id=int(tok["id"]))
                accepted += c.execute(sql, [None if r[k] == "" and k in _NULLABLE else r[k]
                                            for k in cols]).rowcount
    return {"ok": True, "received": len(evs), "accepted": accepted,
            "duplicates": len(evs) - len(rejected) - accepted, "rejected": rejected,
            "host": bound or fallback}


def purge(now: float | None = None, force: bool = False) -> int:
    """Delete rows past each tenant's retention. Runs at most once per PURGE_EVERY
    unless forced; deletes in batches so the write lock is short."""
    now = time.time() if now is None else now
    if not _PURGE_LOCK.acquire(blocking=False):
        return 0
    try:
        if not force and time.monotonic() - _LAST_PURGE[0] < PURGE_EVERY:
            return 0
        _LAST_PURGE[0] = time.monotonic()
        with events.db() as c:
            custom = {r["tenant_id"]: int(r["retention_days"]) for r in
                      c.execute("SELECT tenant_id, retention_days FROM endpoint_activity_settings")}
            tenants = [r["tenant_id"] for r in
                       c.execute("SELECT DISTINCT tenant_id FROM endpoint_activity")]
        total = 0
        for t in tenants:
            cut = now - custom.get(t, DEFAULT_RETENTION_DAYS) * 86400
            while True:
                with events.db() as c:
                    n = c.execute("DELETE FROM endpoint_activity WHERE id IN (SELECT id FROM "
                                  "endpoint_activity WHERE tenant_id=? AND ts<? LIMIT ?)",
                                  (t, cut, PURGE_BATCH)).rowcount
                total += n
                if n < PURGE_BATCH:
                    break
        if total:
            events.audit("system", "ENDPOINT_ACTIVITY_PURGE", "%d event dihapus (retensi)" % total)
        return total
    finally:
        _PURGE_LOCK.release()


def sweep() -> int:
    """Ops scheduler job."""
    return purge()


# ── queries ───────────────────────────────────────────────────────────────
def _where(tenant: str | None, f: dict) -> tuple[str, list]:
    sql, args = [], []
    if tenant is not None:
        sql.append("tenant_id=?")
        args.append(tenancy.normalize(tenant))
    host = dlp_token_bind.clean_host(f.get("host"))
    if host:
        sql.append("host=? COLLATE NOCASE")
        args.append(host)
    user = str(f.get("user") or "").strip()[:128]
    if user:
        sql.append("user=?")
        args.append(user)
    etype = str(f.get("type") or "").strip().lower()[:64]
    if etype.endswith(".*") or (etype and "." not in etype):
        prefix = etype.rstrip("*").rstrip(".")
        sql.append("event_type>=? AND event_type<?")
        args += [prefix + ".", prefix + "/"]  # "/" sorts right after "."
    elif etype:
        sql.append("event_type=?")
        args.append(etype)
    for key, op in (("since", ">="), ("until", "<")):
        v = f.get(key)
        if v not in (None, ""):
            try:
                sql.append("ts%s?" % op)
                args.append(float(v))
            except (TypeError, ValueError):
                raise ValueError("%s harus epoch detik" % key) from None
    q = str(f.get("q") or "").strip()[:200]
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        sql.append("(path LIKE ? ESCAPE '\\' OR old_path LIKE ? ESCAPE '\\' OR "
                   "process_name LIKE ? ESCAPE '\\' OR process_path LIKE ? ESCAPE '\\' OR "
                   "destination LIKE ? ESCAPE '\\')")
        args += [like] * 5
    return (" WHERE " + " AND ".join(sql)) if sql else "", args


_COLS = ("id, tenant_id, event_id, ts, received, host, user, session_id, event_type, pid, ppid, "
         "process_name, process_path, path, old_path, destination, size, sha256, source, "
         "severity, sensitive, detail, extra_json")


def _row(r) -> dict:
    d = dict(r)
    try:
        d["extra"] = json.loads(d.pop("extra_json") or "{}")
    except ValueError:
        d["extra"] = {}
    return d


def search(tenant: str | None, f: dict, limit: int = 50, offset: int = 0) -> dict:
    limit = max(1, min(PAGE_MAX, int(limit or 50)))
    offset = max(0, min(OFFSET_MAX, int(offset or 0)))
    where, args = _where(tenant, f)
    with events.db() as c:
        rows = c.execute("SELECT %s FROM endpoint_activity%s ORDER BY ts DESC, id DESC "
                         "LIMIT ? OFFSET ?" % (_COLS, where), args + [limit + 1, offset]).fetchall()
    return {"ok": True, "events": [_row(r) for r in rows[:limit]], "limit": limit,
            "offset": offset, "has_more": len(rows) > limit}


def facets(tenant: str | None, now: float | None = None) -> dict:
    """Choices for the filters and a 24-hour count per kind."""
    now = time.time() if now is None else now
    where, args = _where(tenant, {})
    also = where + " AND " if where else " WHERE "
    with events.db() as c:
        def col(name, cap):
            return [r[0] for r in c.execute(
                "SELECT DISTINCT %s FROM endpoint_activity%s%s<>'' ORDER BY 1 LIMIT %d"
                % (name, also, name, cap), args)]
        hosts, users, types = col("host", 1000), col("user", 1000), col("event_type", 200)
        day = {r[0]: r[1] for r in c.execute(
            "SELECT substr(event_type,1,instr(event_type,'.')-1) k, COUNT(*) FROM endpoint_activity"
            "%sts>=? GROUP BY k" % also, args + [now - 86400])}
        last = c.execute("SELECT MAX(received) FROM endpoint_activity%s" % where, args).fetchone()[0]
    return {"ok": True, "hosts": hosts, "users": users, "types": types, "last_24h": day,
            "total_24h": sum(day.values()), "last_received": last}


def _csv_cell(v) -> str:
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def export_csv(tenant: str | None, f: dict) -> tuple[str, int]:
    """(CSV text, rows). At most EXPORT_MAX rows, newest first."""
    where, args = _where(tenant, f)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_COLUMNS)
    n = 0
    with events.db() as c:
        for r in c.execute("SELECT %s FROM endpoint_activity%s ORDER BY ts DESC, id DESC LIMIT ?"
                           % (_COLS, where), args + [EXPORT_MAX]):
            d = dict(r)
            d["time_utc"] = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(d["ts"]))
            w.writerow([_csv_cell(d.get(k)) for k in CSV_COLUMNS])
            n += 1
    return "﻿" + buf.getvalue(), n


def describe_filters(f: dict) -> str:
    parts = ["%s=%s" % (k, str(f.get(k))[:80]) for k in ("host", "user", "type", "since", "until", "q")
             if f.get(k) not in (None, "")]
    return " ".join(parts) or "tanpa filter"
