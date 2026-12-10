"""Saved SIEM hunts: query tersimpan, jadwal, dan alert saat ambang terlampaui.

Query berjalan di atas siem_events (offline, deterministik). Setiap hasil yang
melewati ambang menjadi detection HUNT-ALERT-001 lewat jalur dedup/cooldown SIEM,
jadi satu hunt tidak membanjiri insiden. Yang dihitung hanya event yang belum pernah
masuk alert hunt itu: kejadian lama tidak menembak lagi, kejadian baru tetap (L26).
"""
from __future__ import annotations

import threading
import time

from . import detect, events, siem, tenancy

_MIN_SCHEDULE = 30
_MAX_SCHEDULE = 86400
_WINDOW = 86400  # a hunt looks back this far, or two schedules when that is longer
_STOP = threading.Event()


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS hunt_saved(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, name TEXT, query TEXT, source TEXT, type TEXT,
              schedule_sec INTEGER DEFAULT 300, threshold INTEGER DEFAULT 1,
              enabled INTEGER DEFAULT 1, last_run REAL, last_count INTEGER DEFAULT 0,
              created_by TEXT);
            CREATE INDEX IF NOT EXISTS idx_hunt_due ON hunt_saved(enabled, last_run);
            """
        )
        tenancy.ensure_column(c, "hunt_saved")
        cols = {r["name"] for r in c.execute("PRAGMA table_info(hunt_saved)").fetchall()}
        if "alerted_id" not in cols:
            c.execute("ALTER TABLE hunt_saved ADD COLUMN alerted_id INTEGER DEFAULT 0")
            # These hunts already alerted on everything that is stored now.
            c.execute("UPDATE hunt_saved SET alerted_id=(SELECT COALESCE(MAX(id),0) "
                      "FROM siem_events) WHERE last_count>=threshold")


def _row(r) -> dict:
    d = dict(r)
    d["enabled"] = bool(d.get("enabled"))
    return d


def list_saved(tenant: str | None = None) -> list[dict]:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        return [_row(r) for r in c.execute(
            "SELECT * FROM hunt_saved WHERE 1=1%s ORDER BY id DESC LIMIT 200" % w, args).fetchall()]


def save(name: str, query: str = "", source: str = "", type_: str = "",
         schedule_sec: int = 300, threshold: int = 1,
         actor: str = "operator", tenant: str = "default") -> dict:
    name = str(name or "").strip()
    if not name:
        raise ValueError("nama hunt kosong")
    try:
        schedule = int(schedule_sec)
        limit = int(threshold)
    except (TypeError, ValueError):
        raise ValueError("jadwal/ambang harus angka")
    if not _MIN_SCHEDULE <= schedule <= _MAX_SCHEDULE:
        raise ValueError("jadwal harus %d..%d detik" % (_MIN_SCHEDULE, _MAX_SCHEDULE))
    if not 1 <= limit <= 100000:
        raise ValueError("ambang harus 1..100000")
    now = time.time()
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO hunt_saved(ts,name,query,source,type,schedule_sec,threshold,"
            "enabled,last_count,created_by,tenant_id) VALUES(?,?,?,?,?,?,?,1,0,?,?)",
            (now, name[:120], str(query or "")[:500], str(source or "")[:120],
             str(type_ or "")[:32], schedule, limit, actor, tenancy.normalize(tenant)))
        hid = int(cur.lastrowid)
    events.audit(actor, "HUNT_SAVE", "#%d %s every=%ss threshold=%s" % (hid, name[:80], schedule, limit))
    return {"ok": True, "id": hid}


def delete(hunt_id: int, actor: str = "operator") -> dict:
    with events.db() as c:
        c.execute("DELETE FROM hunt_saved WHERE id=?", (int(hunt_id),))
    events.audit(actor, "HUNT_DELETE", "#%d" % int(hunt_id))
    return {"ok": True}


def set_enabled(hunt_id: int, enabled: bool, actor: str = "operator") -> dict:
    with events.db() as c:
        cur = c.execute("UPDATE hunt_saved SET enabled=? WHERE id=?",
                        (1 if enabled else 0, int(hunt_id)))
        if cur.rowcount == 0:
            raise ValueError("hunt tidak ditemukan")
    events.audit(actor, "HUNT_TOGGLE", "#%d %s" % (int(hunt_id), bool(enabled)))
    return {"ok": True, "enabled": bool(enabled)}


def _get(hunt_id: int) -> dict | None:
    with events.db() as c:
        r = c.execute("SELECT * FROM hunt_saved WHERE id=?", (int(hunt_id),)).fetchone()
        return _row(r) if r else None


def run(hunt_id: int, actor: str = "operator") -> dict:
    hunt = _get(hunt_id)
    if not hunt:
        raise ValueError("hunt tidak ditemukan")
    now = time.time()
    threshold = int(hunt["threshold"] or 1)
    tenant = tenancy.normalize(hunt.get("tenant_id"))
    match = {"q": hunt["query"], "source": hunt["source"], "type_": hunt["type"],
             "tenant": tenant,
             "since": now - max(_WINDOW, 2 * int(hunt["schedule_sec"] or 0))}
    found = siem.count_events(**match, after_id=int(hunt.get("alerted_id") or 0))
    count = found["count"]
    with events.db() as c:
        c.execute("UPDATE hunt_saved SET last_run=?, last_count=? WHERE id=?",
                  (now, count, int(hunt_id)))
    alerted = False
    if found["fresh"] >= threshold:
        rows = siem.search_events(limit=10, **match)
        det = detect._det(
            "HUNT-ALERT-001", hunt["name"],
            {"hunt_id": int(hunt_id), "name": hunt["name"], "query": hunt["query"],
             "source": hunt["source"], "type": hunt["type"], "count": count,
             "new": found["fresh"], "threshold": threshold,
             "sample": [r.get("id") for r in rows]},
            ts=now, severity="medium", confidence=0.8)
        alerted = bool(siem.store_detection(det, source="hunting", tenant=tenant))
        if alerted:  # during the cooldown the new events stay counted for the next alert
            with events.db() as c:
                c.execute("UPDATE hunt_saved SET alerted_id=? WHERE id=?",
                          (found["max_id"], int(hunt_id)))
    if alerted or actor != "scheduler":  # L28: no row for a scheduled run without result
        events.audit(actor, "HUNT_RUN", "#%d %s hasil=%d alert=%s" % (
            int(hunt_id), hunt["name"][:60], count, alerted))
    return {"ok": True, "id": int(hunt_id), "count": count,
            "threshold": threshold, "alerted": alerted}


def due(now: float | None = None) -> list[dict]:
    now = time.time() if now is None else float(now)
    out = []
    with events.db() as c:
        for r in c.execute("SELECT * FROM hunt_saved WHERE enabled=1").fetchall():
            d = _row(r)
            last = float(d.get("last_run") or 0)
            if last <= 0 or now - last >= int(d.get("schedule_sec") or 300):
                out.append(d)
    return out


def scheduler_tick(actor: str = "scheduler") -> list[dict]:
    out = []
    for hunt in due():
        try:
            out.append(run(hunt["id"], actor))
        except Exception as exc:
            events.audit("scheduler", "HUNT_ERROR", "#%s %s" % (hunt.get("id"), exc))
    return out


def start_scheduler(interval: int = 30) -> threading.Thread:
    def loop() -> None:
        while not _STOP.wait(interval):
            try:
                scheduler_tick()
            except Exception as exc:
                events.audit("scheduler", "HUNT_LOOP_ERROR", str(exc)[:240])

    thread = threading.Thread(target=loop, daemon=True, name="hunt-scheduler")
    thread.start()
    return thread
