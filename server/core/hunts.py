"""Saved SIEM hunts: query tersimpan, jadwal, dan alert saat ambang terlampaui.

Query berjalan di atas siem_events (offline, deterministik). Setiap hasil yang
melewati ambang menjadi detection HUNT-ALERT-001 lewat jalur dedup/cooldown SIEM,
jadi satu hunt tidak membanjiri insiden.
"""
from __future__ import annotations

import threading
import time

from . import detect, events, siem

_MIN_SCHEDULE = 30
_MAX_SCHEDULE = 86400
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


def _row(r) -> dict:
    d = dict(r)
    d["enabled"] = bool(d.get("enabled"))
    return d


def list_saved() -> list[dict]:
    with events.db() as c:
        return [_row(r) for r in c.execute(
            "SELECT * FROM hunt_saved ORDER BY id DESC LIMIT 200").fetchall()]


def save(name: str, query: str = "", source: str = "", type_: str = "",
         schedule_sec: int = 300, threshold: int = 1,
         actor: str = "operator") -> dict:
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
            "enabled,last_count,created_by) VALUES(?,?,?,?,?,?,?,1,0,?)",
            (now, name[:120], str(query or "")[:500], str(source or "")[:120],
             str(type_ or "")[:32], schedule, limit, actor))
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
    rows = siem.search_events(q=hunt["query"], source=hunt["source"],
                              type_=hunt["type"], limit=1000)
    count = len(rows)
    now = time.time()
    with events.db() as c:
        c.execute("UPDATE hunt_saved SET last_run=?, last_count=? WHERE id=?",
                  (now, count, int(hunt_id)))
    alerted = False
    if count >= int(hunt["threshold"] or 1):
        det = detect._det(
            "HUNT-ALERT-001", hunt["name"],
            {"hunt_id": int(hunt_id), "name": hunt["name"], "query": hunt["query"],
             "source": hunt["source"], "type": hunt["type"], "count": count,
             "threshold": int(hunt["threshold"] or 1),
             "sample": [r.get("id") for r in rows[:10]]},
            ts=now, severity="medium", confidence=0.8)
        alerted = bool(siem.store_detection(det, source="hunting"))
    events.audit(actor, "HUNT_RUN", "#%d %s hasil=%d alert=%s" % (
        int(hunt_id), hunt["name"][:60], count, alerted))
    return {"ok": True, "id": int(hunt_id), "count": count,
            "threshold": int(hunt["threshold"] or 1), "alerted": alerted}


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
