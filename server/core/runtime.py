"""Runtime mode switch — playback vs live, persisted in SQLite.

`DEMO_MODE` remains the environment default for fresh installs; once an operator
switches mode in the console, the stored value wins across restarts.
"""
from __future__ import annotations

import os
import time

from . import events

MODES = ("playback", "live")
_KEY = "mode"
_cache: dict[str, str] = {}  # database path -> mode; one server process per database


def init_db() -> None:
    with events.db() as c:
        c.execute(
            "CREATE TABLE IF NOT EXISTS runtime_settings("
            "key TEXT PRIMARY KEY, value TEXT NOT NULL, updated REAL)")


def _env_default() -> str:
    raw = (os.environ.get("DEMO_MODE") or "playback").strip().lower()
    return raw if raw in MODES else "playback"


def mode() -> str:
    if events.DB_PATH not in _cache:
        init_db()
        with events.db() as c:
            row = c.execute("SELECT value FROM runtime_settings WHERE key=?", (_KEY,)).fetchone()
        _cache[events.DB_PATH] = str(row[0]) if row and str(row[0]) in MODES else _env_default()
    return _cache[events.DB_PATH]


def set_mode(value: str, actor: str = "panel") -> dict:
    value = (value or "").strip().lower()
    if value not in MODES:
        raise ValueError("mode harus 'playback' atau 'live'")
    init_db()
    now = time.time()
    with events.db() as c:
        c.execute(
            "INSERT INTO runtime_settings(key,value,updated) VALUES(?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated",
            (_KEY, value, now))
    _cache[events.DB_PATH] = value
    events.audit(actor, "MODE_CHANGED", f"mode={value} (env default={_env_default()})")
    return {"ok": True, "mode": value, "env_default": _env_default(), "updated": now}


def state() -> dict:
    return {"mode": mode(), "env_default": _env_default(), "available": list(MODES)}
