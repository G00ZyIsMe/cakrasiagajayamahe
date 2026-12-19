#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Endpoint visibility collectors for Cakra DLP.

Collects local endpoint activity independently from the content-inspection
pipeline: file create/modify/delete/rename, removable-volume connect/disconnect,
clipboard changes, process start/stop, and Windows security/user events.

The module is Windows-first but degrades cleanly on Linux/macOS for tests.
It never stores clipboard text, only a digest and metadata. All events are
written to a local SQLite database (WAL). Since 2.8.0 (CAKRA-64) the
ActivityShipper thread (activity_shipper.py) sends them to the panel's
/api/dlp/activity/ingest when visibility.ship_to_server is true (default) and
panel_url + dlp_token are set.
"""

from __future__ import annotations

import ctypes
import getpass
import hashlib
import json
import os
import platform
import re
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    HAS_WATCHDOG = True
except ImportError:
    HAS_WATCHDOG = False
    Observer = None
    FileSystemEventHandler = object

CURRENT_OS = platform.system().lower()
IS_WINDOWS = CURRENT_OS == "windows"

try:
    if IS_WINDOWS:
        import win32clipboard as win32clipboard
        import win32process
        HAS_WIN32_CLIP = True
    else:
        HAS_WIN32_CLIP = False
except ImportError:
    win32clipboard = None
    win32process = None
    HAS_WIN32_CLIP = False

try:
    import pyperclip
    HAS_PYPERCLIP = True
except ImportError:
    HAS_PYPERCLIP = False

EVENT_TYPES = (
    "file.create", "file.modify", "file.delete", "file.rename",
    "usb.connect", "usb.disconnect",
    "clipboard.change", "clipboard.clear",
    "process.start", "process.stop",
    "user.logon", "user.logoff", "user.lock", "user.unlock",
    "user.network_logon", "user.remote_logon", "user.logon_failed",
    "user.privilege", "user.explicit_credential",
    "user.activity", "user.idle", "user.active",
    "security.process_create", "security.process_exit",
)

DEFAULT_EXCLUDES = (
    r"\\node_modules\\", r"\\\.git\\", r"\\AppData\\Local\\Packages\\",
    r"\\Windows\\", r"\\Program Files\\", r"\\\$Recycle\.Bin\\",
    r"\\System Volume Information\\",
)

SYSTEM_PROCESSES = {
    "system", "idle", "registry", "memcompression", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "svchost.exe",
    "fontdrvhost.exe", "dwm.exe", "wudfhost.exe",
}



# CAKRA-71: command lines often carry secrets (net use /user:x pass, mysql -pX,
# Authorization headers, ?token= in URLs). They go to visibility.db and the panel,
# so mask the values before storing. Product question: send cmdline at all?
_CMD_SECRET_PATTERNS = [
    (re.compile(r"(?i)(/user:\S+\s+)(?![/-])\S+"), r"\1***"),
    (re.compile(r"(?i)(\b(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{6,}"), r"\1***"),
    (re.compile(r"(?i)((?:--?|/)(?:p|pw|pwd|pass|passwd|password|token|secret|key|apikey|api-key|"
                r"client-secret|auth)(?:[=:]|\s+))(?![-/])(\S+)"), r"\1***"),
    (re.compile(r"(?i)(\s-p)(?=\S)(\S+)"), r"\1***"),
    (re.compile(r"(?i)\b((?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key|"
                r"auth|sig|signature|key)\s*[=:]\s*)[^\s&\"']+"), r"\1***"),
    (re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s:/@]+:)[^\s@/]+@"), r"\1***@"),
    (re.compile(r"(https?://[^\s?#]+)\?[^\s\"']*"), r"\1?***"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), "***"),
]


def redact_cmdline(text: str) -> str:
    out = str(text or "")
    for pat, repl in _CMD_SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out

def _now() -> float:
    return time.time()


def _stamp(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")


def _safe_sha256(path: str, max_mb: float = 64.0) -> str:
    try:
        if not path or not os.path.isfile(path):
            return ""
        if max_mb and os.path.getsize(path) > max_mb * 1024 * 1024:
            return ""
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def _safe_size(path: str) -> int:
    try:
        return int(os.path.getsize(path))
    except OSError:
        return 0


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(str(path or "")))


def _resolve(value: str, base: str = "") -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    raw = os.path.expandvars(os.path.expanduser(raw))
    if not os.path.isabs(raw):
        raw = os.path.join(base, raw) if base else os.path.abspath(raw)
    return os.path.abspath(raw)


def _jsonish(value: Any, limit: int = 2000) -> str:
    try:
        text = json.dumps(value, ensure_ascii=False, default=str)
    except Exception:
        text = str(value)
    return text[:limit]


class VisibilityConfig:
    """Resolved visibility settings from dlp_config.json."""

    def __init__(self, config: dict, config_path: str = "dlp_config.json"):
        self.raw = dict(config or {})
        self.config_path = os.path.abspath(config_path)
        self.base_dir = os.path.dirname(self.config_path)
        section = self.raw.get("visibility") or {}
        if not isinstance(section, dict):
            section = {}
        self.section = section

        state_dir = self.raw.get("agent_state_dir") or "state"
        self.state_dir = _resolve(state_dir, self.base_dir)
        self.enabled = bool(section.get("enabled", True))
        self.db_path = _resolve(section.get("db_path") or "visibility.db", self.state_dir)

        paths = section.get("watch_paths")
        if not paths:
            paths = self.raw.get("watch_paths") or self.raw.get("scan_paths") or []
        if not paths:
            home = os.path.expanduser("~")
            paths = [p for p in (
                os.path.join(home, "Documents"),
                os.path.join(home, "Desktop"),
                os.path.join(home, "Downloads"),
            ) if os.path.isdir(p)]
        self.watch_paths = []
        for p in paths:
            q = _resolve(p, self.base_dir)
            if q and q not in self.watch_paths:
                self.watch_paths.append(q)

        excludes = section.get("excluded_path_patterns")
        if excludes is None:
            excludes = self.raw.get("excluded_path_patterns") or []
        self.excluded_patterns = list(DEFAULT_EXCLUDES) + [str(x) for x in excludes if x]

        self.collectors = [str(x) for x in (section.get("collectors") or
                                            ["file", "usb", "clipboard", "process", "user", "activity"])]
        self.file_debounce = float(section.get("file_debounce_seconds", 1.5))
        self.file_scan_interval = float(section.get("file_scan_interval_seconds", 120))
        self.file_hash_max_mb = float(section.get("file_hash_max_mb", 64))
        self.max_files_per_scan = int(section.get("max_files_per_scan", 5000))
        self.max_depth = int(section.get("max_depth", 8))
        self.usb_poll_seconds = float(section.get("usb_poll_seconds", 2))
        self.clipboard_poll_ms = int(section.get("clipboard_poll_ms", 250))
        self.process_poll_seconds = float(section.get("process_poll_seconds", 1))
        self.process_hash_max_mb = float(section.get("process_hash_max_mb", 64))
        self.process_exclude = [str(x).lower() for x in
                                (section.get("process_exclude") or sorted(SYSTEM_PROCESSES))]
        self.process_include = [str(x).lower() for x in (section.get("process_include") or [])]
        self.user_event_poll_seconds = float(section.get("user_event_poll_seconds", 5))
        self.user_lookback_minutes = int(section.get("user_lookback_minutes", 15))
        self.user_enable_audit_policy = bool(section.get("user_enable_audit_policy", True))
        self.user_activity_poll_seconds = float(section.get("user_activity_poll_seconds", 2))
        self.user_idle_seconds = int(section.get("user_idle_seconds", 60))
        self.user_capture_titles = bool(section.get("user_capture_titles", True))
        self.retention_days = int(section.get("retention_days", 30))
        self.max_events = int(section.get("max_events", 500000))
        self.health_interval = float(section.get("health_interval_seconds", 30))
        # CAKRA-64: default on; only runs with panel_url + dlp_token
        self.ship_to_server = bool(section.get("ship_to_server", True))


class VisibilityStore:
    """Small, thread-safe SQLite event store with retention and health state."""

    def __init__(self, db_path: str, retention_days: int = 30,
                 max_events: int = 500000, log: Optional[Callable] = None):
        self.db_path = db_path
        self.retention_days = max(1, int(retention_days))
        self.max_events = max(1000, int(max_events))
        self.log = log or (lambda *a: None)
        self.host = socket.gethostname()
        try:
            self.user = getpass.getuser()
        except Exception:
            self.user = os.environ.get("USERNAME") or os.environ.get("USER") or "unknown"
        self.session_id = ""
        if IS_WINDOWS:
            try:
                value = ctypes.c_ulong()
                if ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(value)):
                    self.session_id = str(value.value)
            except Exception:
                self.session_id = ""
        if db_path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(db_path)) or ".", exist_ok=True)
        self._lock = threading.RLock()
        self._writes = 0
        self.conn = sqlite3.connect(db_path, timeout=15, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.execute("PRAGMA busy_timeout=5000")
            self.conn.execute("PRAGMA wal_autocheckpoint=1000")
            self.conn.execute("PRAGMA journal_size_limit=67108864")
            self.conn.executescript("""
                CREATE TABLE IF NOT EXISTS visibility_events(
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  event_id TEXT UNIQUE NOT NULL,
                  ts REAL NOT NULL,
                  event_type TEXT NOT NULL,
                  host TEXT,
                  user TEXT,
                  session_id TEXT,
                  pid INTEGER,
                  ppid INTEGER,
                  process_name TEXT,
                  process_path TEXT,
                  path TEXT,
                  old_path TEXT,
                  destination TEXT,
                  size INTEGER DEFAULT 0,
                  sha256 TEXT,
                  source TEXT,
                  severity TEXT DEFAULT 'info',
                  sensitive INTEGER DEFAULT 0,
                  detail TEXT,
                  raw_json TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_vis_ts ON visibility_events(ts);
                CREATE INDEX IF NOT EXISTS idx_vis_type_ts ON visibility_events(event_type, ts);
                CREATE INDEX IF NOT EXISTS idx_vis_path ON visibility_events(path);
                CREATE INDEX IF NOT EXISTS idx_vis_pid ON visibility_events(pid);
                CREATE TABLE IF NOT EXISTS visibility_state(
                  key TEXT PRIMARY KEY, value TEXT, updated REAL
                );
                CREATE TABLE IF NOT EXISTS visibility_file_state(
                  path TEXT PRIMARY KEY, size INTEGER, mtime_ns INTEGER,
                  sha256 TEXT, source TEXT, destination TEXT, updated REAL
                );
                CREATE TABLE IF NOT EXISTS visibility_health(
                  collector TEXT PRIMARY KEY, state TEXT, last_event REAL,
                  last_error TEXT, events INTEGER DEFAULT 0, updated REAL
                );
            """)
            # CAKRA-71: 2.8.0 stored sha256 of the clipboard text; wipe it.
            self.conn.execute("UPDATE visibility_events SET sha256=NULL "
                              "WHERE event_type LIKE 'clipboard.%' AND sha256 IS NOT NULL")
            self.conn.commit()

    def emit(self, event_type: str, ts: Optional[float] = None,
             event_id: Optional[str] = None, **fields: Any) -> Optional[str]:
        ts = float(ts or _now())
        eid = event_id or uuid.uuid4().hex
        detail = str(fields.get("detail") or "")[:1200]
        raw = fields.get("raw")
        raw_json = _jsonish(raw if raw is not None else {}, 4000)
        values = (
            eid, ts, str(event_type)[:64], str(fields.get("host") or self.host)[:128],
            str(fields.get("user") or self.user)[:256],
            str(fields.get("session_id") or self.session_id)[:64] or None,
            self._int_or_none(fields.get("pid")),
            self._int_or_none(fields.get("ppid")),
            str(fields.get("process_name") or "")[:256] or None,
            str(fields.get("process_path") or "")[:1024] or None,
            str(fields.get("path") or "")[:1024] or None,
            str(fields.get("old_path") or "")[:1024] or None,
            str(fields.get("destination") or "")[:1024] or None,
            int(fields.get("size") or 0),
            str(fields.get("sha256") or "")[:64] or None,
            str(fields.get("source") or "")[:64] or None,
            str(fields.get("severity") or "info")[:16],
            1 if fields.get("sensitive") else 0,
            detail or None, raw_json,
        )
        with self._lock:
            try:
                self.conn.execute(
                    "INSERT OR IGNORE INTO visibility_events("
                    "event_id,ts,event_type,host,user,session_id,pid,ppid,"
                    "process_name,process_path,path,old_path,destination,size,"
                    "sha256,source,severity,sensitive,detail,raw_json) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", values)
                self.conn.commit()
                self._writes += 1
                if self._writes % 250 == 0:
                    self._prune_locked()
                if self._writes % 1000 == 0:
                    try:
                        self.conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                    except Exception:
                        pass
                return eid
            except Exception as exc:
                self.log("[visibility] emit gagal: %s" % exc)
                return None

    @staticmethod
    def _int_or_none(value: Any) -> Optional[int]:
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    def _prune_locked(self) -> None:
        cutoff = _now() - self.retention_days * 86400
        self.conn.execute("DELETE FROM visibility_events WHERE ts < ?", (cutoff,))
        row = self.conn.execute("SELECT COUNT(*) AS n FROM visibility_events").fetchone()
        count = int(row["n"] if row else 0)
        if count > self.max_events:
            # CAKRA-71: delete rows the panel already has first (id <= ship cursor). A
            # flood of small events must not silently push out unshipped evidence;
            # if unshipped rows must go, a visibility.overflow event records it.
            excess = count - self.max_events
            try:
                cur_row = self.conn.execute(
                    "SELECT value FROM visibility_state WHERE key='activity_ship_cursor'").fetchone()
                cursor = int(cur_row["value"]) if cur_row else 0
            except Exception:
                cursor = 0
            gone = self.conn.execute(
                "DELETE FROM visibility_events WHERE id IN (SELECT id FROM visibility_events "
                "WHERE id <= ? ORDER BY id ASC LIMIT ?)", (cursor, excess)).rowcount or 0
            excess -= max(0, gone)
            if excess > 0:
                rng = self.conn.execute(
                    "SELECT MIN(id) AS lo, MAX(id) AS hi FROM (SELECT id FROM visibility_events "
                    "WHERE id > ? ORDER BY id ASC LIMIT ?)", (cursor, excess)).fetchone()
                self.conn.execute(
                    "DELETE FROM visibility_events WHERE id IN (SELECT id FROM visibility_events "
                    "WHERE id > ? ORDER BY id ASC LIMIT ?)", (cursor, excess))
                self.conn.execute(
                    "INSERT INTO visibility_events(event_id,ts,event_type,host,severity,"
                    "detail,raw_json) VALUES(?,?,?,?,?,?,?)",
                    (uuid.uuid4().hex, _now(), "visibility.overflow", self.host[:128], "high",
                     "unshipped events dropped=%d" % excess,
                     json.dumps({"dropped": excess, "first_id": rng["lo"] if rng else None,
                                 "last_id": rng["hi"] if rng else None})))
                self.log("[visibility] PENUH: %d event belum terkirim dibuang" % excess)
        self.conn.commit()

    def prune(self) -> None:
        with self._lock:
            self._prune_locked()

    def health(self, collector: str, state: str = "ok", error: str = "",
               events: int = 0, last_event: Optional[float] = None) -> None:
        now = _now()
        with self._lock:
            try:
                self.conn.execute(
                    "INSERT INTO visibility_health(collector,state,last_event,last_error,events,updated) "
                    "VALUES(?,?,?,?,?,?) ON CONFLICT(collector) DO UPDATE SET "
                    "state=excluded.state, last_event=COALESCE(excluded.last_event,visibility_health.last_event), "
                    "last_error=excluded.last_error, events=visibility_health.events+excluded.events, "
                    "updated=excluded.updated",
                    (str(collector)[:64], str(state)[:32], last_event or (now if events else None),
                     str(error or "")[:600], int(events), now))
                self.conn.commit()
            except Exception as exc:
                self.log("[visibility] health gagal: %s" % exc)

    def health_all(self) -> List[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM visibility_health ORDER BY collector").fetchall()
        return [dict(r) for r in rows]

    def set_state(self, key: str, value: Any) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO visibility_state(key,value,updated) VALUES(?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated",
                (str(key)[:128], str(value), _now()))
            self.conn.commit()

    def get_state(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self.conn.execute(
                "SELECT value FROM visibility_state WHERE key=?", (str(key)[:128],)).fetchone()
        return str(row["value"]) if row else default

    def get_file_states(self, prefix: str = "") -> Dict[str, dict]:
        with self._lock:
            if prefix:
                p = _norm(prefix).rstrip(os.sep) + os.sep
                rows = self.conn.execute(
                    "SELECT * FROM visibility_file_state WHERE path LIKE ?",
                    (p + "%",)).fetchall()
            else:
                rows = self.conn.execute("SELECT * FROM visibility_file_state").fetchall()
        return {str(r["path"]): dict(r) for r in rows}

    def upsert_file_states(self, states: Iterable[dict]) -> None:
        rows = []
        now = _now()
        for s in states:
            path = str(s.get("path") or "")
            if not path:
                continue
            rows.append((path, int(s.get("size") or 0), int(s.get("mtime_ns") or 0),
                         str(s.get("sha256") or ""), str(s.get("source") or ""),
                         str(s.get("destination") or ""), now))
        if not rows:
            return
        with self._lock:
            self.conn.executemany(
                "INSERT INTO visibility_file_state(path,size,mtime_ns,sha256,source,destination,updated) "
                "VALUES(?,?,?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET "
                "size=excluded.size, mtime_ns=excluded.mtime_ns, sha256=excluded.sha256, "
                "source=excluded.source, destination=excluded.destination, updated=excluded.updated",
                rows)
            self.conn.commit()

    def delete_file_state(self, path: str) -> None:
        with self._lock:
            self.conn.execute("DELETE FROM visibility_file_state WHERE path=?", (str(path),))
            self.conn.commit()

    def query(self, event_type: str = "", since: float = 0, limit: int = 200,
              user: str = "", path_like: str = "") -> List[dict]:
        limit = max(1, min(int(limit), 2000))
        clauses, args = [], []
        if event_type:
            clauses.append("event_type=?")
            args.append(str(event_type))
        if since:
            clauses.append("ts>=?")
            args.append(float(since))
        if user:
            clauses.append("user=?")
            args.append(str(user))
        if path_like:
            clauses.append("path LIKE ?")
            args.append("%" + str(path_like) + "%")
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM visibility_events" + where +
                " ORDER BY id DESC LIMIT ?", (*args, limit)).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            ts = float(item.get("ts") or 0)
            item["ts_iso"] = _stamp(ts)
            try:
                item["ts_local"] = datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")
            except Exception:
                item["ts_local"] = item["ts_iso"]
            out.append(item)
        return out

    def summary(self, hours: int = 24) -> dict:
        since = _now() - max(1, int(hours)) * 3600
        with self._lock:
            total = self.conn.execute("SELECT COUNT(*) AS n FROM visibility_events").fetchone()["n"]
            by_type = [dict(r) for r in self.conn.execute(
                "SELECT event_type, COUNT(*) AS n FROM visibility_events "
                "WHERE ts>=? GROUP BY event_type ORDER BY n DESC", (since,)).fetchall()]
            by_user = [dict(r) for r in self.conn.execute(
                "SELECT user, COUNT(*) AS n FROM visibility_events "
                "WHERE ts>=? GROUP BY user ORDER BY n DESC LIMIT 10", (since,)).fetchall()]
            latest = [dict(r) for r in self.conn.execute(
                "SELECT id,ts,event_type,user,path,process_name,source,severity,detail "
                "FROM visibility_events ORDER BY id DESC LIMIT 10").fetchall()]
        size = 0
        for suffix in ("", "-wal", "-shm"):
            try:
                size += os.path.getsize(self.db_path + suffix)
            except OSError:
                pass
        return {
            "db": self.db_path,
            "db_bytes": size,
            "total_events": int(total or 0),
            "window_hours": int(hours),
            "by_type": by_type,
            "by_user": by_user,
            "latest": latest,
            "health": self.health_all(),
        }

    def close(self) -> None:
        with self._lock:
            try:
                self.conn.execute("PRAGMA optimize")
                self.conn.commit()
                self.conn.close()
            except Exception:
                pass


class _BaseCollector:
    name = "base"

    def __init__(self, store: VisibilityStore, stop_event: threading.Event,
                 log: Optional[Callable] = None):
        self.store = store
        self._stop = stop_event
        self.log = log or (lambda *a: None)
        self._thread: Optional[threading.Thread] = None
        self._finished = threading.Event()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._finished.clear()
        self._thread = threading.Thread(target=self._run_safe, name="visibility-" + self.name,
                                        daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=6)
        self.store.health(self.name, "stopped")

    def _sleep(self, seconds: float) -> None:
        self._stop.wait(max(0.05, float(seconds)))

    def _run_safe(self) -> None:
        self.store.health(self.name, "starting")
        try:
            self._run()
        except Exception as exc:
            self.store.health(self.name, "error", str(exc))
            self.log("[%s] error: %s\n%s" % (self.name, exc, traceback.format_exc()))
        else:
            self._finished.set()

    def _run(self) -> None:
        raise NotImplementedError


class FileActivityCollector(_BaseCollector):
    name = "file"

    def __init__(self, store: VisibilityStore, roots: Iterable[str],
                 stop_event: threading.Event, *, source: str = "watch",
                 destination: str = "local", excluded_patterns: Iterable[str] = (),
                 debounce: float = 1.5, scan_interval: float = 120,
                 hash_max_mb: float = 64, max_files: int = 5000, max_depth: int = 8,
                 use_watchdog: bool = True, log: Optional[Callable] = None):
        super().__init__(store, stop_event, log)
        self._roots: Dict[str, dict] = {}
        self._root_lock = threading.RLock()
        self._excludes = []
        for pattern in excluded_patterns:
            try:
                self._excludes.append(re.compile(str(pattern), re.IGNORECASE))
            except re.error:
                continue
        self._debounce = max(0.2, float(debounce))
        self._scan_interval = max(10.0, float(scan_interval))
        self._hash_max_mb = float(hash_max_mb)
        self._max_files = max(100, int(max_files))
        self._max_depth = max(1, int(max_depth))
        self._use_watchdog = bool(use_watchdog and HAS_WATCHDOG)
        self._observer = None
        self._watches: Dict[str, Any] = {}
        self._pending: Dict[str, dict] = {}
        self._recent: Dict[str, float] = {}
        self._lock = threading.RLock()
        self._last_scan = 0.0
        self._started = False
        for root in roots:
            self.add_root(root, source=source, destination=destination, baseline=False)

    def add_root(self, path: str, source: str = "watch", destination: str = "local",
                 baseline: bool = True) -> None:
        root = _norm(path)
        if not root or not os.path.isdir(root):
            return
        with self._root_lock:
            self._roots[root] = {"source": source, "destination": destination}
            if self._started:
                self._schedule_watch(root)
                if baseline:
                    self._baseline_root(root, emit_changes=False)

    def remove_root(self, path: str) -> None:
        root = _norm(path)
        with self._root_lock:
            self._roots.pop(root, None)
            watch = self._watches.pop(root, None)
            if watch is not None and self._observer:
                try:
                    self._observer.unschedule(watch)
                except Exception:
                    pass

    def _root_info(self, path: str) -> Optional[dict]:
        p = _norm(path)
        with self._root_lock:
            best = ""
            info = None
            for root, meta in self._roots.items():
                prefix = root if root.endswith(os.sep) else root + os.sep
                if p == root or p.startswith(prefix):
                    if len(root) > len(best):
                        best, info = root, meta
        return info

    def _excluded(self, path: str) -> bool:
        name = os.path.basename(path).lower()
        if name.startswith("~$") or name.endswith((".tmp", ".temp", ".part", ".crdownload",
                                                    ".swp", ".lock", ".~lock")):
            return True
        return any(rx.search(path) for rx in self._excludes)

    def _snapshot_root(self, root: str) -> Dict[str, dict]:
        out: Dict[str, dict] = {}
        root = _norm(root)
        if not os.path.isdir(root):
            return out
        stack = [(root, 0)]
        while stack and len(out) < self._max_files:
            current, depth = stack.pop()
            if depth > self._max_depth:
                continue
            try:
                with os.scandir(current) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                if not self._excluded(entry.path):
                                    stack.append((entry.path, depth + 1))
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            path = _norm(entry.path)
                            if self._excluded(path):
                                continue
                            st = entry.stat(follow_symlinks=False)
                            out[path] = {"path": path, "size": int(st.st_size),
                                         "mtime_ns": int(st.st_mtime_ns)}
                        except OSError:
                            continue
            except OSError:
                continue
        return out

    def _baseline_root(self, root: str, emit_changes: bool = True) -> None:
        info = self._root_info(root)
        if not info:
            return
        snap = self._snapshot_root(root)
        old = self.store.get_file_states(root)
        if emit_changes and old:
            for path in snap.keys() - old.keys():
                self._emit_file("file.create", path, info, emit_state=False)
            for path in old.keys() - snap.keys():
                self._emit_file("file.delete", path, info, state=old[path])
            for path in snap.keys() & old.keys():
                if (int(snap[path]["size"]) != int(old[path].get("size") or 0) or
                        int(snap[path]["mtime_ns"]) != int(old[path].get("mtime_ns") or 0)):
                    self._emit_file("file.modify", path, info, emit_state=False)
        rows = []
        for path, st in snap.items():
            rows.append({**st, "source": info["source"],
                         "destination": info["destination"], "sha256": ""})
        self.store.upsert_file_states(rows)
        stale = [p for p in old if p not in snap]
        for path in stale[:2000]:
            self.store.delete_file_state(path)

    def _emit_file(self, event_type: str, path: str, info: dict,
                   old_path: str = "", state: Optional[dict] = None,
                   emit_state: bool = True) -> None:
        path = _norm(path)
        if not path:
            return
        st = state
        if st is None:
            try:
                st = os.stat(path)
            except OSError:
                st = None
        size = int(getattr(st, "st_size", 0)) if st is not None else int((state or {}).get("size") or 0)
        mtime_ns = int(getattr(st, "st_mtime_ns", 0)) if st is not None else 0
        sha = ""
        if event_type != "file.delete" and os.path.isfile(path):
            sha = _safe_sha256(path, self._hash_max_mb)
        key = "%s|%s|%s|%s|%s" % (event_type, path, size, mtime_ns, sha)
        now = _now()
        with self._lock:
            if now - self._recent.get(key, 0) < 8:
                return
            self._recent[key] = now
            if len(self._recent) > 4000:
                cutoff = now - 60
                self._recent = {k: v for k, v in self._recent.items() if v >= cutoff}
        detail = "source=%s" % info.get("source", "watch")
        eid = self.store.emit(
            event_type, path=path, old_path=old_path or None, size=size, sha256=sha,
            source=info.get("source", "watch"), destination=info.get("destination", "local"),
            detail=detail, raw={"mtime_ns": mtime_ns, "origin": "watchdog" if self._use_watchdog else "poll"})
        if eid:
            self.store.health(self.name, "ok", events=1, last_event=now)
        if emit_state:
            if event_type == "file.delete":
                self.store.delete_file_state(path)
            elif event_type in ("file.create", "file.modify", "file.rename"):
                if old_path:
                    self.store.delete_file_state(old_path)
                self.store.upsert_file_states([{
                    "path": path, "size": size, "mtime_ns": mtime_ns, "sha256": sha,
                    "source": info.get("source", "watch"),
                    "destination": info.get("destination", "local")}])

    def _queue(self, action: str, path: str, immediate: bool = False,
               old_path: str = "") -> None:
        path = _norm(path)
        if not path or self._excluded(path):
            return
        info = self._root_info(path)
        if not info:
            return
        now = _now()
        with self._lock:
            cur = self._pending.get(path)
            if immediate:
                self._pending.pop(path, None)
                self._emit_file(action, path, info, old_path=old_path,
                                emit_state=True)
                return
            if cur and cur.get("action") == "file.create" and action == "file.modify":
                cur["due"] = now + self._debounce
                return
            self._pending[path] = {"action": action, "due": now + self._debounce, "info": info}

    def _flush_pending(self) -> None:
        now = _now()
        ready = []
        with self._lock:
            for path, item in list(self._pending.items()):
                if item["due"] <= now:
                    ready.append((path, item))
                    self._pending.pop(path, None)
        for path, item in ready:
            info = self._root_info(path) or item.get("info") or {}
            if not info:
                continue
            if item["action"] in ("file.create", "file.modify"):
                if not os.path.isfile(path):
                    continue
                self._emit_file(item["action"], path, info, emit_state=True)
            else:
                self._emit_file(item["action"], path, info)

    def _schedule_watch(self, root: str) -> None:
        if not self._use_watchdog or self._observer is None or root in self._watches:
            return
        try:
            watch = self._observer.schedule(self._handler, root, recursive=True)
            self._watches[root] = watch
        except Exception as exc:
            self.log("[file] watch gagal %s: %s" % (root, exc))

    def _start_observer(self) -> None:
        if not self._use_watchdog:
            return
        try:
            handler = _make_handler(self)
            self._handler = handler
            self._observer = Observer()
            for root in list(self._roots.keys()):
                self._schedule_watch(root)
            self._observer.start()
        except Exception as exc:
            self.log("[file] watchdog gagal, fallback polling: %s" % exc)
            self._use_watchdog = False
            self._observer = None

    def _stop_observer(self) -> None:
        if self._observer is not None:
            try:
                self._observer.stop()
                self._observer.join(timeout=5)
            except Exception:
                pass
            self._observer = None
            self._watches.clear()

    def _reconcile(self) -> None:
        with self._root_lock:
            roots = list(self._roots.items())
        for root, _info in roots:
            if not os.path.isdir(root):
                continue
            snap = self._snapshot_root(root)
            old = self.store.get_file_states(root)
            info = self._root_info(root)
            if not info:
                continue
            for path in snap.keys() - old.keys():
                self._emit_file("file.create", path, info, emit_state=False)
            for path in old.keys() - snap.keys():
                self._emit_file("file.delete", path, info, state=old[path])
            for path in snap.keys() & old.keys():
                if (int(snap[path]["size"]) != int(old[path].get("size") or 0) or
                        int(snap[path]["mtime_ns"]) != int(old[path].get("mtime_ns") or 0)):
                    self._emit_file("file.modify", path, info, emit_state=False)
            self.store.upsert_file_states([{
                **st, "source": info["source"], "destination": info["destination"],
                "sha256": ""} for st in snap.values()])
            for path in (old.keys() - snap.keys()):
                self.store.delete_file_state(path)

    def _run(self) -> None:
        self._started = True
        self._baseline_root_all()
        self._start_observer()
        health_tick = 0.0
        while not self._stop.is_set():
            self._flush_pending()
            now = _now()
            if now - self._last_scan >= self._scan_interval:
                self._reconcile()
                self._last_scan = now
            if now - health_tick >= 30:
                self.store.health(self.name, "ok")
                health_tick = now
            self._sleep(0.4)
        self._stop_observer()
        self._started = False

    def _baseline_root_all(self) -> None:
        with self._root_lock:
            roots = list(self._roots.keys())
        for root in roots:
            self._baseline_root(root, emit_changes=True)


if HAS_WATCHDOG:
    class _WatchdogHandler(FileSystemEventHandler):
        def __init__(self, collector: FileActivityCollector):
            super().__init__()
            self.collector = collector

        def on_created(self, event):
            if not event.is_directory:
                self.collector._queue("file.create", event.src_path)

        def on_modified(self, event):
            if not event.is_directory:
                self.collector._queue("file.modify", event.src_path)

        def on_deleted(self, event):
            if not event.is_directory:
                self.collector._queue("file.delete", event.src_path, immediate=True)

        def on_moved(self, event):
            if not event.is_directory:
                self.collector._queue("file.rename", event.dest_path,
                                      immediate=True, old_path=event.src_path)
else:
    _WatchdogHandler = None


def _make_handler(collector: FileActivityCollector):
    if _WatchdogHandler is None:
        return None
    return _WatchdogHandler(collector)


class USBCollector(_BaseCollector):
    name = "usb"

    def __init__(self, store: VisibilityStore, stop_event: threading.Event, *,
                 file_collector: Optional[FileActivityCollector] = None,
                 poll_seconds: float = 2.0, log: Optional[Callable] = None):
        super().__init__(store, stop_event, log)
        self.file_collector = file_collector
        self.poll_seconds = max(0.5, float(poll_seconds))
        self._known: Dict[str, dict] = {}

    @staticmethod
    def list_removable() -> Dict[str, dict]:
        out: Dict[str, dict] = {}
        if IS_WINDOWS:
            try:
                k = ctypes.windll.kernel32
                mask = k.GetLogicalDrives()
                for i in range(26):
                    if not (mask & (1 << i)):
                        continue
                    drive = "%s:\\" % chr(65 + i)
                    drive_type = int(k.GetDriveTypeW(drive))
                    if drive_type == 2:
                        info = _windows_volume_info(drive)
                    elif drive_type == 3 and _windows_drive_is_usb(drive):
                        # USB SSDs/enclosures can enumerate as DRIVE_FIXED;
                        # the storage bus type is authoritative for hotplug.
                        info = _windows_volume_info(drive)
                        info["device_type"] = "usb"
                    else:
                        continue
                    out[_norm(drive)] = info
            except Exception:
                pass
            return out
        if sys.platform == "darwin":
            try:  # CAKRA-86: macOS memasang USB di /Volumes/<label>
                import cakra_platform
                for m in cakra_platform.mac_removable_volumes():
                    info = _posix_volume_info(m["mount"])
                    info["filesystem"] = m.get("fstype") or ""
                    info["device_type"] = "usb"
                    if m.get("model"):
                        info["model"] = m["model"]
                    out[_norm(m["mount"])] = info
            except Exception:
                pass
            return out
        if sys.platform.startswith("linux"):
            try:  # CAKRA-65: USB yang di-mount di luar /media juga terlihat
                import cakra_platform
                for m in cakra_platform.removable_mounts():
                    info = _posix_volume_info(m["mount"])
                    info["serial"] = m.get("serial") or ""
                    info["filesystem"] = m.get("fstype") or ""
                    info["device_type"] = "usb"
                    out[_norm(m["mount"])] = info
            except Exception:
                pass
        for base in ("/media", "/run/media"):
            if not os.path.isdir(base):
                continue
            try:
                for entry in os.scandir(base):
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    candidates = [entry.path]
                    try:
                        candidates += [os.path.join(entry.path, x) for x in os.listdir(entry.path)]
                    except OSError:
                        pass
                    for path in candidates:
                        if os.path.ismount(path) and path not in out:
                            out[_norm(path)] = _posix_volume_info(path)
            except OSError:
                continue
        return out

    def _emit(self, event_type: str, drive: str, info: dict) -> None:
        eid = self.store.emit(
            event_type, path=drive, destination=drive, source="usb",
            size=int(info.get("total") or 0), detail=str(info.get("label") or drive),
            raw=info)
        if eid:
            self.store.health(self.name, "ok", events=1)
        if event_type == "usb.connect" and self.file_collector:
            self.file_collector.add_root(drive, source="usb", destination=drive,
                                         baseline=True)
        if event_type == "usb.disconnect" and self.file_collector:
            self.file_collector.remove_root(drive)

    def _scan(self) -> None:
        current = self.list_removable()
        for drive, info in current.items():
            if drive not in self._known:
                self._emit("usb.connect", drive, info)
                self._known[drive] = info
            elif self._known[drive].get("serial") != info.get("serial"):
                self._known[drive] = info
        for drive in list(self._known.keys()):
            if drive not in current:
                self._emit("usb.disconnect", drive, self._known.pop(drive))

    def _run(self) -> None:
        self._scan()
        while not self._stop.is_set():
            self._scan()
            self.store.health(self.name, "ok")
            self._sleep(self.poll_seconds)


class ClipboardCollector(_BaseCollector):
    name = "clipboard"

    def __init__(self, store: VisibilityStore, stop_event: threading.Event, *,
                 poll_ms: int = 250, log: Optional[Callable] = None):
        super().__init__(store, stop_event, log)
        self.poll_seconds = max(0.1, int(poll_ms) / 1000.0)
        self._last_seq = None
        self._last_hash = ""
        self._had_content = False

    @staticmethod
    def _sequence() -> Optional[int]:
        if not IS_WINDOWS:
            return None
        try:
            return int(ctypes.windll.user32.GetClipboardSequenceNumber())
        except Exception:
            return None

    def _owner(self) -> tuple:
        if not HAS_WIN32_CLIP:
            return None, ""
        try:
            hwnd = win32clipboard.GetClipboardOwner()
            if not hwnd:
                return None, ""
            _tid, pid = win32process.GetWindowThreadProcessId(hwnd)
            name = ""
            if HAS_PSUTIL and pid:
                try:
                    name = psutil.Process(int(pid)).name()
                except Exception:
                    name = ""
            return int(pid) if pid else None, name
        except Exception:
            return None, ""

    def _read(self) -> tuple:
        if HAS_WIN32_CLIP:
            try:
                win32clipboard.OpenClipboard()
                try:
                    text = ""
                    files: List[str] = []
                    formats = []
                    image = False
                    if win32clipboard.IsClipboardFormatAvailable(win32clipboard.CF_UNICODETEXT):
                        value = win32clipboard.GetClipboardData(win32clipboard.CF_UNICODETEXT)
                        text = str(value or "")
                        formats.append("text")
                    if win32clipboard.IsClipboardFormatAvailable(win32clipboard.CF_HDROP):
                        value = win32clipboard.GetClipboardData(win32clipboard.CF_HDROP)
                        if isinstance(value, str):
                            files = [value]
                        else:
                            files = [str(x) for x in value if x]
                        formats.append("files")
                    if win32clipboard.IsClipboardFormatAvailable(win32clipboard.CF_DIB):
                        image = True
                        formats.append("image")
                    try:
                        html_fmt = win32clipboard.RegisterClipboardFormat("HTML Format")
                        if win32clipboard.IsClipboardFormatAvailable(html_fmt):
                            formats.append("html")
                    except Exception:
                        pass
                    return text, files, formats, image
                finally:
                    win32clipboard.CloseClipboard()
            except Exception:
                return None
        if HAS_PYPERCLIP:
            try:
                return str(pyperclip.paste() or ""), [], ["text"], False
            except Exception:
                return None
        return None

    def _emit_change(self, text: str, files: List[str], formats: List[str], image: bool) -> None:
        payload = text
        if files:
            payload += "\n" + "\n".join(files)
        if image:
            payload += "\n[image]"
        digest = hashlib.sha256(payload.encode("utf-8", "replace")).hexdigest() if payload else ""
        now = _now()
        if digest == self._last_hash:
            return
        pid, process_name = self._owner()
        if not payload:
            if self._had_content:
                eid = self.store.emit(
                    "clipboard.clear", path="clipboard://current", destination="clipboard",
                    source="clipboard", size=0, detail="clipboard empty",
                    raw={"formats": formats})
                if eid:
                    self.store.health(self.name, "ok", events=1)
            self._last_hash = digest
            self._had_content = False
            return
        eid = self.store.emit(
            "clipboard.change", path="clipboard://current", destination="clipboard",
            # CAKRA-71: no sha256 of the clipboard text in visibility.db or the panel:
            # a short value (NIK, PIN, password) is recoverable from an unsalted hash.
            # The hash stays in memory only, for change detection.
            source="clipboard", size=len(text), pid=pid,
            process_name=process_name, detail="formats=%s files=%d image=%s" % (
                ",".join(formats), len(files), int(image)),
            raw={"formats": formats, "files": len(files), "text_chars": len(text)})
        if eid:
            self.store.health(self.name, "ok", events=1, last_event=now)
        self._last_hash = digest
        self._had_content = True

    def _run(self) -> None:
        if not (HAS_WIN32_CLIP or HAS_PYPERCLIP):
            self.store.health(self.name, "unsupported", "clipboard library tidak tersedia")
            return
        if not IS_WINDOWS and not HAS_PYPERCLIP:
            self.store.health(self.name, "unsupported", "clipboard hanya Windows")
            return
        first = True
        while not self._stop.is_set():
            seq = self._sequence()
            if seq is not None and seq == self._last_seq:
                self._sleep(self.poll_seconds)
                continue
            data = self._read()
            if data is None:
                self.store.health(self.name, "error", "clipboard tidak bisa dibuka")
                self._sleep(self.poll_seconds)
                continue
            text, files, formats, image = data
            if first:
                payload = text + "\n".join(files)
                self._last_hash = hashlib.sha256(payload.encode("utf-8", "replace")).hexdigest() if payload else ""
                self._had_content = bool(payload)
                first = False
            else:
                self._emit_change(text, files, formats, image)
            self._last_seq = seq
            self.store.health(self.name, "ok")
            self._sleep(self.poll_seconds)


class ProcessCollector(_BaseCollector):
    name = "process"

    def __init__(self, store: VisibilityStore, stop_event: threading.Event, *,
                 poll_seconds: float = 1.0, hash_max_mb: float = 64,
                 exclude: Iterable[str] = (), include: Iterable[str] = (),
                 log: Optional[Callable] = None):
        super().__init__(store, stop_event, log)
        self.poll_seconds = max(0.5, float(poll_seconds))
        self.hash_max_mb = float(hash_max_mb)
        self.exclude = {str(x).lower() for x in exclude}
        self.include = {str(x).lower() for x in include}
        self._known: Dict[int, dict] = {}
        self._hash_cache: Dict[tuple, str] = {}

    def _is_filtered(self, name: str) -> bool:
        n = str(name or "").lower()
        if self.include:
            return n not in self.include
        return n in self.exclude

    def _record(self, proc) -> Optional[dict]:
        try:
            info = proc.info or {}
            name = str(info.get("name") or "")
            if not name or self._is_filtered(name):
                return None
            pid = int(info.get("pid") or proc.pid)
            exe = str(info.get("exe") or "")
            if not exe:
                try:
                    exe = str(proc.exe() or "")
                except Exception:
                    exe = ""
            cmdline = info.get("cmdline") or []
            if isinstance(cmdline, str):
                cmdline_text = cmdline
            else:
                cmdline_text = " ".join(str(x) for x in cmdline)
            rec = {
                "pid": pid, "ppid": int(info.get("ppid") or 0) or None,
                "process_name": name, "process_path": exe,
                "path": exe or name, "user": str(info.get("username") or ""),
                "cmdline": redact_cmdline(cmdline_text)[:800],
                "create_time": float(info.get("create_time") or 0),
                "sha256": "", "publisher": "",
                "session_id": self._session_id(pid),
            }
            if exe and os.path.isfile(exe):
                try:
                    key = (exe, os.path.getmtime(exe))
                    if key not in self._hash_cache:
                        if len(self._hash_cache) > 2048:
                            self._hash_cache.clear()
                        self._hash_cache[key] = _safe_sha256(exe, self.hash_max_mb)
                    rec["sha256"] = self._hash_cache[key]
                except OSError:
                    pass
                rec["publisher"] = _version_publisher(exe)
            return rec
        except Exception:
            return None

    @staticmethod
    def _session_id(pid: int) -> str:
        if not IS_WINDOWS:
            return ""
        try:
            value = ctypes.c_ulong()
            if ctypes.windll.kernel32.ProcessIdToSessionId(int(pid), ctypes.byref(value)):
                return str(value.value)
        except Exception:
            pass
        return ""

    def _snapshot(self) -> Dict[int, dict]:
        if not HAS_PSUTIL:
            return {}
        out = {}
        try:
            it = psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline",
                                      "username", "create_time"])
        except Exception:
            return out
        for proc in it:
            rec = self._record(proc)
            if rec:
                out[int(rec["pid"])] = rec
        return out

    def _emit(self, event_type: str, rec: dict) -> None:
        duration = 0
        if event_type == "process.stop" and rec.get("create_time"):
            duration = max(0, int(_now() - float(rec["create_time"])))
        detail = "cmdline=%s" % (rec.get("cmdline") or "")[:500]
        if rec.get("publisher"):
            detail += " publisher=%s" % rec["publisher"]
        if duration:
            detail += " duration=%ss" % duration
        eid = self.store.emit(
            event_type, pid=rec.get("pid"), ppid=rec.get("ppid"),
            process_name=rec.get("process_name"), process_path=rec.get("process_path"),
            path=rec.get("path"), destination="process", source="process",
            user=rec.get("user") or None, session_id=rec.get("session_id"),
            size=0, sha256=rec.get("sha256"), detail=detail,
            raw={"create_time": rec.get("create_time"), "duration": duration,
                 "publisher": rec.get("publisher")})
        if eid:
            self.store.health(self.name, "ok", events=1)

    def _run(self) -> None:
        if not HAS_PSUTIL:
            self.store.health(self.name, "unsupported", "psutil tidak tersedia")
            return
        self._known = self._snapshot()
        while not self._stop.is_set():
            current = self._snapshot()
            for pid, rec in current.items():
                if pid not in self._known:
                    self._emit("process.start", rec)
            for pid, rec in self._known.items():
                if pid not in current:
                    self._emit("process.stop", rec)
            self._known = current
            self.store.health(self.name, "ok")
            self._sleep(self.poll_seconds)


class _LastInputInfo(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]


class UserPresenceCollector(_BaseCollector):
    """Foreground window and idle-state telemetry for the interactive user.

    Polls the Win32 desktop every couple of seconds. It emits only on a
    foreground-window transition or an idle/active transition, so the event
    stream stays low-volume while still showing what the user is doing.
    """

    name = "activity"
    WM_GETTEXT = 0x000D
    SMTO_ABORTIFHUNG = 0x0002
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

    def __init__(self, store: VisibilityStore, stop_event: threading.Event, *,
                 poll_seconds: float = 2.0, idle_seconds: int = 60,
                 capture_titles: bool = True, log: Optional[Callable] = None):
        super().__init__(store, stop_event, log)
        self.poll_seconds = max(0.5, float(poll_seconds))
        self.idle_seconds = max(15, int(idle_seconds))
        self.capture_titles = bool(capture_titles)
        self._last_key: Optional[tuple] = None
        self._idle_state: Optional[bool] = None

    @staticmethod
    def _window_title(hwnd: int) -> str:
        try:
            user32 = ctypes.windll.user32
            length = int(user32.GetWindowTextLengthW(hwnd))
            if length <= 0:
                return ""
            buf = ctypes.create_unicode_buffer(length + 1)
            result = ctypes.c_size_t()
            user32.SendMessageTimeoutW(
                hwnd, 0x000D, length + 1, buf, 0x0002, 120, ctypes.byref(result))
            return str(buf.value or "")[:512]
        except Exception:
            return ""

    @staticmethod
    def _window_class(hwnd: int) -> str:
        try:
            buf = ctypes.create_unicode_buffer(256)
            ctypes.windll.user32.GetClassNameW(hwnd, buf, 256)
            return str(buf.value or "")[:128]
        except Exception:
            return ""

    @classmethod
    def _process_path(cls, pid: int) -> str:
        if not IS_WINDOWS or not pid:
            return ""
        handle = None
        try:
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(cls.PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                return ""
            buf = ctypes.create_unicode_buffer(32768)
            size = ctypes.c_ulong(len(buf))
            if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                return str(buf.value or "")
        except Exception:
            return ""
        finally:
            if handle:
                try:
                    ctypes.windll.kernel32.CloseHandle(handle)
                except Exception:
                    pass
        return ""

    @staticmethod
    def _session_id(pid: int) -> str:
        if not IS_WINDOWS or not pid:
            return ""
        try:
            value = ctypes.c_ulong()
            if ctypes.windll.kernel32.ProcessIdToSessionId(int(pid), ctypes.byref(value)):
                return str(value.value)
        except Exception:
            pass
        return ""

    @staticmethod
    def _idle_seconds() -> Optional[float]:
        if not IS_WINDOWS:
            return None
        try:
            info = _LastInputInfo()
            info.cbSize = ctypes.sizeof(_LastInputInfo)
            if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
                return None
            tick = int(ctypes.windll.kernel32.GetTickCount()) & 0xFFFFFFFF
            return max(0.0, (((tick - int(info.dwTime)) & 0xFFFFFFFF) / 1000.0))
        except Exception:
            return None

    def _snapshot(self) -> Optional[dict]:
        if not IS_WINDOWS:
            return None
        try:
            user32 = ctypes.windll.user32
            hwnd = int(user32.GetForegroundWindow() or 0)
            if not hwnd or not user32.IsWindowVisible(hwnd):
                return None
            pid = ctypes.c_ulong()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            process_path = self._process_path(int(pid.value))
            process_name = os.path.basename(process_path) if process_path else ""
            user = self.store.user
            if HAS_PSUTIL and pid.value:
                try:
                    user = str(psutil.Process(int(pid.value)).username() or user)
                except Exception:
                    pass
            title = self._window_title(hwnd) if self.capture_titles else ""
            return {
                "hwnd": hwnd,
                "title": title,
                "window_class": self._window_class(hwnd),
                "pid": int(pid.value) or None,
                "process_name": process_name,
                "process_path": process_path,
                "user": user,
                "session_id": self._session_id(int(pid.value)),
            }
        except Exception:
            return None

    @staticmethod
    def _key(rec: dict) -> tuple:
        return (int(rec.get("hwnd") or 0), int(rec.get("pid") or 0),
                str(rec.get("title") or ""))

    def _emit_activity(self, rec: dict, idle: Optional[float]) -> None:
        detail = _jsonish({
            "title": rec.get("title") or "",
            "window_class": rec.get("window_class") or "",
            "idle_seconds": round(float(idle), 1) if idle is not None else None,
        }, 900)
        eid = self.store.emit(
            "user.activity", pid=rec.get("pid"), process_name=rec.get("process_name"),
            process_path=rec.get("process_path"),
            path="window://%d" % int(rec.get("hwnd") or 0),
            destination="desktop", source="activity", user=rec.get("user"),
            session_id=rec.get("session_id"), size=0, detail=detail,
            raw={"hwnd": rec.get("hwnd"), "title": rec.get("title"),
                 "window_class": rec.get("window_class"), "idle_seconds": idle})
        if eid:
            self.store.health(self.name, "ok", events=1, last_event=_now())

    def _emit_idle(self, is_idle: bool, idle: float) -> None:
        event_type = "user.idle" if is_idle else "user.active"
        detail = _jsonish({"idle_seconds": round(float(idle), 1),
                           "threshold_seconds": self.idle_seconds}, 400)
        eid = self.store.emit(
            event_type, path="idle://state", destination="user", source="activity",
            user=self.store.user, detail=detail,
            raw={"idle_seconds": idle, "threshold_seconds": self.idle_seconds})
        if eid:
            self.store.health(self.name, "ok", events=1, last_event=_now())

    def _run(self) -> None:
        if not IS_WINDOWS:
            self.store.health(self.name, "unsupported", "activity hanya Windows")
            return
        while not self._stop.is_set():
            try:
                idle = self._idle_seconds()
                rec = self._snapshot()
                if rec:
                    key = self._key(rec)
                    if key != self._last_key:
                        self._emit_activity(rec, idle)
                        self._last_key = key
                else:
                    self._last_key = None
                if idle is not None:
                    is_idle = idle >= self.idle_seconds
                    if is_idle != self._idle_state:
                        self._emit_idle(is_idle, idle)
                        self._idle_state = is_idle
                self.store.health(self.name, "ok")
            except Exception as exc:
                self.store.health(self.name, "error", str(exc)[:500])
                self.log("[activity] error: %s" % exc)
            self._sleep(self.poll_seconds)


class UserActivityCollector(_BaseCollector):
    name = "user"

    EVENT_MAP = {
        4624: "user.logon", 4625: "user.logon_failed", 4634: "user.logoff",
        4647: "user.logoff", 4648: "user.explicit_credential",
        4672: "user.privilege", 4688: "security.process_create",
        4689: "security.process_exit", 4800: "user.lock", 4801: "user.unlock",
    }

    AUDIT_GUIDS = (
        "{0CCE9215-69AE-11D9-BED3-505054503030}",  # Logon
        "{0CCE921C-69AE-11D9-BED3-505054503030}",  # Other Logon/Logoff Events
    )

    def __init__(self, store: VisibilityStore, stop_event: threading.Event, *,
                 poll_seconds: float = 5, lookback_minutes: int = 15,
                 enable_audit_policy: bool = True,
                 log: Optional[Callable] = None):
        super().__init__(store, stop_event, log)
        self.poll_seconds = max(2.0, float(poll_seconds))
        self.lookback_minutes = max(1, int(lookback_minutes))
        self.enable_audit_policy = bool(enable_audit_policy)

    def _ensure_audit_policy(self) -> None:
        if not IS_WINDOWS or not self.enable_audit_policy:
            return
        for guid in self.AUDIT_GUIDS:
            try:
                proc = subprocess.run(
                    ["auditpol", "/set", "/subcategory:" + guid,
                     "/success:enable", "/failure:enable"],
                    capture_output=True, text=True, timeout=20,
                    creationflags=0x08000000)
                if proc.returncode != 0:
                    self.log("[user] auditpol gagal %s: %s" % (
                        guid, (proc.stderr or proc.stdout or "").strip()[:300]))
            except Exception as exc:
                self.log("[user] auditpol error %s: %s" % (guid, exc))

    @staticmethod
    def _run_wevtutil(xpath: str, limit: int = 200) -> str:
        command = ["wevtutil", "qe", "Security", "/q:" + xpath, "/f:xml",
                   "/c:%d" % max(1, int(limit)), "/rd:true"]
        kwargs = {"capture_output": True, "text": True, "timeout": 30,
                  "encoding": "utf-8", "errors": "replace"}
        if IS_WINDOWS:
            kwargs["creationflags"] = 0x08000000
        proc = subprocess.run(command, **kwargs)
        if proc.returncode != 0:
            raise RuntimeError((proc.stderr or proc.stdout or "wevtutil gagal").strip()[:400])
        return proc.stdout or ""

    def _parse(self, xml_text: str) -> List[dict]:
        import xml.etree.ElementTree as ET
        ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return []
        out = []
        for ev in root.findall("e:Event", ns):
            try:
                event_id_text = ev.findtext("e:System/e:EventID", default="", namespaces=ns)
                event_id = int(event_id_text or 0)
                if event_id not in self.EVENT_MAP:
                    continue
                record_text = ev.findtext("e:System/e:EventRecordID", default="0", namespaces=ns)
                record_id = int(record_text or 0)
                time_el = ev.find("e:System/e:TimeCreated", ns)
                if time_el is None:
                    continue
                dt = datetime.fromisoformat(time_el.attrib.get("SystemTime", "").replace("Z", "+00:00"))
                ts = dt.timestamp()
                data = {}
                for d in ev.findall("e:EventData/e:Data", ns):
                    data[str(d.attrib.get("Name") or "")] = (d.text or "").strip()
                out.append({"event_id": event_id, "record_id": record_id,
                            "ts": ts, "data": data})
            except Exception:
                continue
        out.sort(key=lambda x: x["record_id"])
        return out

    def _event(self, item: dict) -> Optional[dict]:
        data = item["data"]
        event_id = item["event_id"]
        etype = self.EVENT_MAP.get(event_id, "")
        if event_id == 4624:
            logon_type = str(data.get("LogonType") or "")
            if logon_type == "7":
                etype = "user.unlock"
            elif logon_type == "3":
                etype = "user.network_logon"
            elif logon_type == "10":
                etype = "user.remote_logon"
        if not etype:
            return None
        user = (data.get("TargetUserName") or data.get("SubjectUserName")
                or data.get("AccountName") or data.get("NewProcessName") or "")
        if user.endswith("$"):
            user = user[:-1]
        session_id = data.get("TargetLogonId") or data.get("SessionId") or ""
        pid = None
        if data.get("NewProcessId"):
            try:
                pid = int(str(data["NewProcessId"]), 16)
            except ValueError:
                pid = None
        path = data.get("NewProcessName") or ""
        process_name = os.path.basename(path) if path else ""
        severity = "medium" if event_id == 4625 else "info"
        detail = _jsonish({k: v for k, v in data.items() if v and len(str(v)) < 300}, 800)
        return {
            "event_type": etype, "user": user[:256], "session_id": str(session_id)[:64],
            "pid": pid, "process_name": process_name[:256], "process_path": path[:1024],
            "path": path[:1024], "source": "security", "destination": "host",
            "severity": severity, "detail": detail,
            "raw": {"event_id": event_id, "record_id": item["record_id"]},
        }

    def _run(self) -> None:
        if not IS_WINDOWS:
            self.store.health(self.name, "unsupported", "security event log hanya Windows")
            return
        self._ensure_audit_policy()
        ids = " or ".join("EventID=%d" % x for x in sorted(self.EVENT_MAP))
        xpath = "*[System[(%s)] and TimeCreated[timediff(@SystemTime) <= %d]]" % (
            ids, self.lookback_minutes * 60 * 1000)
        while not self._stop.is_set():
            try:
                xml_text = self._run_wevtutil(xpath)
                events = self._parse(xml_text)
                last = int(self.store.get_state("security_last_record_id", "0") or 0)
                if events and max(x["record_id"] for x in events) < last:
                    last = 0
                emitted = 0
                for item in events:
                    if item["record_id"] <= last:
                        continue
                    event = self._event(item)
                    if event:
                        if self.store.emit(**event):
                            emitted += 1
                    last = max(last, item["record_id"])
                self.store.set_state("security_last_record_id", last)
                self.store.health(self.name, "ok", events=emitted)
            except Exception as exc:
                self.store.health(self.name, "error", str(exc)[:500])
                self.log("[user] security log error: %s" % exc)
            self._sleep(self.poll_seconds)


class VisibilityManager:
    """Creates and supervises visibility collectors from the agent config."""

    def __init__(self, config_path: str = "dlp_config.json", config: Optional[dict] = None,
                 log: Optional[Callable] = None):
        self.config_path = os.path.abspath(config_path)
        if config is None:
            with open(self.config_path, "r", encoding="utf-8-sig") as f:
                config = json.load(f)
        self.config = config
        self.cfg = VisibilityConfig(config, self.config_path)
        self.log = log or (lambda *a: None)
        self.stop_event = threading.Event()
        self.store = VisibilityStore(self.cfg.db_path, self.cfg.retention_days,
                                     self.cfg.max_events, log=self.log)
        self.collectors: List[_BaseCollector] = []
        self._monitor_thread: Optional[threading.Thread] = None
        self.shipper = None
        self._build()

    def _build(self) -> None:
        if not self.cfg.enabled:
            return
        if self.cfg.ship_to_server:
            try:
                from activity_shipper import ActivityShipper
                self.shipper = ActivityShipper(self.store, self.config, log_fn=self.log)
            except Exception as exc:  # pengiriman gagal tidak menghentikan kolektor
                self.store.health("shipper", "error", str(exc)[:500])
                self.log("[visibility] shipper tidak aktif: %s" % exc)
        selected = set(self.cfg.collectors)
        file_collector = None
        if "file" in selected and self.cfg.watch_paths:
            file_collector = FileActivityCollector(
                self.store, self.cfg.watch_paths, self.stop_event,
                excluded_patterns=self.cfg.excluded_patterns,
                debounce=self.cfg.file_debounce,
                scan_interval=self.cfg.file_scan_interval,
                hash_max_mb=self.cfg.file_hash_max_mb,
                max_files=self.cfg.max_files_per_scan,
                max_depth=self.cfg.max_depth,
                log=self.log)
            self.collectors.append(file_collector)
        if "usb" in selected:
            self.collectors.append(USBCollector(
                self.store, self.stop_event, file_collector=file_collector,
                poll_seconds=self.cfg.usb_poll_seconds, log=self.log))
        if "clipboard" in selected:
            self.collectors.append(ClipboardCollector(
                self.store, self.stop_event, poll_ms=self.cfg.clipboard_poll_ms,
                log=self.log))
        if "process" in selected:
            self.collectors.append(ProcessCollector(
                self.store, self.stop_event, poll_seconds=self.cfg.process_poll_seconds,
                hash_max_mb=self.cfg.process_hash_max_mb,
                exclude=self.cfg.process_exclude, include=self.cfg.process_include,
                log=self.log))
        if "activity" in selected:
            self.collectors.append(UserPresenceCollector(
                self.store, self.stop_event,
                poll_seconds=self.cfg.user_activity_poll_seconds,
                idle_seconds=self.cfg.user_idle_seconds,
                capture_titles=self.cfg.user_capture_titles, log=self.log))
        if "user" in selected:
            self.collectors.append(UserActivityCollector(
                self.store, self.stop_event, poll_seconds=self.cfg.user_event_poll_seconds,
                lookback_minutes=self.cfg.user_lookback_minutes,
                enable_audit_policy=self.cfg.user_enable_audit_policy, log=self.log))

    def start(self) -> None:
        for collector in self.collectors:
            collector.start()
        if self.shipper is not None:
            try:
                self.shipper.start()
            except Exception as exc:
                self.log("[visibility] shipper gagal start: %s" % exc)
        self.store.health("manager", "ok")
        if self.collectors and (self._monitor_thread is None or not self._monitor_thread.is_alive()):
            self._monitor_thread = threading.Thread(
                target=self._monitor_loop, name="visibility-manager", daemon=True)
            self._monitor_thread.start()

    def _monitor_loop(self) -> None:
        # A collector thread can die without killing the daemon. Restart it so
        # visibility survives a transient Win32/psutil failure for 24/7 hosts.
        while not self.stop_event.wait(10.0):
            for collector in list(self.collectors):
                if self.stop_event.is_set():
                    return
                thread = getattr(collector, "_thread", None)
                if thread is not None and thread.is_alive():
                    continue
                if getattr(collector, "_finished", None) is not None and collector._finished.is_set():
                    continue
                self.log("[manager] collector %s stopped; restarting" % collector.name)
                try:
                    self.store.health(collector.name, "restarting", "thread stopped")
                    collector.start()
                except Exception as exc:
                    self.store.health(collector.name, "error", str(exc)[:500])
                    self.log("[manager] restart %s gagal: %s" % (collector.name, exc))

    def stop(self) -> None:
        self.stop_event.set()
        if self.shipper is not None:
            try:
                self.shipper.stop()
            except Exception:
                pass
        if self._monitor_thread is not None:
            try:
                self._monitor_thread.join(timeout=3)
            except Exception:
                pass
        for collector in self.collectors:
            try:
                collector.stop()
            except Exception:
                pass
        self.store.health("manager", "stopped")
        self.store.close()

    def summary(self, hours: int = 24) -> dict:
        data = self.store.summary(hours=hours)
        if self.shipper is not None:
            try:
                data["shipper"] = {"cursor": self.shipper.cursor(),
                                   "pending": self.shipper.pending(),
                                   **self.shipper.stats}
            except Exception:
                pass
        return data

    def ship_once(self) -> dict:
        """CAKRA-64: kirim semua yang menunggu sekarang (CLI --ship-once)."""
        if self.shipper is None:
            return {"ok": False, "error": "shipper mati (visibility.enabled / ship_to_server)"}
        if not self.shipper.configured():
            return {"ok": False, "error": "panel_url / dlp_token kosong"}
        done = self.shipper.run_until_idle()
        return {"ok": self.shipper.pending() == 0, "shipped": done,
                "cursor": self.shipper.cursor(), "pending": self.shipper.pending(),
                **self.shipper.stats}

    def query(self, **kwargs) -> List[dict]:
        return self.store.query(**kwargs)


def _windows_drive_is_usb(drive: str) -> bool:
    """True when the volume's backing storage reports BusTypeUsb.

    GetDriveTypeW() returns DRIVE_FIXED for some USB SSDs and enclosures, so a
    bus-type query on the volume handle is needed for reliable hotplug events.
    """
    if not IS_WINDOWS:
        return False
    try:
        from ctypes import wintypes
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        kernel32.DeviceIoControl.restype = wintypes.BOOL
        kernel32.DeviceIoControl.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
            wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
            wintypes.LPVOID,
        ]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

        class _StorageQuery(ctypes.Structure):
            _fields_ = [
                ("PropertyId", wintypes.DWORD),
                ("QueryType", wintypes.DWORD),
                ("AdditionalParameters", wintypes.BYTE * 1),
            ]

        query = _StorageQuery(0, 0)  # StorageDeviceProperty, PropertyStandardQuery
        for access in (0, 0x80000000):  # volume metadata, then read access
            handle = kernel32.CreateFileW(
                "\\\\.\\" + drive[:2], access, 3, None, 3, 0, None)
            if handle == wintypes.HANDLE(-1).value:
                continue
            try:
                out = ctypes.create_string_buffer(1024)
                returned = wintypes.DWORD(0)
                ok = kernel32.DeviceIoControl(
                    handle, 0x002D1400, ctypes.byref(query),
                    ctypes.sizeof(query), out, ctypes.sizeof(out),
                    ctypes.byref(returned), None)
                if ok and returned.value >= 32:
                    bus_type = int.from_bytes(out.raw[28:32], "little")
                    if bus_type == 7:  # BusTypeUsb
                        return True
            finally:
                kernel32.CloseHandle(handle)
    except Exception:
        pass
    return False


def _windows_volume_info(drive: str) -> dict:
    info = {"drive": drive, "label": "", "serial": "", "filesystem": "",
            "total": 0, "free": 0, "device_type": "removable"}
    try:
        k = ctypes.windll.kernel32
        name = ctypes.create_unicode_buffer(261)
        fs = ctypes.create_unicode_buffer(261)
        serial = ctypes.c_ulong()
        max_len = ctypes.c_ulong()
        flags = ctypes.c_ulong()
        if k.GetVolumeInformationW(drive, name, 261, ctypes.byref(serial),
                                   ctypes.byref(max_len), ctypes.byref(flags), fs, 261):
            info["label"] = name.value
            info["serial"] = "%08X" % int(serial.value)
            info["filesystem"] = fs.value
        free = ctypes.c_ulonglong()
        total = ctypes.c_ulonglong()
        avail = ctypes.c_ulonglong()
        if k.GetDiskFreeSpaceExW(drive, ctypes.byref(free), ctypes.byref(total),
                                 ctypes.byref(avail)):
            info["total"] = int(total.value)
            info["free"] = int(avail.value)
    except Exception:
        pass
    return info


def _posix_volume_info(path: str) -> dict:
    info = {"drive": path, "label": os.path.basename(path), "serial": "",
            "filesystem": "", "total": 0, "free": 0, "device_type": "removable"}
    try:
        st = os.statvfs(path)
        info["total"] = int(st.f_blocks * st.f_frsize)
        info["free"] = int(st.f_bavail * st.f_frsize)
    except OSError:
        pass
    return info


def _version_publisher(path: str) -> str:
    if not IS_WINDOWS or not path or not os.path.isfile(path):
        return ""
    try:
        import ctypes
        from ctypes import wintypes
        version = ctypes.windll.version
        dummy = wintypes.DWORD()
        size = version.GetFileVersionInfoSizeW(path, ctypes.byref(dummy))
        if not size:
            return ""
        buf = ctypes.create_string_buffer(size)
        if not version.GetFileVersionInfoW(path, 0, size, buf):
            return ""
        pointer = ctypes.c_void_p()
        length = wintypes.UINT()
        for key in ("CompanyName", "ProductName"):
            query = "\\StringFileInfo\\040904B0\\" + key
            if version.VerQueryValueW(buf, query, ctypes.byref(pointer),
                                      ctypes.byref(length)) and length.value:
                text = ctypes.wstring_at(pointer.value, length.value).strip("\x00")
                if text:
                    return text[:256]
    except Exception:
        pass
    return ""
