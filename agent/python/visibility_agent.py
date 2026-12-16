#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cakra endpoint visibility daemon and query CLI.

Run in the interactive user's session (or an elevated scheduled task) so
clipboard and user-scoped file paths are visible. The process is independent
from the DLP content scanner; a failure here never stops content inspection.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
import traceback
from datetime import datetime

from endpoint_visibility import VisibilityManager


def _load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


LOG_MAX_BYTES = 5 * 1024 * 1024
LOG_KEEP = 3


def _logger(state_dir: str, echo: bool = True):
    log_path = os.path.join(state_dir, "logs", "visibility.log")
    os.makedirs(os.path.dirname(log_path), exist_ok=True)

    def log(message: str) -> None:
        line = "[%s] %s\n" % (datetime.now().isoformat(timespec="seconds"), message)
        try:
            # CAKRA-71: cap the log (5 MB x 3) so a crash loop cannot fill the disk.
            if os.path.getsize(log_path) > LOG_MAX_BYTES:
                for i in range(LOG_KEEP - 1, 0, -1):
                    src = log_path if i == 1 else "%s.%d" % (log_path, i - 1)
                    if os.path.exists(src):
                        os.replace(src, "%s.%d" % (log_path, i))
        except OSError:
            pass
        try:
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(line)
        except OSError:
            pass
        if echo:
            try:
                if sys.stdout is not None:
                    sys.stdout.write(line)
                    sys.stdout.flush()
            except Exception:
                pass

    return log, log_path


def _touch_heartbeat(path: str) -> None:
    try:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(str(time.time()))
    except OSError:
        pass


def _stderr(message: str) -> None:
    try:
        if sys.stderr is not None:
            sys.stderr.write(message)
            sys.stderr.flush()
    except Exception:
        pass


def _print_json(data) -> None:
    text = json.dumps(data, ensure_ascii=False, indent=2, default=str)
    try:
        if sys.stdout is not None:
            sys.stdout.write(text + "\n")
            sys.stdout.flush()
    except Exception:
        pass


def _print_summary(data: dict) -> None:
    print("db: %s (%d bytes)" % (data.get("db"), int(data.get("db_bytes") or 0)))
    print("events: %d total, window=%sh" % (int(data.get("total_events") or 0),
                                            int(data.get("window_hours") or 0)))
    print("by type:")
    for row in data.get("by_type") or []:
        print("  %-28s %d" % (row.get("event_type"), int(row.get("n") or 0)))
    print("by user:")
    for row in data.get("by_user") or []:
        print("  %-28s %d" % (row.get("user") or "(unknown)", int(row.get("n") or 0)))
    ship = data.get("shipper")
    if ship:
        print("shipper: cursor=%s pending=%s sent=%s accepted=%s last_status=%s %s" % (
            ship.get("cursor"), ship.get("pending"), ship.get("sent"), ship.get("accepted"),
            ship.get("last_status"), ship.get("last_error") or ""))
    print("health:")
    for row in data.get("health") or []:
        print("  %-12s %-10s events=%-6s last=%s error=%s" % (
            row.get("collector"), row.get("state"), row.get("events"),
            row.get("last_event"), row.get("last_error") or ""))
    print("latest:")
    for row in data.get("latest") or []:
        print("  %s %-24s %-18s %s" % (
            row.get("id"), row.get("event_type"), row.get("user") or "",
            _event_label(row)))


def _event_label(row: dict) -> str:
    etype = str(row.get("event_type") or "")
    detail = {}
    try:
        raw_detail = row.get("detail") or ""
        if raw_detail:
            detail = json.loads(raw_detail)
    except Exception:
        detail = {}
    if etype == "user.activity":
        process = str(row.get("process_name") or "").strip()
        title = str(detail.get("title") or "").strip()
        if process and title:
            return "%s — %s" % (process, title)
        if process:
            return process
        if title:
            return title
    if etype in ("user.idle", "user.active"):
        idle = detail.get("idle_seconds")
        if idle is not None:
            return "idle_seconds=%s" % idle
    return str(row.get("path") or row.get("process_name") or "")


def _print_query(rows) -> None:
    for row in rows:
        print("%s %-22s user=%-18s pid=%-7s %s" % (
            row.get("ts_local") or row.get("ts_iso"), row.get("event_type"), row.get("user") or "",
            row.get("pid") or "", _event_label(row)))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Cakra endpoint visibility")
    parser.add_argument("--config", default="dlp_config.json")
    parser.add_argument("--summary", action="store_true", help="print visibility summary and exit")
    parser.add_argument("--hours", type=int, default=24, help="summary window hours")
    parser.add_argument("--query", default="", help="filter event_type for --query")
    parser.add_argument("--since-hours", type=float, default=0, help="only events newer than N hours")
    parser.add_argument("--user", default="")
    parser.add_argument("--path-like", default="")
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--follow", action="store_true",
                        help="stream new matching events until Ctrl+C")
    parser.add_argument("--interval", type=float, default=1.0,
                        help="follow polling interval seconds")
    parser.add_argument("--ship-once", action="store_true",
                        help="CAKRA-64: send pending events to the panel now and exit")
    parser.add_argument("--duration", type=int, default=0,
                        help="run collectors for N seconds then stop (test mode)")
    args = parser.parse_args(argv)

    config_path = os.path.abspath(args.config)
    try:
        config = _load_config(config_path)
    except Exception as exc:
        _stderr("config error: %s\n" % exc)
        return 2

    state_dir = config.get("agent_state_dir") or "state"
    state_dir = os.path.abspath(os.path.expanduser(os.path.expandvars(state_dir)))
    log, log_path = _logger(state_dir, echo=not args.json)
    heartbeat_path = os.path.join(state_dir, "visibility.heartbeat")
    manager = None
    try:
        manager = VisibilityManager(config_path=config_path, config=config, log=log)
        if args.ship_once:
            data = manager.ship_once()
            _print_json(data)
            return 0 if data.get("ok") else 1
        if args.summary:
            data = manager.summary(hours=args.hours)
            _print_json(data) if args.json else _print_summary(data)
            return 0
        if args.follow:
            since = time.time() - args.since_hours * 3600 if args.since_hours else time.time()
            last_id = 0
            while True:
                rows = manager.query(event_type=args.query, since=since, limit=args.limit,
                                     user=args.user, path_like=args.path_like)
                fresh = sorted((r for r in rows if int(r.get("id") or 0) > last_id),
                               key=lambda r: int(r.get("id") or 0))
                for row in fresh:
                    if args.json:
                        _print_json(row)
                    else:
                        _print_query([row])
                if fresh:
                    last_id = int(fresh[-1].get("id") or last_id)
                time.sleep(max(0.2, float(args.interval)))
        if args.query:
            since = time.time() - args.since_hours * 3600 if args.since_hours else 0
            rows = manager.query(event_type=args.query, since=since, limit=args.limit,
                                 user=args.user, path_like=args.path_like)
            _print_json(rows) if args.json else _print_query(rows)
            return 0

        log("start pid=%s config=%s db=%s heartbeat=%s" % (
            os.getpid(), config_path, manager.cfg.db_path, heartbeat_path))
        manager.start()
        _touch_heartbeat(heartbeat_path)
        if args.duration > 0:
            time.sleep(max(1, args.duration))
            data = manager.summary(hours=args.hours)
            _print_json(data) if args.json else _print_summary(data)
            manager.stop()
            return 0

        stop = threading.Event()

        def _stop(_signum, _frame):
            stop.set()

        for name in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, name, None)
            if sig is not None:
                try:
                    signal.signal(sig, _stop)
                except Exception:
                    pass
        while not stop.is_set():
            _touch_heartbeat(heartbeat_path)
            stop.wait(5)
        manager.stop()
        log("stopped")
        return 0
    except Exception as exc:
        if manager is not None:
            try:
                manager.stop()
            except Exception:
                pass
        log("fatal: %s\n%s" % (exc, traceback.format_exc()))
        _stderr("visibility error: %s\nlog: %s\n" % (exc, log_path))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
