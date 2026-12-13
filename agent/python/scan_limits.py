#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Scan limits for the background scan (CAKRA-39): per-file timeout and CPU cap.

    run_with_timeout(fn, seconds, *args, **kwargs)
        Runs fn in a worker thread and waits at most `seconds`. Works on
        Windows (no signals). On timeout the worker is abandoned (it keeps
        running in the background until the read finishes, its result is
        thrown away) and ScanTimeout is raised. The caller skips the file with
        reason FILE_TIMEOUT: fail-open, the user is never blocked.

    Throttle(cpu_max_percent).tick()
        Call between files. Sleeps when the process used more CPU time than
        cpu_max_percent of ONE core over the current window. Process CPU time
        (time.process_time) covers every thread of the agent.

    lower_priority()
        Windows: below-normal priority class through psutil. Silently does
        nothing when psutil is missing or the call fails.

Every helper is fail-open: an error inside a helper never stops the scan.
"""

import os
import sys
import threading
import time

FILE_TIMEOUT = "FILE_TIMEOUT"
SCAN_ABANDONED = "SCAN_ABANDONED"   # CAKRA-40: too many stuck workers, file skipped


class ScanTimeout(Exception):
    """fn did not finish within the deadline (reason FILE_TIMEOUT)."""

    reason = FILE_TIMEOUT


class ScanAbandoned(ScanTimeout):
    """Cap of stuck workers reached: this file is skipped (reason SCAN_ABANDONED).
    Not permanent: abandoned workers are daemon threads, and as soon as one
    finishes (abandoned_count() drops under the cap) scanning resumes."""

    reason = SCAN_ABANDONED


# Workers still running after their deadline. Above the cap new work is not
# started (it would only pile up more stuck threads on a hung share).
_abandoned = []
_abandoned_lock = threading.Lock()
MAX_ABANDONED = 4


def abandoned_count():
    with _abandoned_lock:
        _abandoned[:] = [t for t in _abandoned if t.is_alive()]
        return len(_abandoned)


def run_with_timeout(fn, seconds, *args, **kwargs):
    """fn(*args, **kwargs) with a deadline. Exceptions from fn are re-raised;
    a deadline miss raises ScanTimeout. seconds <= 0 or None: no limit."""
    if not seconds or seconds <= 0:
        return fn(*args, **kwargs)
    if abandoned_count() >= MAX_ABANDONED:
        raise ScanAbandoned("terlalu banyak pemindaian yang macet")
    box = {}

    def work():
        try:
            box["value"] = fn(*args, **kwargs)
        except BaseException as e:  # noqa: BLE001 - handed to the caller
            box["error"] = e

    t = threading.Thread(target=work, name="cakra-scan", daemon=True)
    t.start()
    t.join(seconds)
    if t.is_alive():
        with _abandoned_lock:
            _abandoned.append(t)
        raise ScanTimeout("lebih dari %s detik" % seconds)
    if "error" in box:
        raise box["error"]
    return box.get("value")


class Throttle:
    """Keeps the agent's CPU use under cpu_max_percent of one core.

    clock/cpu_clock/sleep can be replaced in tests."""

    def __init__(self, cpu_max_percent=25, window=5.0, max_sleep=2.0,
                 clock=time.monotonic, cpu_clock=time.process_time, sleep=time.sleep):
        self.clock, self.cpu_clock, self.sleep = clock, cpu_clock, sleep
        self.window = float(window)
        self.max_sleep = float(max_sleep)
        self.slept = 0.0
        self.set_limit(cpu_max_percent)
        self._reset()

    def set_limit(self, cpu_max_percent):
        try:
            pct = float(cpu_max_percent)
        except (TypeError, ValueError):
            pct = 25.0
        self.pct = min(100.0, max(1.0, pct))

    def _reset(self):
        self._wall0 = self.clock()
        self._cpu0 = self.cpu_clock()

    def tick(self):
        """Sleep as long as needed to bring CPU use back under the limit.
        Returns the seconds slept (0.0 when under the limit)."""
        try:
            if self.pct >= 100.0:
                return 0.0
            wall = self.clock() - self._wall0
            cpu = self.cpu_clock() - self._cpu0
            # wall time at which `cpu` seconds equal pct% of one core
            needed = cpu * 100.0 / self.pct - wall
            pause = min(self.max_sleep, needed) if needed > 0 else 0.0
            if pause > 0:
                self.sleep(pause)
                self.slept += pause
            if self.clock() - self._wall0 >= self.window:
                self._reset()
            return pause
        except Exception:
            return 0.0  # fail-open: the throttle never stops a scan


def lower_priority():
    """Below-normal priority on Windows. True when applied."""
    if not sys.platform.startswith("win"):
        return False
    try:
        import psutil
        psutil.Process(os.getpid()).nice(psutil.BELOW_NORMAL_PRIORITY_CLASS)
        return True
    except Exception:
        return False
