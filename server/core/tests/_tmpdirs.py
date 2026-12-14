"""CAKRA-57: temp dirs for the test scripts that are removed again.

/tmp is RAM (tmpfs) on the build box, so a full suite that leaves its data behind
fills memory and makes timing tests flaky. Use ``tmpdir(prefix)`` instead of
``tempfile.mkdtemp``: the dir is removed when the process exits (also on SIGTERM
from ``timeout``). ``run_case(fn)`` runs one test case and removes the dirs that
case made right away. Set CAKRA_KEEP_TEST_DATA=1 to keep everything for debugging.

Only the process that made a dir removes it, so a forked or spawned child never
deletes its parent's data, and parallel test runs never touch each other's dirs.

This module imports nothing from ``server``: a test script imports it from its own
dir before it sets DATA_DIR, so the server package (and .env) still loads after that.
"""
from __future__ import annotations

import atexit
import os
import shutil
import signal
import tempfile
import threading

_PID = os.getpid()
_made: list[str] = []
_lock = threading.Lock()


def _keep() -> bool:
    return os.environ.get("CAKRA_KEEP_TEST_DATA", "").strip().lower() in ("1", "true", "yes")


def _remove(paths: list[str]) -> None:
    if os.getpid() != _PID or _keep():
        return
    for p in reversed(paths):
        shutil.rmtree(p, ignore_errors=True)


def _cleanup_all() -> None:
    with _lock:
        paths, _made[:] = list(_made), []
    _remove(paths)


def _on_sigterm(signum, _frame):  # turn `timeout`'s SIGTERM into a normal exit, so atexit runs
    raise SystemExit(128 + signum)


atexit.register(_cleanup_all)
if threading.current_thread() is threading.main_thread() \
        and signal.getsignal(signal.SIGTERM) in (signal.SIG_DFL, None):
    signal.signal(signal.SIGTERM, _on_sigterm)


def tmpdir(prefix: str | None = None, suffix: str | None = None) -> str:
    """Like tempfile.mkdtemp, but removed at process exit (or at the end of the
    current run_case)."""
    path = tempfile.mkdtemp(suffix=suffix, prefix=prefix)
    with _lock:
        _made.append(path)
    return path


def run_case(fn):
    """Call fn(); afterwards remove the temp dirs it made. Return value and
    exceptions pass through unchanged."""
    with _lock:
        mark = len(_made)
    try:
        return fn()
    finally:
        with _lock:
            paths, _made[mark:] = _made[mark:], []
        _remove(paths)


__all__ = ["tmpdir", "run_case"]
