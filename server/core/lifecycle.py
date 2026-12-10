"""Process lifecycle: one server per DATA_DIR, background loops that survive
errors and report a heartbeat, and a clean stop.

Login limits, the WebSocket hub, the SOAR queue and agent progress live in the
memory of one process. A second one on the same DATA_DIR would split them, so
claim() refuses it. Only the server calls claim(); CLI tools and tests that open
the database are not affected.
"""
from __future__ import annotations

import os
import signal
import threading
import time

from . import events, obs

try:
    import fcntl
except ImportError:  # pragma: no cover - not a POSIX system
    fcntl = None

CLAIM_WAIT_S = 10      # a restart may overlap with the old process for a moment
AUDIT_REPEAT_S = 3600  # the same background error is audited once an hour

_log = obs.get_logger("lifecycle")
_held: dict[str, int] = {}  # lock path -> fd, kept until the process ends
_lock = threading.Lock()
_stop = threading.Event()   # replaced by begin()
_signalled = False
_loops: dict[str, dict] = {}
_jobs: dict[str, dict] = {}


class AlreadyRunning(RuntimeError):
    """Another server process owns this DATA_DIR."""


# ── one process ───────────────────────────────────────────────────────────
def claim(data_dir: str | None = None, wait: float = CLAIM_WAIT_S) -> None:
    """Own DATA_DIR until this process ends, however it ends: the kernel drops
    the lock, so a crash leaves nothing behind that blocks the next start."""
    path = os.path.realpath(os.path.join(data_dir or events.DATA_DIR, "server.lock"))
    if fcntl is None or path in _held:
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    deadline = time.monotonic() + wait
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                owner = os.pread(fd, 32, 0).decode("ascii", "replace").strip() or "?"
                os.close(fd)
                raise AlreadyRunning(
                    "DATA_DIR %s sudah dipakai proses server lain (pid %s). Hanya satu proses "
                    "yang didukung: jangan pakai --workers, hentikan proses itu dulu."
                    % (os.path.dirname(path), owner)) from None
            time.sleep(0.2)
        except OSError as exc:  # file system without flock: warn, do not block the panel
            os.close(fd)
            obs.log(_log, "single_process_check_unavailable", level="warning", error=str(exc))
            return
    os.ftruncate(fd, 0)
    os.pwrite(fd, b"%d\n" % os.getpid(), 0)
    _held[path] = fd


# ── start and stop ────────────────────────────────────────────────────────
def begin() -> None:
    global _stop, _signalled
    _stop, _signalled = threading.Event(), False
    with _lock:
        _loops.clear()
        _jobs.clear()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            _watch(sig)
        except ValueError:  # not the main thread (TestClient)
            return


def _watch(sig: int) -> None:
    """uvicorn waits for open responses before it runs the stop handlers of the
    app, so an endless stream has to learn about the signal itself. The handler
    takes no locks: it can interrupt the main thread anywhere."""
    before = signal.getsignal(sig)
    if not callable(before) or getattr(before, "cakra", False):
        return

    def handler(number, frame):
        global _signalled
        _signalled = True
        before(number, frame)

    handler.cakra = True
    signal.signal(sig, handler)


def stopping() -> bool:
    return _signalled or _stop.is_set()


def stop(timeout: float = 3.0) -> None:
    _stop.set()
    deadline = time.monotonic() + timeout
    with _lock:
        threads = [st["thread"] for st in _loops.values()]
    for t in threads:
        t.join(max(0.0, deadline - time.monotonic()))


# ── background loops ──────────────────────────────────────────────────────
def start_loop(name: str, interval: float, tick) -> threading.Thread:
    """Call tick() every `interval` seconds until stop(), whatever it raises."""
    halt = _stop
    st = {"interval": interval, "started": time.time(), "last_tick": None}

    def loop() -> None:
        while not halt.wait(interval):
            job(name, tick)
            st["last_tick"] = time.time()

    st["thread"] = threading.Thread(target=loop, daemon=True, name=name)
    with _lock:
        _loops[name] = st
    st["thread"].start()
    return st["thread"]


def job(name: str, fn, *args, actor: str = "scheduler", action: str = "BACKGROUND_ERROR",
        label: str = "") -> bool:
    """Run one background job. An error is recorded and never raised."""
    try:
        fn(*args)
    except Exception as exc:
        _failed(name, exc, actor, action, label)
        return False
    with _lock:
        _jobs.setdefault(name, {}).update(last_ok=time.time(), failing=False)
    return True


def _failed(name: str, exc: Exception, actor: str, action: str, label: str) -> None:
    error = "%s%s: %s" % (label and label + ": ", type(exc).__name__, str(exc)[:240])
    now = time.time()
    with _lock:
        st = _jobs.setdefault(name, {})
        audit = not st.get("failing") or st.get("error") != error or \
            now - st.get("audited", 0) > AUDIT_REPEAT_S
        st.update(failing=True, error=error, last_error=now)
        if audit:
            st["audited"] = now
    try:  # whatever broke the job may break the log and the audit as well
        obs.log(_log, "background_error", level="error", job=name, error=error)
        if audit:
            events.audit(actor, action, error)
    except Exception:
        pass


def health() -> dict:
    """Public part: is every loop still ticking."""
    now = time.time()
    with _lock:
        loops = dict(_loops)
    out = {}
    for name, st in loops.items():
        age = now - (st["last_tick"] or st["started"])
        out[name] = {"ok": st["thread"].is_alive() and age < max(10 * st["interval"], 900),
                     "age_sec": round(age, 1)}
    return out


def state() -> dict:
    """With job errors, for logged-in users."""
    with _lock:
        jobs = {name: {k: st.get(k) for k in ("failing", "last_ok", "last_error", "error")}
                for name, st in _jobs.items()}
    return {"loops": health(), "jobs": jobs}
