"""Scheduled password rotation of PAM targets (CAKRA-62).

For an SSH target that logs in with a password (pam_access.rotate_reason() == ""):

  1. Log in with the stored password. If that fails and an earlier run left a pending
     password (sent to the server but never confirmed), try that one and adopt it when
     it works.
  2. Generate a strong password and store it sealed as *pending* first, so a crash or a
     lost reply after the server took it can never lose the working password.
  3. Change it on the server over the same SSH login: chpasswd as root, otherwise
     through sudo (no password, or the current one on stdin), otherwise passwd. The
     passwords only ever travel on stdin, never on a command line.
  4. Verify a NEW SSH login with the new password against the pinned host key.
  5. Only then the new password becomes the stored secret (same secure_store seal as
     pam_access.set_secret). On any failure the old password stays stored when it still
     logs in; when neither logs in the pending one is kept for the next run.

Every run is in the secure audit log (PAM_PASSWORD_ROTATE, without the password); a
failure also raises an alert (PAM-ROTATE-001). The schedule (off/weekly/monthly) and
the next run are columns of pam_targets, so a restart loses nothing. The ops scheduler
calls scheduler_tick() every 30 s; due targets run one by one in one background thread
so slow SSH never holds up the other jobs. rotate_lease guards against two runs of one
target (manual button and schedule at the same time). Windows/RDP: CAKRA-69.
"""
from __future__ import annotations

import json
import secrets
import string
import threading
import time

import paramiko
from fastapi import HTTPException

from . import events, lifecycle, pam_access, secure_store

LEASE_SECONDS = 15 * 60          # a run older than this is taken as dead
RETRY_SECONDS = 6 * 3600         # a failed scheduled run is tried again after this
LENGTH = 24
# no ':' (chpasswd separator), quotes, backslash, space or '$' (shell / PAM surprises)
_SYMBOLS = "-_.,+=%@#!"
_ALPHABET = string.ascii_letters + string.digits + _SYMBOLS
ALERT_RULE = "PAM-ROTATE-001"

_worker: threading.Thread | None = None
_worker_lock = threading.Lock()


def new_password(length: int = LENGTH) -> str:
    while True:
        pw = "".join(secrets.choice(_ALPHABET) for _ in range(length))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw) and any(c in _SYMBOLS for c in pw)):
            return pw


# ── sealed storage (same AAD as pam_access) ──────────────────────────────────
def _seal(pw: str, target_id: int) -> bytes:
    return secure_store.seal(json.dumps({"kind": "password", "secret": pw}).encode(),
                             pam_access._aad(target_id))


def _pending(target_id: int) -> str | None:
    with events.db() as c:
        row = c.execute("SELECT pending_blob FROM pam_secrets WHERE target_id=?", (target_id,)).fetchone()
    if not row or not row["pending_blob"]:
        return None
    try:
        return json.loads(secure_store.open_sealed(bytes(row["pending_blob"]),
                                                   pam_access._aad(target_id)).decode())["secret"]
    except Exception:  # noqa: BLE001 - unreadable: as if there were none
        return None


def _set_pending(target_id: int, pw: str | None) -> None:
    with events.db() as c:
        c.execute("UPDATE pam_secrets SET pending_blob=? WHERE target_id=?",
                  (_seal(pw, target_id) if pw else None, target_id))


def _store(target_id: int, pw: str) -> None:
    """The confirmed password becomes the stored login; the target stays tested (the
    new login was verified against the pinned host key)."""
    with events.db() as c:
        c.execute("UPDATE pam_secrets SET blob=?, pending_blob=NULL, updated_at=? WHERE target_id=?",
                  (_seal(pw, target_id), time.time(), target_id))


# ── one run ─────────────────────────────────────────────────────────────────
class RotateError(Exception):
    def __init__(self, step: str, message: str, critical: bool = False) -> None:
        super().__init__(message)
        self.step, self.message, self.critical = step, message, critical


def _login(target: dict, pw: str) -> paramiko.SSHClient:
    return pam_access.connect(target, {"kind": "password", "secret": pw})


def _can_login(target: dict, pw: str) -> bool:
    try:
        _login(target, pw).close()
        return True
    except Exception:  # noqa: BLE001
        return False


def _change(cli: paramiko.SSHClient, user: str, old: str, new: str) -> int:
    """Exit status of the change on the server (0 = changed, -1 = no answer)."""
    run = pam_access._run
    if user == "root":
        return run(cli, "chpasswd", "root:%s\n" % new)[0]
    if run(cli, "sudo -n true")[0] == 0:
        return run(cli, "sudo -n chpasswd", "%s:%s\n" % (user, new))[0]
    code = run(cli, "sudo -S -p '' chpasswd", "%s\n%s:%s\n" % (old, user, new))[0]
    if code == 0:
        return 0
    # no sudo: the user changes their own password (current, new, new)
    return run(cli, "passwd", "%s\n%s\n%s\n" % (old, new, new))[0]


def _rotate_once(target: dict) -> dict:
    tid = int(target["id"])
    cred = pam_access._secret(tid)
    if not cred or cred.get("kind") != "password":
        raise RotateError("check", "kredensial password tidak ada")
    if not target["host_key_fp"]:
        raise RotateError("check", "jalankan Uji koneksi dulu agar host key server disematkan")
    old = cred["secret"]
    recovered = False
    # 1. log in with the stored password, or recover a pending one from an earlier run
    try:
        cli = _login(target, old)
    except Exception as exc:  # noqa: BLE001
        pending = _pending(tid)
        if not (isinstance(exc, paramiko.AuthenticationException) and pending):
            raise RotateError("login", "login dengan password tersimpan gagal: " + pam_access._safe_error(exc))
        try:
            cli = _login(target, pending)
        except Exception:  # noqa: BLE001
            raise RotateError("login", "login dengan password tersimpan gagal: login ditolak", critical=True)
        _store(tid, pending)
        old, recovered = pending, True
    # 2-3. pending first, then change on the server
    new = new_password()
    _set_pending(tid, new)
    try:
        try:
            code = _change(cli, target["login_user"], old, new)
        except Exception:  # noqa: BLE001 - connection lost mid-way: the outcome is unknown
            code = -1
    finally:
        cli.close()
    if code > 0:  # the server refused: nothing changed
        _set_pending(tid, None)
        raise RotateError("change", "server menolak penggantian password (perlu root atau sudo)")
    # 4. a new login with the new password
    if _can_login(target, new):
        _store(tid, new)  # 5.
        return {"recovered": recovered}
    if _can_login(target, old):
        _set_pending(tid, None)
        raise RotateError("verify", "login dengan password baru gagal; password lama tetap dipakai")
    raise RotateError("verify", "password lama dan baru sama-sama ditolak; password baru disimpan "
                                "sebagai cadangan dan dicoba lagi pada rotasi berikutnya", critical=True)


def _alert(tenant: str, target: dict, err: RotateError) -> None:
    try:
        from . import detect, siem
        det = detect._det(ALERT_RULE, target["name"],
                          {"target_id": target["id"], "host": target["host"], "step": err.step,
                           "error": err.message},
                          ts=time.time(), severity="critical" if err.critical else "high",
                          confidence=0.99)
        siem.store_detection(det, source="pam-rotation", tenant=tenant, window=3600)
    except Exception as exc:  # noqa: BLE001 - the audit entry is already written
        events.audit("system", "PAM_ROTATE_ALERT_ERROR", type(exc).__name__)


def rotate(tenant: str, target_id: int, actor: str, trigger: str = "manual") -> dict:
    """Rotate one target now. Returns {"ok", "error"?, "rotated_at", "next_at"}; never
    the password."""
    target = pam_access.get_target(tenant, target_id)
    why = target["rotate_reason"]
    if why:
        raise HTTPException(400, "rotasi tidak berlaku: " + why)
    now = time.time()
    with events.db() as c:
        got = c.execute("UPDATE pam_targets SET rotate_lease=? WHERE id=? AND "
                        "(rotate_lease IS NULL OR rotate_lease<?)",
                        (now, target_id, now - LEASE_SECONDS)).rowcount
    if not got:
        raise HTTPException(409, "rotasi server ini sedang berjalan")
    err = None
    out: dict = {}
    try:
        out = _rotate_once(target)
    except RotateError as exc:
        err = exc
    except Exception as exc:  # noqa: BLE001 - never let a bug skip the bookkeeping
        err = RotateError("internal", "kesalahan internal (%s)" % type(exc).__name__)
    finally:
        done = time.time()
        with events.db(write=True) as c:
            # the schedule may have changed meanwhile: read it again
            row = c.execute("SELECT rotate_schedule FROM pam_targets WHERE id=?", (target_id,)).fetchone()
            period = pam_access.ROTATE_SCHEDULES.get((row["rotate_schedule"] if row else "off") or "off", 0)
            nxt = None if not period else done + (period if err is None else min(RETRY_SECONDS, period))
            c.execute("UPDATE pam_targets SET rotate_lease=NULL, rotate_last_at=?, rotate_last_ok=?, "
                      "rotate_last_error=?, rotate_next_at=? WHERE id=?",
                      (done, int(err is None), err.message if err else "", nxt, target_id))
    pam_access.audit(actor, "PAM_PASSWORD_ROTATE", tenant, target=target["name"], target_id=target_id,
                     trigger=trigger, ok=err is None, step=err.step if err else "done",
                     error=err.message if err else "", recovered=bool(out.get("recovered")))
    if err:
        _alert(tenant, target, err)
        return {"ok": False, "error": err.message, "rotated_at": None, "next_at": nxt}
    return {"ok": True, "rotated_at": done, "next_at": nxt}


# ── scheduler ───────────────────────────────────────────────────────────────
def due(now: float | None = None) -> list[tuple[str, int]]:
    now = time.time() if now is None else now
    with events.db() as c:
        rows = c.execute(
            "SELECT tenant_id, id FROM pam_targets WHERE rotate_schedule IN ('weekly','monthly') "
            "AND rotate_next_at IS NOT NULL AND rotate_next_at<=? AND enabled=1 AND protocol='ssh' "
            "AND auth_kind='password' AND login_user<>'' "
            "AND (rotate_lease IS NULL OR rotate_lease<?) ORDER BY rotate_next_at",
            (now, now - LEASE_SECONDS)).fetchall()
    return [(r["tenant_id"], int(r["id"])) for r in rows]


def _run_due(jobs: list[tuple[str, int]]) -> None:
    for tenant, tid in jobs:
        if lifecycle.stopping():
            return
        try:
            rotate(tenant, tid, "scheduler", trigger="schedule")
        except HTTPException:
            continue  # changed meanwhile (removed, not applicable, already running)
        except Exception as exc:  # noqa: BLE001 - one bad target does not stop the others
            events.audit("scheduler", "PAM_ROTATE_ERROR", "#%s %s" % (tid, type(exc).__name__))


def scheduler_tick(now: float | None = None, wait: bool = False) -> dict:
    """Called by the ops scheduler. Starts one background run over the due targets unless
    one is still going; `wait` runs it here (tests)."""
    global _worker
    jobs = due(now)
    if not jobs:
        return {"ok": True, "due": 0}
    if wait:
        _run_due(jobs)
        return {"ok": True, "due": len(jobs)}
    with _worker_lock:
        if _worker is not None and _worker.is_alive():
            return {"ok": True, "due": len(jobs), "busy": True}
        _worker = threading.Thread(target=_run_due, args=(jobs,), daemon=True, name="pam-rotation")
        _worker.start()
    return {"ok": True, "due": len(jobs)}
