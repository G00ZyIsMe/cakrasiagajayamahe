"""CAKRA-51: one approved access request opens exactly one terminal session.

- a second open while the session runs is refused, and so is any open after it ended
  ("Akses ini sudah dipakai. Ajukan permintaan baru."); the request shows status 'used'
- of opens at the same moment exactly one wins (atomic claim)
- a login to the server that fails does not use the approval up
- a dropped browser connection parks the session: the same user re-attaches to the same
  shell within PAM_REATTACH_SECONDS; nobody else can, and after the grace it is used up
- the window end still refuses an unused approval, and the session is still recorded

Run from the project root:
    PYTHONPATH=. python3 server/core/tests/test_cakra51_one_session.py
"""
from __future__ import annotations

import contextlib
import threading
import time
import traceback

import anyio.from_thread
from starlette.websockets import WebSocketDisconnect

from server.core.tests import test_pam_access as T  # noqa: E402 - sets DATA_DIR and the fake SSH
from server.core import events, pam_access, pam_terminal  # noqa: E402

client = T.client


def _approved(who: str = "ss-fikri") -> dict:
    req = T._ask(who=who)
    assert T._decide(req["id"], "danunit1").status_code == 200
    return req


def _refusal(rid: int, who: str = "ss-fikri") -> tuple[int | None, str]:
    """(close code, close reason) of a refused open."""
    try:
        with T._ws(rid, who) as ws:
            while True:
                ws.receive_bytes()
    except WebSocketDisconnect as exc:
        return exc.code, exc.reason or ""


def _mine(rid: int) -> dict:
    rows = client.get("/api/pam/requests?scope=mine", headers=T._head("ss-fikri")).json()["requests"]
    return next(r for r in rows if r["id"] == rid)


def _sessions(rid: int) -> list[dict]:
    rows = client.get("/api/pam/sessions", headers=T._ids["admin"]).json()["sessions"]
    return [s for s in rows if s["request_id"] == rid]


def _wait_ended(rid: int) -> dict:
    for _ in range(100):
        s = _sessions(rid)
        if s and all(x["ended_at"] for x in s) and _mine(rid)["status"] != "approved":
            return s[0]
        time.sleep(0.1)
    raise AssertionError(_sessions(rid))


def _leave(ws, rid: int) -> dict:
    """Close like the Tutup button (1000) and wait until the session row is closed. Only
    then leave the socket context: its exit cancels the handler and stops the test loop,
    which in a test could drop the cleanup that a real server would still run."""
    ws.close(1000)
    return _wait_ended(rid)


@contextlib.contextmanager
def _one_loop():
    """All sockets on one event loop, like uvicorn: a re-attach hands its socket to
    the handler that owns the parked shell, so both must share the loop."""
    with anyio.from_thread.start_blocking_portal() as portal:
        client.portal = portal
        try:
            yield
        finally:
            client.portal = None


def _drop(ws) -> None:
    """The browser's network goes away: no normal close (1006), the test never exits
    the socket context (which would cancel the handler like a server shutdown)."""
    ws.send({"type": "websocket.disconnect", "code": 1006})


def test_second_open_refused_and_used_after_end():
    T._setup()
    req = _approved()
    assert _mine(req["id"])["phase"] == "active"
    with T._ws(req["id"], "ss-fikri") as ws:
        T._read_until(ws, b"$ ")
        # a second terminal for the same approval while the first is open
        code, reason = _refusal(req["id"])
        assert code == 4403 and reason == pam_access.IN_USE, (code, reason)
        assert _mine(req["id"])["phase"] == "in_session"
        ws.send_bytes(b"whoami\r")
        T._read_until(ws, b"out:whoami")
        ws.send_bytes(b"exit\r")
        T._read_until(ws, b"sesi ditutup")
    s = _wait_ended(req["id"])
    assert s["has_recording"] and s["end_reason"] == "shell selesai", s
    view = _mine(req["id"])
    assert view["status"] == "used" and view["phase"] == "used" and view["used_at"], view
    code, reason = _refusal(req["id"])
    assert code == 4403 and reason == pam_access.USED, (code, reason)
    assert len(_sessions(req["id"])) == 1
    # used up: nothing left to cancel or revoke
    assert client.post("/api/pam/requests/%d/cancel" % req["id"], headers=T._head("ss-fikri")).status_code == 409
    whys = [r["detail"]["why"] for r in pam_access.audit_log("default", limit=1000)
            if r["action"] == "PAM_LOGIN_DENIED" and r["detail"].get("request_id") == req["id"]]
    assert pam_access.USED in whys and pam_access.IN_USE in whys, whys


def test_closing_on_purpose_uses_the_approval():
    T._setup()
    req = _approved()
    with T._ws(req["id"], "ss-fikri") as ws:
        T._read_until(ws, b"$ ")
        s = _leave(ws, req["id"])  # close 1000, as the Tutup button does
    assert s["end_reason"] == pam_terminal.CLOSED, s
    assert _refusal(req["id"])[1] == pam_access.USED


def test_concurrent_claims_one_wins():
    T._setup()
    req = _approved()
    who = T._user("ss-fikri")
    gate, won, lost = threading.Barrier(8), [], []

    def go():
        gate.wait()
        try:
            won.append(pam_access.claim(who, req["id"]))
        except pam_access.Used:
            lost.append(1)

    threads = [threading.Thread(target=go) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(won) == 1 and len(lost) == 7, (won, lost)


def test_concurrent_sockets_one_wins():
    T._setup()
    req = _approved()
    out: list = []

    def open_one():
        try:
            with T._ws(req["id"], "ss-fikri") as ws:
                T._read_until(ws, b"$ ")
                out.append("open")
                time.sleep(1.0)  # hold it while the other one tries
                _leave(ws, req["id"])
        except WebSocketDisconnect as exc:
            out.append((exc.code, exc.reason))
        except AssertionError as exc:  # refused after a [cakra] line
            out.append(("refused", str(exc)))

    threads = [threading.Thread(target=open_one) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert out.count("open") == 1, out
    assert len(_sessions(req["id"])) == 1


def test_failed_server_login_keeps_the_approval():
    T._setup()
    T.SSH.password = "diganti-di-server"
    try:
        req = _approved()
        assert T._refused(req["id"], "ss-fikri") == 4502
    finally:
        T.SSH.password = T.SECRET
    view = _mine(req["id"])
    assert view["status"] == "approved" and not view["used_at"] and view["phase"] == "active", view
    with T._ws(req["id"], "ss-fikri") as ws:  # the one session still works
        T._read_until(ws, b"$ ")
        _leave(ws, req["id"])
    assert _refusal(req["id"])[1] == pam_access.USED


def test_window_end_still_applies():
    T._setup()
    req = _approved()
    with events.db() as c:
        c.execute("UPDATE pam_requests SET end_at=? WHERE id=?", (time.time() - 1, req["id"]))
    code, reason = _refusal(req["id"])
    assert code == 4403 and "berakhir" in reason, (code, reason)
    assert not _sessions(req["id"])
    with events.db() as c:
        assert c.execute("SELECT used_at FROM pam_requests WHERE id=?", (req["id"],)).fetchone()[0] is None


def test_dropped_connection_reattaches_same_shell():
    T._setup()
    req = _approved()
    with _one_loop():
        first = T._ws(req["id"], "ss-fikri").__enter__()
        T._read_until(first, b"$ ")
        first.send_bytes(b"echo satu\r")
        T._read_until(first, b"out:echo satu")
        _drop(first)
        time.sleep(0.5)
        assert _mine(req["id"])["phase"] == "in_session"
        # someone else cannot take the parked session
        assert _refusal(req["id"], "pns-ani")[0] == 4403
        with T._ws(req["id"], "ss-fikri") as again:
            T._read_until(again, b"tersambung lagi")
            again.send_bytes(b"echo dua\r")
            T._read_until(again, b"out:echo dua")
            s = _leave(again, req["id"])
        try:
            first.__exit__(None, None, None)
        except Exception:  # noqa: BLE001 - its handler already ended
            pass
    assert len(_sessions(req["id"])) == 1, _sessions(req["id"])
    assert s["has_recording"], s
    text = pam_access.read_recording("default", s["id"], "aud")
    assert "echo satu" in text and "echo dua" in text
    acts = T._actions(request_id=req["id"])
    assert {"PAM_SESSION_DETACHED", "PAM_SESSION_REATTACH"} <= set(acts), acts
    assert _mine(req["id"])["status"] == "used"
    assert _refusal(req["id"])[1] == pam_access.USED


def test_no_reattach_after_the_grace():
    T._setup()
    req = _approved()
    old = pam_terminal.REATTACH_SECONDS
    pam_terminal.REATTACH_SECONDS = 1
    try:
        with _one_loop():
            first = T._ws(req["id"], "ss-fikri").__enter__()
            T._read_until(first, b"$ ")
            _drop(first)
            s = _wait_ended(req["id"])
            try:
                first.__exit__(None, None, None)
            except Exception:  # noqa: BLE001
                pass
    finally:
        pam_terminal.REATTACH_SECONDS = old
    assert s["end_reason"] == "tidak tersambung lagi", s
    assert _mine(req["id"])["status"] == "used"
    assert _refusal(req["id"])[1] == pam_access.USED


def test_admin_stop_while_parked_ends_it():
    T._setup()
    req = _approved()
    with _one_loop():
        first = T._ws(req["id"], "ss-fikri").__enter__()
        T._read_until(first, b"$ ")
        _drop(first)
        time.sleep(0.3)
        sid = _sessions(req["id"])[0]["id"]
        assert client.post("/api/pam/sessions/%d/stop" % sid, headers=T._ids["admin"]).status_code == 200
        s = _wait_ended(req["id"])
        try:
            first.__exit__(None, None, None)
        except Exception:  # noqa: BLE001
            pass
    assert s["end_reason"] == "dihentikan admin", s
    assert _refusal(req["id"])[1] == pam_access.USED


def test_restart_uses_up_claimed_requests():
    T._setup()
    req = _approved()
    fresh = _approved()
    with events.db() as c:  # claimed, then the server died before the session ended
        c.execute("UPDATE pam_requests SET used_at=? WHERE id=?", (time.time(), req["id"]))
    pam_access.init_db()
    assert _mine(req["id"])["status"] == "used"
    assert _mine(fresh["id"])["status"] == "approved"  # never opened: keeps its one use


def test_upgrade_uses_up_old_approvals_that_had_a_session():
    """A database from before CAKRA-51: approved requests that already opened a terminal
    are used up; approved requests never opened keep working once."""
    T._setup()
    opened, unused = _approved(), _approved()
    with T._ws(opened["id"], "ss-fikri") as ws:
        T._read_until(ws, b"$ ")
        _leave(ws, opened["id"])
    with events.db() as c:
        c.execute("UPDATE pam_requests SET status='approved', used_at=NULL WHERE id=?", (opened["id"],))
        c.execute("ALTER TABLE pam_requests DROP COLUMN used_at")
    pam_access.init_db()
    assert _mine(opened["id"])["status"] == "used"
    assert _mine(unused["id"])["status"] == "approved" and not _mine(unused["id"])["used_at"]
    with T._ws(unused["id"], "ss-fikri") as ws:
        T._read_until(ws, b"$ ")
        _leave(ws, unused["id"])
    assert _refusal(unused["id"])[1] == pam_access.USED


def main() -> int:
    T._boot()
    failed = 0
    try:
        for name, fn in list(globals().items()):
            if not name.startswith("test_") or not callable(fn):
                continue
            try:
                fn()
                print("PASS", name)
            except Exception:  # noqa: BLE001
                failed += 1
                print("FAIL", name)
                traceback.print_exc()
    finally:
        T.SSH.close()
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
