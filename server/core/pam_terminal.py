"""Web terminal to a PAM target (CAKRA-29): browser <-> WebSocket <-> Cakra <-> SSH.

Differs from terminal.py (operators to enrolled fleet nodes with the panel key): here
any user with an approved request logs in with the secret stored for the target, only
inside the approved window, and every byte both ways is recorded (pam_access.Recorder).
The session ends by itself when the window ends, the request is revoked or cancelled,
or an admin stops it; the watchdog checks that every WATCH_SECONDS.

One approval = one session (CAKRA-51). A browser that closes the terminal on purpose
(close code 1000, the Tutup button) ends the session and uses up the request. Any other
loss of the socket (network drop, reload, closed tab) parks the session: the SSH shell
stays open, its output is still recorded and buffered, and for REATTACH_SECONDS the
same user may open /ws/pam/{request_id} again to get the same shell back. No re-attach
in time, an admin stop, a revoke, the window end or a logout end it for good. The parked
sessions live in this process only (Cakra runs as one process, see lifecycle.py), so a
server restart ends them too.
"""
from __future__ import annotations

import asyncio
import os
import time

from fastapi import WebSocket, WebSocketDisconnect

from . import auth, pam_access, terminal, web_session

WATCH_SECONDS = float(os.environ.get("PAM_WATCH_SECONDS", "2"))
_run = terminal._run
FULL = "RECORDING_FULL"  # end reason when the recording hit PAM_RECORDING_MAX_MB
REATTACH_SECONDS = float(os.environ.get("PAM_REATTACH_SECONDS", "90"))
DROPPED = "koneksi terputus"  # socket lost without a normal close: park, then maybe re-attach
CLOSED = "browser ditutup"    # the user closed the terminal: the session ends
BUFFER_MAX = 64 * 1024        # output kept while parked, replayed on re-attach


class _Live:
    """A running session of one request. handoff is a Future while it is parked: a
    re-attaching socket puts (ws, released) into it."""

    def __init__(self, sid: int, user_id: int) -> None:
        self.sid, self.user_id = sid, int(user_id)
        self.handoff: asyncio.Future | None = None
        self.buf = bytearray()
        self.kill = ""  # set when the re-attached socket's login ends


_LIVE: dict[int, _Live] = {}


def _client_ip(ws: WebSocket) -> str:
    return ws.client.host if ws.client else ""


def _open(target: dict, cols: int, rows: int):
    cli = pam_access.connect(target)
    try:
        chan = cli.invoke_shell(term="xterm-256color", width=cols, height=rows)
        chan.settimeout(terminal._SEND_TIMEOUT)
        return cli, chan
    except BaseException:
        cli.close()
        raise


def _close(cli, chan) -> None:
    for obj in (chan, cli):
        try:
            if obj is not None:
                obj.close()
        except Exception:
            pass


async def _pump(ws: WebSocket, chan, rec: pam_access.Recorder, sid: int, count: dict,
                live: _Live | None = None) -> str:
    state = {"last": time.monotonic()}

    async def into() -> str:
        while True:
            try:
                msg = await ws.receive()
            except WebSocketDisconnect as exc:
                return CLOSED if exc.code == 1000 else DROPPED
            except RuntimeError:
                return DROPPED
            if msg.get("type") == "websocket.disconnect":
                return CLOSED if msg.get("code") == 1000 else DROPPED
            data = msg.get("bytes")
            if data is None:
                text = msg.get("text") or ""
                if text.startswith("\x00resize:"):  # "\0resize:COLSxROWS" from the page
                    try:
                        c, r = (int(v) for v in text[8:].split("x", 1))
                        await _run(chan.resize_pty, max(20, min(c, 400)), max(5, min(r, 200)))
                    except ValueError:
                        pass
                    continue
                data = text.encode()
            state["last"] = time.monotonic()
            count["in"] += len(data)
            if not await _run(rec.event, "i", data):
                return FULL  # not recorded, so not sent
            await _run(chan.sendall, data)

    async def out() -> str:
        signal = terminal._DataSignal(chan)
        while True:
            signal.reset()
            if chan.recv_ready():
                data = await _run(chan.recv, 65536)
                if not data:
                    return "shell selesai"
                state["last"] = time.monotonic()
                count["out"] += len(data)
                if not await _run(rec.event, "o", data):
                    return FULL
                try:
                    await ws.send_bytes(data)
                except (WebSocketDisconnect, RuntimeError):
                    if live is not None:  # not seen by the user: replay it on re-attach
                        live.buf += data
                    return DROPPED
            elif chan.closed or chan.eof_received or chan.exit_status_ready():
                return "shell selesai"
            elif time.monotonic() - state["last"] > terminal.IDLE_SECONDS:
                return "tidak ada aktivitas"
            else:
                await signal.wait(terminal._CHECK_SECONDS)

    async def watch() -> str:
        while True:
            await asyncio.sleep(WATCH_SECONDS)
            if rec.full:
                return FULL
            if live is not None and live.kill:
                return live.kill
            why = await _run(pam_access.session_should_stop, sid)
            if why:
                return why

    tasks = [asyncio.create_task(f()) for f in (into, out, watch)]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    return next(iter(done)).result()


async def _say(ws: WebSocket, text: str) -> None:
    try:
        await ws.send_bytes(("\r\n[cakra] %s\r\n" % text).encode())
    except Exception:
        pass


async def _park(live: _Live, chan, rec: pam_access.Recorder, count: dict):
    """Hold a session whose browser went away. Returns (why, None) when it must end,
    or ("", (ws, released)) when the same user attached again in time."""
    if live.handoff is None:
        live.handoff = asyncio.get_running_loop().create_future()
    deadline = time.monotonic() + REATTACH_SECONDS
    try:
        while True:
            if live.handoff.done():
                return "", live.handoff.result()
            while chan.recv_ready():  # keep recording what the shell prints meanwhile
                data = await _run(chan.recv, 65536)
                if not data:
                    return "shell selesai", None
                count["out"] += len(data)
                if not await _run(rec.event, "o", data):
                    return FULL, None
                live.buf += data
                del live.buf[:-BUFFER_MAX]
            if chan.closed or chan.eof_received or chan.exit_status_ready():
                return "shell selesai", None
            if live.kill:
                return live.kill, None
            why = await _run(pam_access.session_should_stop, live.sid)
            if why:
                return why, None
            if time.monotonic() >= deadline:
                return "tidak tersambung lagi", None
            try:
                await asyncio.wait_for(asyncio.shield(live.handoff), 0.5)
            except asyncio.TimeoutError:
                pass
    finally:
        fut, live.handoff = live.handoff, None
        if fut is not None and not fut.done():
            fut.cancel()


async def _reattach(ws: WebSocket, live: _Live, who: dict, request_id: int, ip: str) -> None:
    """Hand this socket to the parked session and wait until it is done with it."""
    released = asyncio.get_running_loop().create_future()
    live.handoff.set_result((ws, released))
    await _run(lambda: pam_access.audit(who["username"], "PAM_SESSION_REATTACH", who["tenant_id"],
                                        ip=ip, session_id=live.sid, request_id=request_id))
    try:
        await released
    except asyncio.CancelledError:
        live.kill = "login dashboard berakhir"  # the owner ends the shell and the session
        raise
    try:
        await ws.close()
    except Exception:
        pass


async def pam_ws(ws: WebSocket, request_id: int, cols: int = 120, rows: int = 32) -> None:
    """WebSocket /ws/pam/{request_id}. Login from the session cookie."""
    await ws.accept()
    ip = _client_ip(ws)
    who = await _run(auth.token_identity, web_session.ws_token(ws))
    if not who:
        await ws.close(code=4401, reason="unauthorized")
        return
    live = _LIVE.get(request_id)
    if (live is not None and live.user_id == int(who["id"]) and live.handoff is not None
            and not live.handoff.done()):
        await _reattach(ws, live, who, request_id, ip)
        return
    try:
        req, target, claimed = await _run(pam_access.claim, who, request_id, ip)
    except (pam_access.NotReady, pam_access.Used) as exc:
        await _say(ws, str(exc))
        await ws.close(code=4403, reason=str(exc)[:120])
        return
    except pam_access.Denied as exc:
        await _say(ws, "akses ditolak: %s" % exc)
        await ws.close(code=4403, reason=str(exc)[:120])
        return
    cols, rows = max(20, min(int(cols), 400)), max(5, min(int(rows), 200))
    tenant = req["tenant_id"]
    try:
        cli, chan = await _run(_open, target, cols, rows)
    except Exception as exc:
        await _run(pam_access.release, request_id, claimed)
        await _run(lambda: pam_access.audit(
            who["username"], "PAM_LOGIN_FAILED", tenant, ip=ip, request_id=request_id,
            target=target["name"], error=type(exc).__name__))
        await _say(ws, "gagal masuk ke server: %s" % type(exc).__name__)
        await ws.close(code=4502, reason="login ke server gagal")
        return
    sid = None
    try:
        sid = await _run(pam_access.start_session, req, target, who, ip)
        rec = await _run(lambda: pam_access.Recorder(sid, cols, rows, {
            "title": "%s@%s" % (target["login_user"], target["name"]),
            "env": {"user": who["username"]}}))
    except Exception as exc:
        # CAKRA-84 (N26): no recording = no shell, and nothing may leak: close the SSH
        # connection and end the session row (or give the claim back when there is none)
        def undo(sid=sid, exc=exc) -> None:
            try:
                _close(cli, chan)
            finally:
                if sid is None:
                    pam_access.release(request_id, claimed)
                else:
                    pam_access.end_session(sid, "rekaman gagal dibuat: %s" % type(exc).__name__,
                                           0, 0)
        await _run(undo)
        await _say(ws, "sesi tidak dibuka: rekaman tidak bisa dibuat di server")
        await ws.close(code=4500, reason="rekaman gagal dibuat")
        return
    count, why = {"in": 0, "out": 0}, "error"
    live = _LIVE[request_id] = _Live(sid, who["id"])
    cur, released = ws, None
    try:
        await _say(cur, "sesi #%d ke %s direkam. Akses berakhir %s. Satu persetujuan = satu sesi." % (
            sid, target["name"], time.strftime("%d-%m-%Y %H:%M", time.localtime(req["end_at"]))))
        while True:
            why = await _pump(cur, chan, rec, sid, count, live)
            if why != DROPPED or REATTACH_SECONDS <= 0:
                break
            if released is not None:
                released.set_result(None)
                released = None
            live.handoff = asyncio.get_running_loop().create_future()  # re-attach open from now
            await _run(lambda: pam_access.audit(
                who["username"], "PAM_SESSION_DETACHED", tenant, ip=ip, session_id=sid,
                request_id=request_id, grace_seconds=REATTACH_SECONDS))
            why, handoff = await _park(live, chan, rec, count)
            if handoff is None:
                break
            cur, released = handoff
            await _say(cur, "tersambung lagi ke sesi #%d." % sid)
            if live.buf:
                await cur.send_bytes(bytes(live.buf))
                live.buf.clear()
        if why == FULL:
            await _say(cur, "Rekaman penuh, sesi ditutup")
        elif why not in (CLOSED, DROPPED, "tidak tersambung lagi"):
            await _say(cur, "sesi ditutup: %s" % why)
    except asyncio.CancelledError:
        why = "login dashboard berakhir"
        raise
    except Exception as exc:
        why = "error: %s" % type(exc).__name__
    finally:
        if _LIVE.get(request_id) is live:
            del _LIVE[request_id]
        if live.handoff is not None and not live.handoff.done():
            live.handoff.cancel()

        def cleanup(why=why) -> None:
            try:
                _close(cli, chan)
            finally:
                try:
                    rec.close()
                finally:
                    if why == FULL:
                        pam_access.audit(who["username"], "PAM_RECORDING_FULL", tenant, session_id=sid,
                                         request_id=request_id, target=target["name"],
                                         bytes_in=count["in"], bytes_out=count["out"])
                    pam_access.end_session(sid, why, count["in"], count["out"])
        # Shielded: a cancelled handler (logout, a closed socket) must still close
        # the SSH connection, seal the recording and end the session row.
        done = asyncio.ensure_future(_run(cleanup))
        try:
            await asyncio.shield(done)
        except asyncio.CancelledError:
            await asyncio.wait([done])  # finish the cleanup, then let the cancel go on
            raise
        finally:
            # a re-attached socket waits for this: the session row is closed by now
            if released is not None and not released.done():
                released.set_result(None)
        try:
            await ws.close()
        except Exception:
            pass
