"""Web terminal to a PAM target (CAKRA-29): browser <-> WebSocket <-> Cakra <-> SSH.

Differs from terminal.py (operators to enrolled fleet nodes with the panel key): here
any user with an approved request logs in with the secret stored for the target, only
inside the approved window, and every byte both ways is recorded (pam_access.Recorder).
The session ends by itself when the window ends, the request is revoked or cancelled,
or an admin stops it; the watchdog checks that every WATCH_SECONDS.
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


async def _pump(ws: WebSocket, chan, rec: pam_access.Recorder, sid: int, count: dict) -> str:
    state = {"last": time.monotonic()}

    async def into() -> str:
        while True:
            try:
                msg = await ws.receive()
            except (WebSocketDisconnect, RuntimeError):
                return "browser ditutup"
            if msg.get("type") == "websocket.disconnect":
                return "browser ditutup"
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
                    return "browser ditutup"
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


async def pam_ws(ws: WebSocket, request_id: int, cols: int = 120, rows: int = 32) -> None:
    """WebSocket /ws/pam/{request_id}. Login from the session cookie."""
    await ws.accept()
    ip = _client_ip(ws)
    who = await _run(auth.token_identity, web_session.ws_token(ws))
    if not who:
        await ws.close(code=4401, reason="unauthorized")
        return
    try:
        req, target = await _run(pam_access.check_login, who, request_id, ip)
    except pam_access.NotReady as exc:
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
        await _run(lambda: pam_access.audit(
            who["username"], "PAM_LOGIN_FAILED", tenant, ip=ip, request_id=request_id,
            target=target["name"], error=type(exc).__name__))
        await _say(ws, "gagal masuk ke server: %s" % type(exc).__name__)
        await ws.close(code=4502, reason="login ke server gagal")
        return
    sid = await _run(pam_access.start_session, req, target, who, ip)
    rec = await _run(lambda: pam_access.Recorder(sid, cols, rows, {
        "title": "%s@%s" % (target["login_user"], target["name"]), "env": {"user": who["username"]}}))
    count, why = {"in": 0, "out": 0}, "error"
    try:
        await _say(ws, "sesi #%d ke %s direkam. Akses berakhir %s." % (
            sid, target["name"], time.strftime("%d-%m-%Y %H:%M", time.localtime(req["end_at"]))))
        why = await _pump(ws, chan, rec, sid, count)
        if why == FULL:
            await _say(ws, "Rekaman penuh, sesi ditutup")
        elif why not in ("browser ditutup",):
            await _say(ws, "sesi ditutup: %s" % why)
    except asyncio.CancelledError:
        why = "login dashboard berakhir"
        raise
    except Exception as exc:
        why = "error: %s" % type(exc).__name__
    finally:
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
        try:
            await ws.close()
        except Exception:
            pass
