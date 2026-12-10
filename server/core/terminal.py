"""Web SSH Terminal TER-SCOPE — konsep shellinabox (shb), versi DEFENSIF.

Beda fundamental dari C2: terminal ini HANYA membuka shell ke node yang (a) sudah
ter-enroll di tabel `servers` DAN (b) host-nya lolos scope.enforce() (ROE). Tidak ada
reverse shell, tidak ada persistence, tidak ada listener — murni operator sah masuk
ke mesin yang memang milik satuan dan dalam Rules of Engagement. Setiap sesi
DIAUDIT (open/close, server, actor). Hanya untuk role operator ke atas.

Arsitektur: browser <-> WebSocket <-> FastAPI <-> Paramiko SSH channel (PTY).
"""
from __future__ import annotations

import asyncio
import os
import time
from concurrent.futures import ThreadPoolExecutor

from fastapi import HTTPException, WebSocket, WebSocketDisconnect

from . import access, auth, events, fleet, scope, web_session  # noqa: F401  (scope: enforced in fleet._server)

try:
    IDLE_SECONDS = max(60, int(os.environ.get("TERMINAL_IDLE_SECONDS", "1800")))
except ValueError:
    IDLE_SECONDS = 1800
_SEND_TIMEOUT = 30.0
_CHECK_SECONDS = 1.0  # how often an idle terminal looks at exit status and idle time
# Own pool: Paramiko and SQLite calls block, and a slow node must not use up the
# default executor either.
_pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="terminal")


async def _run(fn, *args):
    return await asyncio.get_running_loop().run_in_executor(_pool, fn, *args)


class _DataSignal:
    """Set by Paramiko's reader thread when the channel has data or was closed.
    (chan.fileno() would do the same but leaks two file descriptors per channel.)"""

    def __init__(self, chan) -> None:
        self._loop = asyncio.get_running_loop()
        self._event = asyncio.Event()
        chan.in_buffer.set_event(self)

    def set(self) -> None:
        try:
            self._loop.call_soon_threadsafe(self._event.set)
        except RuntimeError:  # loop already closed
            pass

    def clear(self) -> None:  # the buffer was emptied; the pump resets us itself
        pass

    def reset(self) -> None:
        self._event.clear()

    async def wait(self, timeout: float) -> None:
        try:
            await asyncio.wait_for(self._event.wait(), timeout)
        except asyncio.TimeoutError:
            pass


async def _pump_in(ws: WebSocket, chan, state: dict) -> str:
    """browser -> SSH. Returns why it stopped."""
    while True:
        try:
            data = await ws.receive_bytes()
        except (WebSocketDisconnect, RuntimeError):
            return "browser"
        state["last"] = time.monotonic()
        await _run(chan.sendall, data)


async def _pump_out(ws: WebSocket, chan, state: dict) -> str:
    """SSH -> browser. Returns why it stopped."""
    signal = _DataSignal(chan)
    while True:
        signal.reset()  # before the checks, so data arriving after them wakes us
        if chan.recv_ready():
            data = await _run(chan.recv, 65536)
            if not data:
                return "shell"
            state["last"] = time.monotonic()
            try:
                await ws.send_bytes(data)
            except (WebSocketDisconnect, RuntimeError):
                return "browser"
        elif chan.closed or chan.eof_received or chan.exit_status_ready():
            return "shell"
        elif time.monotonic() - state["last"] > IDLE_SECONDS:
            return "idle"
        else:
            await signal.wait(_CHECK_SECONDS)


async def _pump(ws: WebSocket, chan) -> str:
    """Run both directions until the first one stops, then cancel the other."""
    state = {"last": time.monotonic()}
    tasks = [asyncio.create_task(_pump_in(ws, chan, state)),
             asyncio.create_task(_pump_out(ws, chan, state))]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    return next(iter(done)).result()


def _lookup(token: str, server_id: int):
    """(user, server); user None = not logged in. Raises when the role may not use
    the terminal, or the server is unknown or outside the ROE."""
    who = auth.token_identity(token)
    if not who:
        return None, None
    access.check(who, access.OPS, platform=True)
    return who["username"], fleet._server(server_id)  # sudah panggil scope.enforce di dalam


def _open(actor: str, server: dict, cols: int, rows: int):
    events.audit(actor, "TERM_OPEN", f"server={server['name']} ({server['host']})")
    cli = fleet._client(server["host"], int(server["ssh_port"]), server["user"],
                        expected_fp=server.get("host_key_fp"))
    try:
        chan = cli.invoke_shell(term="xterm-256color", width=cols, height=rows)
        chan.settimeout(_SEND_TIMEOUT)
        return cli, chan
    except BaseException:
        cli.close()
        raise


def _close(actor: str, server: dict, cli, chan, why: str) -> None:
    for obj in (chan, cli):
        try:
            if obj is not None:
                obj.close()
        except Exception:
            pass
    events.audit(actor, "TERM_CLOSE", f"server={server['name']} ts={time.time():.0f} by={why}")


async def terminal_ws(ws: WebSocket, server_id: int, cols: int = 120, rows: int = 32) -> None:
    """Handler WebSocket /ws/terminal/{server_id}. Auth via cookie sesi."""
    await ws.accept()
    # Validasi token, server ada, dan host dalam ROE (defense-in-depth, sama seperti fleet).
    try:
        actor, server = await _run(_lookup, web_session.ws_token(ws), server_id)
    except HTTPException as e:
        await ws.close(code=4403, reason=str(e.detail)[:120])
        return
    except Exception as e:
        await ws.close(code=4403, reason=f"scope: {e}"[:120])
        return
    if not actor:
        await ws.close(code=4401, reason="unauthorized")
        return

    cli = chan = None
    why = "error"
    opening = asyncio.get_running_loop().run_in_executor(_pool, _open, actor, server, cols, rows)
    try:
        # shield: when this task is cancelled the thread still connects, and the
        # finally block below closes what it opened.
        cli, chan = await asyncio.shield(opening)
        why = await _pump(ws, chan)
        if why == "idle":
            await ws.send_bytes("\r\n[cakra] sesi ditutup: tidak ada aktivitas\r\n".encode())
    except Exception as e:
        await _run(events.audit, actor, "TERM_ERR", f"{server['name']}: {type(e).__name__}: {e}")
        try:
            await ws.send_bytes(f"\r\n[garuda] terminal error: {type(e).__name__}: {e}\r\n".encode())
        except Exception:
            pass
    finally:
        if cli is None and not opening.done():
            opening.add_done_callback(lambda f: f.exception() or _pool.submit(
                _close, actor, server, *f.result(), "cancelled"))
        else:
            _pool.submit(_close, actor, server, cli, chan, why)
        try:
            await ws.close()
        except Exception:
            pass
