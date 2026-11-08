"""Web SSH Terminal TER-SCOPE — konsep shellinabox (shb), versi DEFENSIF.

Beda fundamental dari C2: terminal ini HANYA membuka shell ke node yang (a) sudah
ter-enroll di tabel `servers` DAN (b) host-nya lolos scope.enforce() (ROE). Tidak ada
reverse shell, tidak ada persistence, tidak ada listener — murni operator sah masuk
ke mesin yang memang milik satuan dan dalam Rules of Engagement. Setiap sesi
DIAUDIT (open/close, server, actor). Butuh token auth (require_ws_auth).

Arsitektur: browser <-> WebSocket <-> FastAPI <-> Paramiko SSH channel (PTY).
"""
from __future__ import annotations

import asyncio
import time

from fastapi import WebSocket, WebSocketDisconnect

from . import auth, events, fleet, scope


async def _pump_in(ws: WebSocket, chan, server_name: str) -> None:
    """browser -> SSH. Diakhiri saat WS putus."""
    try:
        while True:
            data = await ws.receive_bytes()
            chan.send(data)
    except WebSocketDisconnect:
        pass
    except Exception as e:
        events.audit("terminal", "TERM_IN_ERR", f"{server_name}: {type(e).__name__}")


async def _pump_out(ws: WebSocket, chan, server_name: str) -> None:
    """SSH -> browser. Berhenti bersih saat WS putus (bukan error)."""
    try:
        while True:
            if chan.recv_ready():
                data = chan.recv(65536)
                if not data:
                    break
                await ws.send_bytes(data)
            elif chan.exit_status_ready():
                break
            else:
                await asyncio.sleep(0.02)
    except (WebSocketDisconnect, RuntimeError, asyncio.CancelledError):
        pass  # WS ditutup client — normal, bukan error
    except Exception as e:
        events.audit("terminal", "TERM_OUT_ERR", f"{server_name}: {type(e).__name__}")


async def terminal_ws(ws: WebSocket, server_id: int, cols: int = 120, rows: int = 32) -> None:
    """Handler WebSocket /ws/terminal/{server_id}. Auth via query ?token=."""
    await ws.accept()
    token = ws.query_params.get("token", "")
    if not auth.validate_token(token):
        await ws.close(code=4401, reason="unauthorized")
        return
    # Validasi server ada + host dalam ROE (defense-in-depth, sama seperti fleet).
    try:
        server = fleet._server(server_id)  # sudah panggil scope.enforce di dalam
    except Exception as e:
        await ws.close(code=4403, reason=f"scope: {e}")
        return

    cli = None
    chan = None
    events.audit("terminal", "TERM_OPEN", f"server={server['name']} ({server['host']}) actor=panel")
    try:
        cli = fleet._client(server["host"], int(server["ssh_port"]), server["user"],
                            expected_fp=server.get("host_key_fp"))
        chan = cli.invoke_shell(term="xterm-256color", width=cols, height=rows)
        chan.settimeout(0.0)
        await asyncio.gather(_pump_in(ws, chan, server["name"]),
                             _pump_out(ws, chan, server["name"]))
    except Exception as e:
        events.audit("terminal", "TERM_ERR", f"{server['name']}: {type(e).__name__}: {e}")
        try:
            await ws.send_text(f"\r\n[garuda] terminal error: {type(e).__name__}: {e}\r\n")
        except Exception:
            pass
    finally:
        if chan is not None:
            try:
                chan.close()
            except Exception:
                pass
        if cli is not None:
            try:
                cli.close()
            except Exception:
                pass
        events.audit("terminal", "TERM_CLOSE", f"server={server['name']} ts={time.time():.0f}")
        try:
            await ws.close()
        except Exception:
            pass
