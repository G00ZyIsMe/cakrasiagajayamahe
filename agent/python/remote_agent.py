#!/usr/bin/env python3
"""Remote-assist channel for the Cakra endpoint agent.

Keeps one authenticated WebSocket open to /ws/dlp/remote/agent and services
the narrow command set the server exposes: snapshot, frame, processes,
connections, chat. No shell, file transfer, input injection, or persistence
beyond the operator-installed scheduled task.

Consent rules:
  - The server decides per session (from the operator's role) whether the
    employee is asked ("ask") or only shown the bar ("direct"). Anything that is
    not exactly "direct" is "ask". There is no option, environment variable or
    config key here that skips the question or the bar.
  - ask: a session starts only after the employee clicks accept in consent_ui.
  - direct: no dialog, but the bar with the operator name and the end button is
    on screen before the agent tells the server, so before any snapshot, frame
    or list is taken. The employee gets a notice and can end it at any time.
  - Both the dialog and the notice say that live view and snapshots are
    stored on the server (2.5.0); the accept carries recording_notice=true.
  - Commands run only for sessions accepted in this process (self.accepted)
    while the bar with the end button is on screen. What the server says about
    a session is not enough.
  - A lost connection ends every session. The operator has to ask again.

Linux (CAKRA-87): same flow on X11 (mss + Tk). The agent reports
X-Cakra-Remote-Screen; on Wayland, without a display or without tkinter it
declines every request before any dialog.

Threads: the socket and all state belong to the thread in run(). consent_ui
calls back from its own thread through self.inbox; the only direct change it
makes is user_end(), which takes the permission away at once.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import io
import itertools
import json
import logging
import logging.handlers
import os
import queue
import random
import socket
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlsplit, urlunsplit

try:
    import websocket
except ImportError:  # main() reports it
    websocket = None

import consent_ui
import panel_tls

VERSION = "2.13.0"
_DEFAULT_WS_PATH = "/ws/dlp/remote/agent"
_LOG = logging.getLogger("cakra.remote")
_MUTEX_HANDLE = None
_LOCK_FILE = None

POLL_SECONDS = 0.5      # how long recv waits before answers and deadlines are looked at
SEND_TIMEOUT = 60.0
MAX_DIALOGS = 3
ASK_SECONDS = (5, 300)
SESSION_SECONDS = (60, 1800)
EXTENSION_MAX = 600
REFUSED = "ditolak: pengguna belum menyetujui sesi ini di endpoint"


def single_instance(state_dir: Path) -> bool:
    """One remote process per desktop; duplicate tokens are rejected by the server."""
    global _MUTEX_HANDLE, _LOCK_FILE
    if os.name == "nt":
        import ctypes
        handle = ctypes.windll.kernel32.CreateMutexW(None, False, "Local\\CakraDlpRemoteAgent")
        if not handle:
            return True
        if ctypes.windll.kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
            ctypes.windll.kernel32.CloseHandle(handle)
            return False
        _MUTEX_HANDLE = handle
        return True
    import fcntl
    lock_path = state_dir / ".remote.lock"
    fh = lock_path.open("w")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        return False
    _LOCK_FILE = fh
    return True


def _resolve(path_value: str, base: Path) -> Path:
    p = Path(os.path.expandvars(os.path.expanduser(str(path_value or "."))))
    return p if p.is_absolute() else (base / p).resolve()


def load_config(path: str) -> dict:
    cfg_path = Path(path).expanduser().resolve()
    with cfg_path.open("r", encoding="utf-8-sig") as fh:
        cfg = json.load(fh)
    if not isinstance(cfg, dict):
        raise ValueError("config harus objek JSON")
    cfg["_config_path"] = str(cfg_path)
    cfg["_base_dir"] = str(cfg_path.parent)
    return cfg


def setup_logging(cfg: dict) -> None:
    base = Path(cfg["_base_dir"])
    state_dir = _resolve(cfg.get("agent_state_dir") or "./state", base)
    state_dir.mkdir(parents=True, exist_ok=True)
    log_path = state_dir / "remote_agent.log"
    _LOG.setLevel(logging.INFO)
    _LOG.handlers[:] = []
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    fh = logging.handlers.RotatingFileHandler(
        log_path, maxBytes=2 * 1024 * 1024, backupCount=2, encoding="utf-8")
    fh.setFormatter(fmt)
    _LOG.addHandler(fh)
    if sys.stderr is not None:
        sh = logging.StreamHandler()
        sh.setFormatter(fmt)
        _LOG.addHandler(sh)


def ws_url(panel_url: str) -> str:
    parts = urlsplit(panel_url.rstrip("/"))
    scheme = "wss" if parts.scheme == "https" else "ws"
    return urlunsplit((scheme, parts.netloc, _DEFAULT_WS_PATH, "", ""))


def _dpi_aware() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        try:
            import ctypes
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def _capture_jpeg(quality: int) -> bytes:
    from PIL import Image
    try:
        import mss
        factory = getattr(mss, "MSS", None) or mss.mss
        with factory() as sct:
            monitor = sct.monitors[0]
            shot = sct.grab(monitor)
            img = Image.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")
    except Exception:
        from PIL import ImageGrab
        img = ImageGrab.grab(all_screens=True)
    if img.mode != "RGB":
        img = img.convert("RGB")
    out = io.BytesIO()
    img.save(out, format="JPEG", quality=max(20, min(90, int(quality))), optimize=True)
    return out.getvalue()


def _process_rows(limit: int = 400) -> list[dict]:
    import psutil
    rows: list[dict] = []
    attrs = ["pid", "name", "username", "status", "cpu_percent", "memory_info", "create_time"]
    for proc in psutil.process_iter(attrs, ad_value=None):
        try:
            info = proc.info
            mem = info.get("memory_info")
            rows.append({
                "pid": int(info.get("pid") or 0),
                "name": str(info.get("name") or ""),
                "user": str(info.get("username") or ""),
                "status": str(info.get("status") or ""),
                "cpu": float(info.get("cpu_percent") or 0.0),
                "mem_mb": round(float(getattr(mem, "rss", 0) or 0) / 1048576.0, 1),
                "started": float(info.get("create_time") or 0.0),
            })
            if len(rows) >= limit:
                break
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return rows


def _connection_rows(limit: int = 500) -> list[dict]:
    import psutil
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        conns = []
    rows: list[dict] = []
    for conn in conns:
        laddr = conn.laddr
        raddr = conn.raddr
        rows.append({
            "pid": int(conn.pid or 0),
            "status": str(conn.status or ""),
            "laddr": ("%s:%s" % (getattr(laddr, "ip", ""), getattr(laddr, "port", ""))) if laddr else "",
            "raddr": ("%s:%s" % (getattr(raddr, "ip", ""), getattr(raddr, "port", ""))) if raddr else "",
            "family": "inet6" if getattr(conn, "family", None) == socket.AF_INET6 else "inet",
            "type": "tcp" if getattr(conn, "type", None) == socket.SOCK_STREAM else "udp",
        })
        if len(rows) >= limit:
            break
    return rows


def _number(value, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _clamp(value: float, limits: tuple) -> float:
    return max(limits[0], min(limits[1], value))


@dataclass(eq=False)
class Session:
    """One request: waiting for the employee (asks) or accepted (accepted)."""
    sid: str
    key: str            # for consent_ui; a repeated request gets a new one
    actor: str
    mode: str           # "ask" or "direct", as the server said
    until: float        # monotonic: answer deadline, then end of the session
    seconds: float      # session length the employee was told
    confirmed: bool = False
    extended: bool = False


# ── Linux (CAKRA-87) ───────────────────────────────────────────────────────
# X11: mss memotret layar, dialog/bar Tk seperti Windows. Wayland: tangkapan
# layar hanya lewat portal ScreenCast (pengguna memilih layar setiap sesi,
# butuh PipeWire/GStreamer); belum didukung, jadi setiap permintaan ditolak
# dengan alasan yang jelas dan panel menandai PC ini.
def linux_screen() -> str:
    try:
        import linux_desktop
        linux_desktop.ensure_x_env()
        return linux_desktop.remote_screen()
    except Exception:  # noqa: BLE001
        return "unavailable:error"


def linux_screen_reason(screen: str) -> str:
    try:
        import linux_desktop
        why = linux_desktop.REMOTE_REASONS.get(str(screen).split(":", 1)[-1], "")
    except Exception:  # noqa: BLE001
        why = ""
    return "remote tidak tersedia di PC ini: %s" % (why or screen)


class RemoteAgent:
    def __init__(self, cfg: dict, ui):
        self.cfg = cfg
        self.ui = ui
        self.panel_url = str(cfg.get("panel_url") or "").strip().rstrip("/")
        self.token = str(cfg.get("remote_token") or "").strip()
        self.hostname = str(cfg.get("agent_host") or socket.gethostname() or "endpoint")
        self.heartbeat = max(10, min(60, int(cfg.get("remote_heartbeat") or 25)))
        self.quality = max(20, min(90, int(cfg.get("remote_quality") or 60)))
        self.state_dir = _resolve(cfg.get("agent_state_dir") or "./state", Path(cfg["_base_dir"]))
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.user = _user_name()
        self.asks: dict[str, Session] = {}
        self.accepted: dict[str, Session] = {}
        self.declined: set[str] = set()
        self.to_end: dict[str, str] = {}   # sid -> reason, sent once connected
        self.inbox: queue.Queue = queue.Queue()
        self._keys = itertools.count(1)
        self._online = False               # hello received on this connection
        self._stop = False
        self._warned = False
        self.screen = linux_screen() if sys.platform.startswith("linux") else "ok"

    # ── connection ──────────────────────────────────────────────────────────
    def _headers(self) -> list[str]:
        out = [
            "Authorization: Bearer %s" % self.token,
            "X-Cakra-Host: %s" % quote(self.hostname, safe=""),
            "User-Agent: CakraDlpRemote/%s" % VERSION,
        ]
        if sys.platform.startswith("linux"):  # CAKRA-87: panel menandai PC tanpa layar
            out.append("X-Cakra-Remote-Screen: %s" % self.screen)
        return out

    def _warn(self, text: str) -> None:
        if not self._warned:
            _LOG.warning(text)

    def _connect(self):
        # As in the PowerShell agent, verify_tls=false (an old default) is not
        # enough to switch the check off here; insecure_tls is.
        insecure = panel_tls.flag(self.cfg, "insecure_tls", False)
        if not insecure and not panel_tls.flag(self.cfg, "verify_tls", True):
            self._warn("verify_tls=false diabaikan oleh remote assist; sertifikat tetap diperiksa. "
                       "Pakai tls_pin_sha256 untuk sertifikat self-signed.")
        ctx = panel_tls.context(self.cfg, self.panel_url, not insecure, self._warn)
        self._warned = True
        _LOG.info("connecting %s as %s", ws_url(self.panel_url), self.hostname)
        return websocket.create_connection(
            ws_url(self.panel_url), header=self._headers(), timeout=20,
            sslopt={"context": ctx} if ctx else None,
            http_no_proxy=[urlsplit(self.panel_url).hostname or ""],
            redirect_limit=0)  # a redirect would carry the token to another host

    def _send(self, ws, msg: dict) -> None:
        ws.settimeout(SEND_TIMEOUT)
        try:
            ws.send(json.dumps(msg, separators=(",", ":"), ensure_ascii=False))
        finally:
            ws.settimeout(POLL_SECONDS)

    # ── consent ─────────────────────────────────────────────────────────────
    def _request(self, ws, msg: dict) -> None:
        sid = str(msg.get("session_id") or msg.get("id") or "")
        if not sid or sid in self.asks or sid in self.accepted:
            return
        if sid in self.declined:  # answered before, the server did not get it
            self._answer(ws, sid, "deny")
            return
        if len(self.asks) >= MAX_DIALOGS:
            self._decline(ws, sid, "terlalu banyak permintaan")
            return
        if self.screen != "ok":  # CAKRA-87: Linux tanpa layar yang bisa dilihat
            self._decline(ws, sid, linux_screen_reason(self.screen))
            return
        # consent_seconds comes from newer servers. deadline is server time and
        # only as good as the clock of this PC, the server enforces it anyway.
        left = _number(msg.get("consent_seconds"), 0)
        if left <= 0:
            left = _number(msg.get("deadline") or msg.get("consent_deadline"), 0) - time.time()
        if left <= 0:
            left = 60
        left = _clamp(left, ASK_SECONDS)
        mode = "direct" if str(msg.get("mode") or "").strip().lower() == "direct" else "ask"
        ask = Session(sid=sid, key="%s:%d" % (sid, next(self._keys)),
                      actor=str(msg.get("actor") or ""), mode=mode,
                      until=time.monotonic() + left,
                      seconds=_clamp(_number(msg.get("session_seconds"), 600), SESSION_SECONDS))
        self.asks[sid] = ask
        _LOG.info("consent %s session=%s", "bar shown (direct)" if mode == "direct" else "asked",
                  sid)
        try:
            show = self.ui.show if mode == "direct" else self.ui.ask
            show(ask.key, {"actor": ask.actor, "purpose": str(msg.get("purpose") or ""),
                           "session_seconds": ask.seconds, "mode": mode}, left,
                 lambda yes, why="": self.inbox.put(("answer", ask, yes, why)),
                 lambda: self.user_end(ask))
        except Exception as exc:
            self.asks.pop(sid, None)
            self._decline(ws, sid, "dialog gagal: %s" % exc)

    def _answered(self, ws, ask: Session, yes, why: str) -> None:
        if self.asks.get(ask.sid) is not ask:  # cancelled, timed out or asked anew
            self.ui.hide(ask.key)
            return
        del self.asks[ask.sid]
        if yes is not True or time.monotonic() >= ask.until or not self.ui.indicator_ok(ask.key):
            self.ui.hide(ask.key)
            self._decline(ws, ask.sid, why if yes is not True else "terlambat atau indikator hilang")
            return
        ask.until = time.monotonic() + ask.seconds
        self.accepted[ask.sid] = ask
        self._answer(ws, ask.sid, "accept", ask.mode)

    def _decline(self, ws, sid: str, why: str) -> None:
        self.declined.add(sid)
        _LOG.info("consent declined session=%s (%s)", sid, why)
        self._answer(ws, sid, "deny")

    def _answer(self, ws, sid: str, decision: str, mode: str = "") -> None:
        msg = {"type": "consent", "session_id": sid, "decision": decision, "user": self.user}
        if mode:  # only _answered() passes it, after indicator_ok()
            # recording_notice: the dialog (ask) or the notice (direct) told the
            # employee that live view is recorded (2.5.0); the server records
            # live view only for sessions that carry it.
            msg.update(mode=mode, indicator=True, recording_notice=True)
        self._send(ws, msg)
        _LOG.info("consent %s sent session=%s mode=%s", decision, sid, mode or "-")

    # ── end of a session ────────────────────────────────────────────────────
    def user_end(self, ask: Session) -> None:
        """The end button. Called from the UI thread."""
        if self.accepted.get(ask.sid) is ask:
            self.accepted.pop(ask.sid, None)
            self.to_end[ask.sid] = "diakhiri oleh pengguna endpoint"
            self.ui.hide(ask.key)

    def _end(self, sid: str, why: str = "", tell: bool = True) -> None:
        waiting = self.asks.pop(sid, None)
        if waiting:
            self.ui.cancel(waiting.key)
        ask = self.accepted.pop(sid, None)
        if ask:
            self.ui.hide(ask.key)
            _LOG.info("session ended session=%s %s", sid, why)
        if tell:
            self.to_end.setdefault(sid, why)

    def _allowed(self, sid: str) -> Session | None:
        ask = self.accepted.get(sid)
        if ask and time.monotonic() < ask.until and self.ui.indicator_ok(ask.key):
            return ask
        return None

    def _housekeeping(self, ws) -> None:
        while True:
            try:
                kind, *args = self.inbox.get_nowait()
            except queue.Empty:
                break
            if kind == "answer":
                self._answered(ws, *args)
            else:  # chat shown or not
                msg, shown = args
                self._result(ws, msg, error="" if shown else "pesan tidak dapat ditampilkan")
        now = time.monotonic()
        for ask in list(self.asks.values()):
            if now >= ask.until + 2:  # the dialog should have answered by now
                self.asks.pop(ask.sid, None)
                self.ui.cancel(ask.key)
                self._decline(ws, ask.sid, "waktu habis")
        for sid in list(self.accepted):
            if not self._allowed(sid):
                self._end(sid, "waktu sesi habis atau indikator hilang")
        while self._online and self.to_end:
            sid = next(iter(self.to_end))
            self._send(ws, {"type": "end", "session_id": sid, "user": self.user,
                            "reason": self.to_end[sid]})
            self.to_end.pop(sid, None)

    def _disconnected(self) -> None:
        self._online = False
        for ask in list(self.asks.values()):  # the server lists it again if it still waits
            self.ui.cancel(ask.key)
        self.asks.clear()
        for sid in list(self.accepted):
            self._end(sid, "koneksi terputus")

    # ── commands ────────────────────────────────────────────────────────────
    def _result(self, ws, msg: dict, data_b64: str = "", data=None, error: str = "") -> None:
        out = {
            "type": "result",
            "session_id": str(msg.get("session_id") or ""),
            "cmd_id": str(msg.get("cmd_id") or ""),
            "cmd": str(msg.get("cmd") or ""),
        }
        if data_b64:
            out["data_b64"] = data_b64
        if data is not None:
            out["data"] = data
        if error:
            out["error"] = str(error)[:500]
        self._send(ws, out)

    def _command(self, ws, msg: dict) -> None:
        cmd = str(msg.get("cmd") or "").lower()
        sid = str(msg.get("session_id") or "")
        ask = self._allowed(sid)
        if not ask:
            _LOG.warning("%s refused, no local consent session=%s", cmd, sid)
            self._result(ws, msg, error=REFUSED)
            self._end(sid, "tidak ada persetujuan di endpoint")
            return
        if cmd == "chat":
            self.ui.chat(ask.key, ask.actor, str(msg.get("text") or "")[:2000],
                         lambda shown: self.inbox.put(("chat", msg, shown)))
            return
        out = {}
        try:
            if cmd in ("snapshot", "frame"):
                raw = _capture_jpeg(int(_number(msg.get("quality"), self.quality)))
                out["data_b64"] = base64.b64encode(raw).decode("ascii")
            elif cmd == "processes":
                out["data"] = _process_rows()
            elif cmd == "connections":
                out["data"] = _connection_rows()
            else:
                out["error"] = "perintah tidak didukung"
        except Exception as exc:
            _LOG.warning("%s failed session=%s: %s", cmd, sid, exc)
            out = {"error": "%s gagal: %s" % (cmd, exc)}
        if self._allowed(sid) is not ask:  # ended while the data was collected
            out = {"error": REFUSED}
        self._result(ws, msg, **out)
        if cmd != "frame":
            _LOG.info("%s session=%s", cmd, sid)

    # ── messages ────────────────────────────────────────────────────────────
    def _message(self, ws, msg: dict) -> None:
        typ = str(msg.get("type") or "")
        sid = str(msg.get("session_id") or "")
        ask = self.accepted.get(sid)
        if typ == "hello":
            self._online = True
            for item in (msg.get("pending") or []):
                if isinstance(item, dict):
                    self._request(ws, item)
        elif typ == "consent_request":
            self._request(ws, msg)
        elif typ == "command":
            self._command(ws, msg)
        elif typ == "session_active":
            said = str(msg.get("mode") or ask.mode if ask else "").strip().lower()
            if not ask:
                self._end(sid, "tidak ada persetujuan di endpoint")
            elif said not in ("ask", "direct") or said != ask.mode:
                self._end(sid, "mode sesi tidak cocok")
            else:
                ask.confirmed = True
        elif typ == "session_extended":
            if ask and not ask.extended:  # the dialog promised at most one extension
                ask.extended = True
                more = _number(msg.get("seconds"), 0) \
                    or _number(msg.get("expires_at"), 0) - time.time()
                now = time.monotonic()
                ask.until = max(ask.until, min(ask.until + EXTENSION_MAX, now + more))
                self.ui.set_left(ask.key, ask.until - now)
        elif typ == "terminate":
            for s in ([sid] if sid else list(self.asks) + list(self.accepted)):
                self._end(s, str(msg.get("reason") or "")[:200], tell=False)
                self.to_end.pop(s, None)
        elif typ == "error":
            _LOG.warning("server error session=%s: %s", sid, str(msg.get("error") or "")[:300])
            if ask and not ask.confirmed:  # the server did not take the consent
                self._end(sid, "server menolak persetujuan", tell=False)

    def _serve(self, ws) -> int:
        """Handle one connection. Returns the close code (0 = none)."""
        ws.settimeout(POLL_SECONDS)
        timeouts = (TimeoutError,) + ((websocket.WebSocketTimeoutException,) if websocket else ())
        last_ping = 0.0
        while not self._stop:
            self._housekeeping(ws)
            if time.monotonic() - last_ping >= self.heartbeat or not last_ping:
                self._send(ws, {"type": "ping"})
                last_ping = time.monotonic()
            try:
                opcode, raw = ws.recv_data()
            except timeouts:
                continue
            if opcode == 8:  # close frame
                return struct.unpack(">H", raw[:2])[0] if len(raw) >= 2 else 0
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            if isinstance(msg, dict):
                self._message(ws, msg)
        return 0

    def run(self) -> None:
        delay = 2.0
        while not self._stop:
            ws, code = None, 0
            try:
                ws = self._connect()
                code = self._serve(ws)
            except Exception as exc:
                _LOG.warning("remote socket error: %s", exc)
            if self._online:
                delay = 2.0
            self._disconnected()
            if ws is not None:
                try:
                    ws.close()
                except Exception:
                    pass
            if self._stop:
                break
            if code in (4401, 4403, 4409):  # bad token, switched off, token used twice
                delay = 300.0
                _LOG.error("server menolak koneksi (kode %d); coba lagi sekitar 5 menit. "
                           "Periksa remote_token, satu token per PC.", code)
            elif code == 4000:  # replaced by another connection with this token
                delay = max(delay, 45.0)
            time.sleep(delay * random.uniform(0.8, 1.2))
            delay = min(60.0, delay * 2.0)


def _user_name() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USERNAME") or os.environ.get("USER") or "endpoint-user"


def main() -> int:
    ap = argparse.ArgumentParser(description="Cakra endpoint remote-assist agent")
    ap.add_argument("--config", default="dlp_config.json")
    ap.add_argument("--check", action="store_true", help="connect once, print hello, exit")
    args = ap.parse_args()
    cfg = load_config(args.config)
    setup_logging(cfg)
    if websocket is None:
        _LOG.error("websocket-client wajib: pip install websocket-client")
        return 2
    if not panel_tls.flag(cfg, "remote_assist_enabled", True):
        _LOG.info("remote assist dimatikan di config (remote_assist_enabled=false)")
        return 0
    if args.check:
        agent = RemoteAgent(cfg, consent_ui.NoUi("--check"))
        ws = agent._connect()
        try:
            print(str(ws.recv())[:1000])
        finally:
            ws.close()
        return 0
    _dpi_aware()  # before the first window, or the capture is scaled
    agent = RemoteAgent(cfg, consent_ui.create())
    if not single_instance(agent.state_dir):
        _LOG.info("remote agent already running for this session")
        return 0
    if not agent.panel_url or not agent.token:
        _LOG.error("panel_url dan remote_token wajib diisi")
        return 2
    _LOG.info("remote agent %s start host=%s", VERSION, agent.hostname)
    if agent.screen != "ok":
        _LOG.warning("semua permintaan remote akan ditolak: %s",
                     linux_screen_reason(agent.screen))
    if isinstance(agent.ui, consent_ui.NoUi):
        _LOG.warning("semua permintaan remote akan ditolak: %s", agent.ui.why)
    agent.ui.run(agent.run)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
