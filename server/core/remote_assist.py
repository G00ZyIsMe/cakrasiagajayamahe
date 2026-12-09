"""Consent-based remote assist for Endpoint DLP (feature A).

This is deliberately narrow: screenshot, process list, network connections,
operator chat, terminate, and one extension.  There is no shell, keyboard/mouse
injection, file transfer, arbitrary filesystem read, remote disable, or
persistent access.  Every state transition is hash-chained in `audit_log`.

Transport: the endpoint agent keeps a WebSocket open to the server.  The
dashboard talks REST/WebSocket.  Artifacts are encrypted at rest with
`secure_store`; chat text and snapshots never land in SQLite in clear.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import threading
import time
import uuid
from collections import deque
from pathlib import Path

from . import events, obs, secure_audit, secure_store

DATA_DIR = Path(os.environ.get("DATA_DIR", "/app/data"))
ARTIFACT_DIR = DATA_DIR / "remote"
JWT_KEY_PATH = DATA_DIR / "remote_jwt.key"
_log = obs.get_logger("remote_assist")
_lock = threading.RLock()
_hub = None
_sweeper_started = False

SCOPES = ("remote.agent",)
COMMANDS = ("snapshot", "frame", "processes", "connections", "chat", "terminate", "extend")
MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024
MAX_FRAME_BYTES = 8 * 1024 * 1024
MAX_CHAT_CHARS = 2000
MAX_EVENTS = 500


def enabled() -> bool:
    return os.environ.get("ENABLE_REMOTE_ASSIST", "false").strip().lower() in (
        "1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default


def consent_timeout() -> int:
    return max(10, min(300, _env_int("REMOTE_ASSIST_CONSENT_TIMEOUT", 60)))


def session_ttl() -> int:
    return max(60, min(1800, _env_int("REMOTE_ASSIST_SESSION_TTL", 600)))


def extension_seconds() -> int:
    return max(60, min(600, _env_int("REMOTE_ASSIST_EXTENSION", 300)))


def max_per_day() -> int:
    return max(1, min(100, _env_int("REMOTE_ASSIST_MAX_PER_DAY", 10)))


def jwt_ttl() -> int:
    return max(60, min(3600, _env_int("REMOTE_ASSIST_JWT_TTL", 600)))


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS remote_agents(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              agent_id TEXT NOT NULL UNIQUE,
              host TEXT DEFAULT '',
              token_hash TEXT NOT NULL,
              status TEXT NOT NULL DEFAULT 'active',
              created_by TEXT,
              created_at REAL,
              last_seen REAL,
              revoked_at REAL,
              tenant_id TEXT NOT NULL DEFAULT 'default'
            );
            CREATE TABLE IF NOT EXISTS remote_sessions(
              id TEXT PRIMARY KEY,
              ts REAL NOT NULL,
              actor TEXT NOT NULL,
              agent_id TEXT NOT NULL,
              host TEXT DEFAULT '',
              purpose TEXT DEFAULT '',
              status TEXT NOT NULL,
              consent_deadline REAL,
              expires_at REAL,
              consent_at REAL,
              consent_by TEXT,
              notice_version TEXT,
              extension_count INTEGER NOT NULL DEFAULT 0,
              terminated_at REAL,
              termination_reason TEXT,
              last_seq INTEGER NOT NULL DEFAULT 0,
              tenant_id TEXT NOT NULL DEFAULT 'default'
            );
            CREATE INDEX IF NOT EXISTS idx_remote_sessions_actor ON remote_sessions(actor, ts);
            CREATE INDEX IF NOT EXISTS idx_remote_sessions_status ON remote_sessions(status, expires_at);
            CREATE TABLE IF NOT EXISTS session_events(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              session_id TEXT NOT NULL,
              seq INTEGER NOT NULL,
              ts REAL NOT NULL,
              kind TEXT NOT NULL,
              actor TEXT DEFAULT '',
              payload_json TEXT NOT NULL DEFAULT '{}',
              UNIQUE(session_id, seq)
            );
            CREATE INDEX IF NOT EXISTS idx_session_events ON session_events(session_id, seq);
            """
        )
    secure_audit.init_db()


# ── signed agent credential ────────────────────────────────────────────────
def _secret() -> bytes:
    env = os.environ.get("REMOTE_JWT_SECRET", "").strip()
    if env:
        return env.encode("utf-8")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if JWT_KEY_PATH.exists():
        return JWT_KEY_PATH.read_bytes()
    key = os.urandom(32)
    fd = os.open(str(JWT_KEY_PATH), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, key)
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.chmod(JWT_KEY_PATH, 0o600)
    except OSError:
        pass
    return key


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _jwt(payload: dict) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    h = _b64(json.dumps(header, separators=(",", ":")).encode())
    p = _b64(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    msg = (h + "." + p).encode()
    sig = _b64(hmac.new(_secret(), msg, hashlib.sha256).digest())
    return h + "." + p + "." + sig


def _decode_jwt(token: str) -> dict:
    try:
        h, p, s = str(token or "").split(".")
        msg = (h + "." + p).encode()
        expect = _b64(hmac.new(_secret(), msg, hashlib.sha256).digest())
        if not hmac.compare_digest(expect, s):
            return {}
        payload = json.loads(_unb64(p).decode())
        if int(payload.get("exp") or 0) < time.time():
            return {}
        return payload
    except Exception:
        return {}


def provision_agent(agent_id: str, host: str, actor: str, tenant: str = "default") -> dict:
    agent_id = str(agent_id or "").strip()[:128]
    if not agent_id:
        raise ValueError("agent_id wajib")
    now = time.time()
    exp = now + 90 * 86400
    token = _jwt({"scope": "remote.agent", "agent_id": agent_id,
                  "tenant": tenant, "iat": int(now), "exp": int(exp),
                  "jti": uuid.uuid4().hex})
    th = hashlib.sha256(token.encode()).hexdigest()
    with _lock, events.db() as c:
        c.execute(
            "INSERT INTO remote_agents(agent_id,host,token_hash,status,created_by,created_at,"
            "tenant_id) VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT(agent_id) DO UPDATE SET host=excluded.host,"
            "token_hash=excluded.token_hash,status='active',created_by=excluded.created_by,"
            "created_at=excluded.created_at,revoked_at=NULL,tenant_id=excluded.tenant_id",
            (agent_id, str(host or "")[:240], th, "active", actor, now, tenant))
    secure_audit.append(actor, "REMOTE_AGENT_PROVISIONED",
                        {"agent_id": agent_id, "host": host, "expires": exp})
    return {"ok": True, "agent_id": agent_id, "token": token,
            "expires_at": exp, "note": "Simpan token di config.user.json; tampil sekali."}


def verify_agent_token(token: str) -> dict | None:
    payload = _decode_jwt(token)
    if not payload or payload.get("scope") != "remote.agent":
        return None
    agent_id = str(payload.get("agent_id") or "")
    th = hashlib.sha256(str(token).encode()).hexdigest()
    with events.db() as c:
        row = c.execute("SELECT * FROM remote_agents WHERE agent_id=? AND status='active'",
                        (agent_id,)).fetchone()
        if not row:
            return None
        if not hmac.compare_digest(str(row["token_hash"]), th):
            return None
        c.execute("UPDATE remote_agents SET last_seen=? WHERE id=?", (time.time(), row["id"]))
    out = dict(row)
    out.pop("token_hash", None)
    out["scope"] = "remote.agent"
    return out


def revoke_agent(agent_id: str, actor: str) -> dict:
    with events.db() as c:
        c.execute("UPDATE remote_agents SET status='revoked', revoked_at=? WHERE agent_id=?",
                  (time.time(), agent_id))
    secure_audit.append(actor, "REMOTE_AGENT_REVOKED", {"agent_id": agent_id})
    return {"ok": True, "agent_id": agent_id, "status": "revoked"}


def list_agents(tenant: str | None = None) -> list[dict]:
    where, args = " WHERE tenant_id=?" if tenant else "", [tenant] if tenant else []
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT id,agent_id,host,status,created_by,created_at,last_seen,revoked_at,"
            "tenant_id FROM remote_agents%s ORDER BY id DESC LIMIT 200" % where,
            args).fetchall()]
    for r in rows:
        r["online"] = hub().agent_online(r["agent_id"])
        r["duplicate_agent_warning"] = hub().duplicate_warning(r["agent_id"])
    return rows


QUEUE_MAX = 200

# Command ids are minted by command() as uuid4().hex.  Anything else coming
# back from an agent is rejected before it can touch a path or an event (W21).
CMD_ID_RE = re.compile(r"^[0-9a-f]{32}$")
ISSUED_CMD_TTL = 900.0
ISSUED_CMD_MAX = 5000
_issued_cmds: dict[str, tuple[str, str, float]] = {}


def _remember_cmd(cid: str, sid: str, cmd: str) -> None:
    now = time.time()
    with _lock:
        if len(_issued_cmds) >= ISSUED_CMD_MAX:
            for k in [k for k, v in _issued_cmds.items() if now - v[2] > ISSUED_CMD_TTL]:
                _issued_cmds.pop(k, None)
            while len(_issued_cmds) >= ISSUED_CMD_MAX:  # still full: drop oldest
                _issued_cmds.pop(next(iter(_issued_cmds)))
        _issued_cmds[cid] = (sid, cmd, now)


def _claim_cmd(cid: str, sid: str, cmd: str) -> bool:
    """True once for a cmd_id this server issued for (sid, cmd) and not expired."""
    with _lock:
        ent = _issued_cmds.get(cid)
        if not ent or ent[0] != sid or ent[1] != cmd:
            return False
        _issued_cmds.pop(cid, None)
    return time.time() - ent[2] <= ISSUED_CMD_TTL


# ── websocket hub ──────────────────────────────────────────────────────────
# W23: two agent processes sharing one token kick each other off every few
# seconds.  A single replacement (zombie socket) is normal and closes the old
# socket with 4000; more than REPLACE_MAX replacements in REPLACE_WINDOW
# seconds rejects the NEW socket with 4409 "duplicate_agent" so the extra
# instance backs off and the existing connection survives.
REPLACE_WINDOW = 60.0
REPLACE_MAX = 3
DUPLICATE_WARN_TTL = 600.0


class DuplicateAgent(Exception):
    def __init__(self, agent_id: str, count: int, existing_ip: str = ""):
        super().__init__("duplicate_agent")
        self.agent_id = agent_id
        self.count = count
        self.existing_ip = existing_ip


class _Conn:
    __slots__ = ("ws", "loop", "queue", "ip", "replaced")

    def __init__(self, ws, loop, ip: str = ""):
        self.ws = ws
        self.loop = loop
        self.ip = ip
        self.replaced: list[str] = []  # client IPs of the conns this one replaced
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=QUEUE_MAX)

    def put(self, msg) -> None:
        """Enqueue on the owning loop thread. When full, drop the OLDEST item
        (stale frame) so a slow peer never blocks or grows memory."""
        while True:
            try:
                self.queue.put_nowait(msg)
                return
            except asyncio.QueueFull:
                try:
                    self.queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass


class Hub:
    def __init__(self):
        self.agents: dict[str, list[_Conn]] = {}
        self.dash: dict[str, list[_Conn]] = {}
        self.replacements: dict[str, deque] = {}
        self.dup_rejected: dict[str, tuple[float, int]] = {}  # agent_id -> (ts, count)
        self.lock = threading.RLock()

    def register_agent(self, agent_id: str, ws, loop, ip: str = "",
                       host: str = "") -> _Conn:
        """Register an agent socket. A newer connection for the same agent_id
        replaces older ones (zombie sockets): the old conns get a None
        sentinel so their handler closes the stale socket (4000).  When the
        same agent_id replaces more than REPLACE_MAX times within
        REPLACE_WINDOW seconds, raise DuplicateAgent and keep the existing
        connection instead."""
        c = _Conn(ws, loop, ip)
        now = time.time()
        with self.lock:
            old = list(self.agents.get(agent_id) or [])
            if old:
                dq = self.replacements.setdefault(agent_id, deque())
                while dq and now - dq[0] > REPLACE_WINDOW:
                    dq.popleft()
                if len(dq) >= REPLACE_MAX:
                    prev = self.dup_rejected.get(agent_id)
                    count = (prev[1] + 1) if prev and now - prev[0] < DUPLICATE_WARN_TTL else 1
                    self.dup_rejected[agent_id] = (now, count)
                    existing_ip = old[-1].ip
                    obs.log(_log, "agent_duplicate_rejected", level="warning",
                            agent_id=agent_id, host=host, new_ip=ip,
                            existing_ip=existing_ip, replacements=len(dq))
                    raise DuplicateAgent(agent_id, len(dq), existing_ip)
                dq.append(now)
                c.replaced = [o.ip for o in old]
            self.agents[agent_id] = [c]
        if old:
            obs.log(_log, "agent_replaced", level="warning", agent_id=agent_id, host=host,
                    old_ip=",".join(c.replaced), new_ip=ip)
        self._send(old, None)
        return c

    def duplicate_warning(self, agent_id: str) -> dict | None:
        """Recent duplicate-token rejection for this agent (for the UI)."""
        with self.lock:
            ent = self.dup_rejected.get(agent_id)
        if not ent or time.time() - ent[0] > DUPLICATE_WARN_TTL:
            return None
        return {"last_rejected_at": ent[0], "rejected": ent[1]}

    def unregister_agent(self, agent_id: str, c: _Conn) -> None:
        with self.lock:
            lst = self.agents.get(agent_id) or []
            if c in lst:
                lst.remove(c)
            if not lst:
                self.agents.pop(agent_id, None)

    def register_dashboard(self, sid: str, ws, loop) -> _Conn:
        c = _Conn(ws, loop)
        with self.lock:
            self.dash.setdefault(sid, []).append(c)
        return c

    def unregister_dashboard(self, sid: str, c: _Conn) -> None:
        with self.lock:
            lst = self.dash.get(sid) or []
            if c in lst:
                lst.remove(c)
            if not lst:
                self.dash.pop(sid, None)

    def agent_online(self, agent_id: str) -> bool:
        with self.lock:
            return bool(self.agents.get(agent_id))

    def _send(self, conns, msg: dict) -> None:
        for c in list(conns):
            try:
                c.loop.call_soon_threadsafe(c.put, msg)
            except Exception:
                pass

    def publish_agent(self, agent_id: str, msg: dict) -> int:
        with self.lock:
            conns = list(self.agents.get(agent_id) or [])
        self._send(conns, msg)
        return len(conns)

    def publish_dashboard(self, sid: str, msg: dict) -> int:
        with self.lock:
            conns = list(self.dash.get(sid) or [])
        self._send(conns, msg)
        return len(conns)


def hub() -> Hub:
    global _hub
    if _hub is None:
        _hub = Hub()
    return _hub


# ── session lifecycle ──────────────────────────────────────────────────────
def _row(sid: str) -> dict | None:
    with events.db() as c:
        r = c.execute("SELECT * FROM remote_sessions WHERE id=?", (sid,)).fetchone()
    return dict(r) if r else None


def get_session(sid: str) -> dict | None:
    return _row(sid)


def _agent_row(agent_id: str) -> dict | None:
    with events.db() as c:
        r = c.execute("SELECT * FROM remote_agents WHERE agent_id=? AND status='active'",
                      (agent_id,)).fetchone()
    return dict(r) if r else None


def _event(sid: str, kind: str, actor: str, payload: dict | None = None) -> dict:
    payload = payload or {}
    with _lock, events.db() as c:
        row = c.execute("SELECT COALESCE(MAX(seq),0) FROM session_events WHERE session_id=?",
                        (sid,)).fetchone()
        seq = int(row[0]) + 1
        now = time.time()
        c.execute("INSERT INTO session_events(session_id,seq,ts,kind,actor,payload_json) "
                  "VALUES(?,?,?,?,?,?)",
                  (sid, seq, now, kind, actor, json.dumps(payload, ensure_ascii=False,
                                                          sort_keys=True, default=str)))
        c.execute("UPDATE remote_sessions SET last_seq=? WHERE id=?", (seq, sid))
    ev = {"type": "event", "session_id": sid, "seq": seq, "ts": now,
          "kind": kind, "actor": actor, "payload": payload}
    hub().publish_dashboard(sid, ev)
    return ev


def create_session(actor: str, agent_id: str, purpose: str = "",
                   tenant: str = "default", notice_version: str = "v1") -> dict:
    if not enabled():
        raise PermissionError("remote assist dimatikan")
    agent = _agent_row(str(agent_id or ""))
    if not agent:
        raise ValueError("agent belum diprovisikan atau sudah dicabut")
    now = time.time()
    with events.db() as c:
        n = c.execute("SELECT COUNT(*) FROM remote_sessions WHERE actor=? AND ts>=?",
                      (actor, now - 86400)).fetchone()[0]
        if int(n) >= max_per_day():
            raise PermissionError("batas sesi remote per hari tercapai")
        pending = c.execute("SELECT COUNT(*) FROM remote_sessions WHERE actor=? AND status='pending_consent'",
                            (actor,)).fetchone()[0]
        if int(pending) >= 1:
            raise ValueError("masih ada permintaan consent yang menunggu")
    sid = uuid.uuid4().hex
    timeout = consent_timeout()
    with events.db() as c:
        c.execute(
            "INSERT INTO remote_sessions(id,ts,actor,agent_id,host,purpose,status,"
            "consent_deadline,expires_at,notice_version,tenant_id) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (sid, now, actor, agent["agent_id"], agent.get("host") or "", str(purpose or "")[:500],
             "pending_consent", now + timeout, now + timeout, str(notice_version)[:32], tenant))
    ev = _event(sid, "consent_requested", actor, {
        "purpose": str(purpose or "")[:500], "deadline": now + timeout,
        "notice_version": str(notice_version)[:32],
    })
    hub().publish_agent(agent["agent_id"], {
        "type": "consent_request", "session_id": sid, "actor": actor,
        "purpose": str(purpose or "")[:500], "deadline": now + timeout,
        "notice_version": str(notice_version)[:32],
        "commands": list(COMMANDS),
    })
    secure_audit.append(actor, "REMOTE_SESSION_REQUESTED", {
        "session_id": sid, "agent_id": agent["agent_id"], "purpose": str(purpose or "")[:500],
        "consent_deadline": now + timeout,
    })
    obs.log(_log, "session_requested", session_id=sid, agent_id=agent["agent_id"], actor=actor)
    return {**(_row(sid) or {}), "event": ev}


def consent(sid: str, decision: str, actor: str = "endpoint-user",
            code: str = "") -> dict:
    s = _row(sid)
    if not s:
        raise ValueError("sesi tidak ditemukan")
    if s["status"] != "pending_consent":
        raise ValueError("sesi tidak dalam status consent")
    now = time.time()
    if float(s.get("consent_deadline") or 0) < now:
        _close(sid, "expired", "consent timeout", actor)
        raise ValueError("consent sudah kedaluwarsa")
    if str(decision).lower() not in ("accept", "deny"):
        raise ValueError("decision harus accept atau deny")
    if str(decision).lower() == "deny":
        _close(sid, "denied", "user menolak", actor)
        _event(sid, "access_denied", actor, {})
        return {"ok": True, "session_id": sid, "status": "denied"}
    if code and not _valid_consent_code(sid, code):
        raise ValueError("kode consent salah")
    with events.db() as c:
        c.execute("UPDATE remote_sessions SET status='active',consent_at=?,consent_by=?,"
                  "expires_at=? WHERE id=?", (now, actor, now + session_ttl(), sid))
    _event(sid, "consent_accepted", actor, {"expires_at": now + session_ttl()})
    hub().publish_agent(s["agent_id"], {"type": "session_active", "session_id": sid,
                                        "expires_at": now + session_ttl()})
    secure_audit.append(actor, "REMOTE_SESSION_CONSENTED", {"session_id": sid})
    obs.log(_log, "session_consented", session_id=sid, actor=actor)
    return {"ok": True, "session_id": sid, "status": "active",
            "expires_at": now + session_ttl()}


def _valid_consent_code(sid: str, code: str) -> bool:
    # Optional four-digit code shown to the endpoint user; the default flow is
    # an explicit local Accept button, so an empty code is valid.
    return str(code or "").strip().isdigit()


def _close(sid: str, status: str, reason: str, actor: str = "system") -> None:
    now = time.time()
    with events.db() as c:
        row = c.execute("SELECT status FROM remote_sessions WHERE id=?", (sid,)).fetchone()
        if not row:
            return
        if row["status"] in ("terminated", "denied", "expired"):
            return
        c.execute("UPDATE remote_sessions SET status=?,terminated_at=?,termination_reason=? "
                  "WHERE id=?", (status, now, str(reason)[:300], sid))
    _event(sid, "session_%s" % status, actor, {"reason": str(reason)[:300]})
    s = _row(sid)
    if s:
        hub().publish_agent(s["agent_id"], {"type": "terminate", "session_id": sid,
                                            "reason": str(reason)[:300]})
    secure_audit.append(actor, "REMOTE_SESSION_%s" % status.upper(),
                        {"session_id": sid, "reason": str(reason)[:300]})


def terminate(sid: str, actor: str) -> dict:
    s = _row(sid)
    if not s:
        raise ValueError("sesi tidak ditemukan")
    _close(sid, "terminated", "dihentikan oleh %s" % actor, actor)
    return {"ok": True, "session_id": sid, "status": "terminated"}


def extend(sid: str, actor: str) -> dict:
    s = _row(sid)
    if not s or s["status"] != "active":
        raise ValueError("sesi tidak aktif")
    if int(s.get("extension_count") or 0) >= 1:
        raise ValueError("extend hanya boleh sekali")
    now = time.time()
    new_exp = min(float(s["expires_at"]) + extension_seconds(), now + session_ttl())
    with events.db() as c:
        c.execute("UPDATE remote_sessions SET expires_at=?,extension_count=1 WHERE id=?",
                  (new_exp, sid))
    _event(sid, "extended", actor, {"expires_at": new_exp})
    hub().publish_agent(s["agent_id"], {"type": "session_extended", "session_id": sid,
                                        "expires_at": new_exp})
    secure_audit.append(actor, "REMOTE_SESSION_EXTENDED", {"session_id": sid,
                                                           "expires_at": new_exp})
    return {"ok": True, "session_id": sid, "expires_at": new_exp}


def command(sid: str, cmd: str, actor: str, payload: dict | None = None) -> dict:
    s = _row(sid)
    if not s:
        raise ValueError("sesi tidak ditemukan")
    if s["status"] != "active":
        raise ValueError("sesi tidak aktif")
    if float(s.get("expires_at") or 0) < time.time():
        _close(sid, "expired", "sesi kedaluwarsa", "system")
        raise ValueError("sesi kedaluwarsa")
    cmd = str(cmd or "").strip().lower()
    if cmd not in COMMANDS:
        raise ValueError("perintah tidak diizinkan")
    if cmd == "terminate":
        return terminate(sid, actor)
    if cmd == "extend":
        return extend(sid, actor)
    payload = payload or {}
    cid = uuid.uuid4().hex
    if cmd == "chat":
        text = str(payload.get("text") or "")[:MAX_CHAT_CHARS]
        if not text.strip():
            raise ValueError("chat kosong")
        art = secure_store.write_artifact(
            _artifact_path(sid, "chat"),
            text.encode("utf-8"), aad=sid.encode())
        _event(sid, "chat", actor, {"artifact": str(art["path"]), "sha256": art["sha256"],
                                     "chars": len(text)})
        msg = {"type": "command", "session_id": sid, "cmd": "chat", "cmd_id": cid,
               "text": text}
    elif cmd == "snapshot":
        msg = {"type": "command", "session_id": sid, "cmd": "snapshot", "cmd_id": cid,
               "quality": max(20, min(90, int(payload.get("quality") or 60)))}
        _event(sid, "command_sent", actor, {"cmd": cmd, "cmd_id": cid})
    elif cmd == "frame":
        msg = {"type": "command", "session_id": sid, "cmd": "frame", "cmd_id": cid,
               "quality": max(20, min(90, int(payload.get("quality") or 45)))}
    elif cmd in ("processes", "connections"):
        msg = {"type": "command", "session_id": sid, "cmd": cmd, "cmd_id": cid}
        _event(sid, "command_sent", actor, {"cmd": cmd, "cmd_id": cid})
    else:
        raise ValueError("perintah tidak diizinkan")
    if cmd != "frame":
        _remember_cmd(cid, sid, cmd)
    delivered = hub().publish_agent(s["agent_id"], msg)
    if cmd != "frame":
        secure_audit.append(actor, "REMOTE_COMMAND", {"session_id": sid, "cmd": cmd,
                                                      "cmd_id": cid, "delivered": delivered})
    return {"ok": True, "session_id": sid, "cmd": cmd, "cmd_id": cid,
            "delivered": delivered > 0}


def _sanitize(value):
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if str(k).lower() in ("commandline", "cmdline", "command_line", "args",
                                  "arguments", "environment", "env", "token",
                                  "password", "secret"):
                continue
            out[k] = _sanitize(v)
        return out
    if isinstance(value, list):
        return [_sanitize(v) for v in value[:200]]
    if isinstance(value, str):
        return value[:2000]
    return value


def _artifact_path(sid: str, prefix: str) -> Path:
    """Server-generated artifact file name, confined to the session directory."""
    base = (ARTIFACT_DIR / sid).resolve()
    p = (base / secure_store.artifact_name(prefix)).resolve()
    if p.parent != base or base.parent != ARTIFACT_DIR.resolve():
        raise ValueError("path artifact tidak valid")
    return p


FRAME_ERROR_EVENT_INTERVAL = 30.0
_frame_err_last: dict[str, float] = {}


def _frame_error_due(sid: str) -> bool:
    """A failing capture loop would persist one event per frame; keep at most
    one frame error event per session per FRAME_ERROR_EVENT_INTERVAL."""
    now = time.time()
    with _lock:
        if now - _frame_err_last.get(sid, 0.0) < FRAME_ERROR_EVENT_INTERVAL:
            return False
        if len(_frame_err_last) > 1000:
            _frame_err_last.clear()
        _frame_err_last[sid] = now
        return True


def agent_result(sid: str, cmd_id: str, cmd: str, data_b64: str = "",
                 data=None, error: str = "", actor: str = "endpoint-agent") -> dict:
    s = _row(sid)
    if not s:
        raise ValueError("sesi tidak ditemukan")
    if s["status"] != "active":
        raise ValueError("sesi tidak aktif")
    if str(cmd) not in COMMANDS or cmd in ("terminate", "extend"):
        raise ValueError("hasil perintah tidak valid")
    cmd_id = str(cmd_id or "")
    if cmd == "frame":
        # frames are not tracked and cmd_id never reaches a path; just scrub it
        cmd_id = cmd_id if CMD_ID_RE.match(cmd_id) else ""
    else:
        if not CMD_ID_RE.match(cmd_id):
            raise ValueError("cmd_id tidak valid")
        if not _claim_cmd(cmd_id, sid, cmd):
            raise ValueError("cmd_id tidak dikenal atau kedaluwarsa")
    if error:
        if cmd != "frame" or _frame_error_due(sid):
            _event(sid, "command_error", actor, {"cmd": cmd, "cmd_id": cmd_id,
                                                  "error": str(error)[:500]})
        return {"ok": True}
    if cmd == "snapshot":
        try:
            raw = base64.b64decode(data_b64, validate=True)
        except Exception:
            raise ValueError("snapshot base64 tidak valid")
        if len(raw) > MAX_SNAPSHOT_BYTES:
            raise ValueError("snapshot terlalu besar")
        if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("snapshot bukan PNG")
        art = secure_store.write_artifact(_artifact_path(sid, "snap"),
                                          raw, aad=sid.encode())
        _event(sid, "snapshot", actor, {"artifact": str(art["path"]),
                                         "sha256": art["sha256"], "bytes": len(raw),
                                         "mime": "image/png"})
    elif cmd == "frame":
        try:
            raw = base64.b64decode(data_b64, validate=True)
        except Exception:
            raise ValueError("frame base64 tidak valid")
        if len(raw) > MAX_FRAME_BYTES:
            raise ValueError("frame terlalu besar")
        if raw.startswith(b"\x89PNG\r\n\x1a\n"):
            mime = "image/png"
        elif raw.startswith(b"\xff\xd8\xff"):
            mime = "image/jpeg"
        else:
            raise ValueError("frame bukan PNG/JPEG")
        hub().publish_dashboard(sid, {
            "type": "frame", "session_id": sid, "ts": time.time(),
            "mime": mime, "bytes": len(raw), "data_b64": data_b64,
        })
    elif cmd == "chat":
        _event(sid, "chat_delivered", actor, {"cmd_id": cmd_id})
    elif cmd in ("processes", "connections"):
        payload = _sanitize(data if data is not None else [])
        raw = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode()
        art = secure_store.write_artifact(_artifact_path(sid, cmd),
                                          raw, aad=sid.encode())
        _event(sid, cmd, actor, {"artifact": str(art["path"]), "sha256": art["sha256"],
                                  "count": len(payload) if isinstance(payload, list) else 1})
    else:
        raise ValueError("hasil perintah tidak valid")
    if cmd != "frame":  # live frames (1-2.5/s) are never written to the audit chain
        secure_audit.append(actor, "REMOTE_RESULT", {"session_id": sid, "cmd": cmd,
                                                      "cmd_id": cmd_id})
    return {"ok": True}


def pending_for_agent(agent_id: str) -> list[dict]:
    now = time.time()
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT id,actor,host,purpose,consent_deadline,notice_version FROM remote_sessions "
            "WHERE agent_id=? AND status='pending_consent' AND consent_deadline>=? "
            "ORDER BY ts ASC", (agent_id, now)).fetchall()]
    return rows


def session_view(sid: str) -> dict:
    s = _row(sid)
    if not s:
        raise ValueError("sesi tidak ditemukan")
    with events.db() as c:
        evs = [dict(r) for r in c.execute(
            "SELECT id,seq,ts,kind,actor,payload_json FROM session_events "
            "WHERE session_id=? ORDER BY seq ASC LIMIT ?", (sid, MAX_EVENTS)).fetchall()]
    for e in evs:
        try:
            e["payload"] = json.loads(e.pop("payload_json") or "{}")
        except ValueError:
            e["payload"] = {}
        if e["payload"].get("artifact"):
            e["payload"]["artifact_url"] = "/api/dlp/remote/sessions/%s/artifacts/%d" % (sid, e["id"])
    return {"ok": True, "session": s, "events": evs,
            "agent_online": hub().agent_online(s["agent_id"]),
            "duplicate_agent_warning": hub().duplicate_warning(s["agent_id"])}


def artifact(sid: str, event_id: int) -> tuple[bytes, str]:
    with events.db() as c:
        r = c.execute("SELECT payload_json FROM session_events WHERE id=? AND session_id=?",
                      (int(event_id), sid)).fetchone()
    if not r:
        raise ValueError("artifact tidak ditemukan")
    p = json.loads(r["payload_json"] or "{}")
    path = p.get("artifact")
    if not path:
        raise ValueError("event bukan artifact")
    data = secure_store.read_artifact(path, aad=sid.encode())
    mime = p.get("mime") or ("image/png" if p.get("bytes") else "application/json")
    return data, mime


def list_sessions(actor: str | None = None, role: str = "", tenant: str | None = None,
                  limit: int = 100) -> list[dict]:
    where, args = [], []
    if tenant:
        where.append("tenant_id=?")
        args.append(tenant)
    if actor and role not in ("superadmin", "admin", "auditor"):
        where.append("actor=?")
        args.append(actor)
    w = (" WHERE " + " AND ".join(where)) if where else ""
    with events.db() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM remote_sessions%s ORDER BY ts DESC LIMIT ?" % w,
            [*args, max(1, min(int(limit), 500))]).fetchall()]


def state(tenant: str | None = None) -> dict:
    where, args = " WHERE tenant_id=?" if tenant else "", [tenant] if tenant else []
    with events.db() as c:
        counts = {r["status"]: r["n"] for r in c.execute(
            "SELECT status,COUNT(*) n FROM remote_sessions%s GROUP BY status" % where,
            args).fetchall()}
    return {"ok": True, "enabled": enabled(), "counts": counts,
            "sessions": list_sessions(role="admin", tenant=tenant, limit=50),
            "agents": list_agents(tenant)}


def sweep() -> None:
    now = time.time()
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT id,status,consent_deadline,expires_at FROM remote_sessions "
            "WHERE status IN ('pending_consent','active')").fetchall()]
    for s in rows:
        if s["status"] == "pending_consent" and float(s.get("consent_deadline") or 0) < now:
            _close(s["id"], "expired", "consent timeout", "system")
        elif s["status"] == "active" and float(s.get("expires_at") or 0) < now:
            _close(s["id"], "expired", "session timeout", "system")


def start_sweeper() -> None:
    global _sweeper_started
    if _sweeper_started:
        return
    _sweeper_started = True

    def loop():
        while True:
            time.sleep(5)
            try:
                sweep()
            except Exception as exc:
                obs.log(_log, "sweep_error", level="error", error=str(exc))

    threading.Thread(target=loop, daemon=True, name="remote-assist-sweeper").start()
