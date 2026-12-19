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
from urllib.parse import unquote

from . import events, keyfile, obs, remote_recording, secure_audit, secure_store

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


def jwt_ttl() -> int:
    return max(60, min(3600, _env_int("REMOTE_ASSIST_JWT_TTL", 600)))


def init_db() -> None:
    if enabled():
        _secret()  # a key that is too short must stop the start, not every agent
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
        agent_cols = {str(r[1]) for r in c.execute("PRAGMA table_info(remote_agents)")}
        if "token_expires_at" not in agent_cols:
            c.execute("ALTER TABLE remote_agents ADD COLUMN token_expires_at REAL")
        c.execute("UPDATE remote_agents SET token_expires_at=NULL "
                  "WHERE token_expires_at IS NOT NULL")
        sess_cols = {str(r[1]) for r in c.execute("PRAGMA table_info(remote_sessions)")}
        if "artifacts_purged_at" not in sess_cols:  # W32 retention
            c.execute("ALTER TABLE remote_sessions ADD COLUMN artifacts_purged_at REAL")
        # CAKRA-38: how the employee is involved, fixed when the session is made
        if "consent_mode" not in sess_cols:
            c.execute("ALTER TABLE remote_sessions ADD COLUMN consent_mode TEXT NOT NULL "
                      "DEFAULT 'ask'")
        if "actor_role" not in sess_cols:
            c.execute("ALTER TABLE remote_sessions ADD COLUMN actor_role TEXT DEFAULT ''")
        if "indicator_at" not in sess_cols:
            c.execute("ALTER TABLE remote_sessions ADD COLUMN indicator_at REAL")
        # CAKRA-30: the agent told the employee that live view is recorded
        if "recording_notice" not in sess_cols:
            c.execute("ALTER TABLE remote_sessions ADD COLUMN recording_notice INTEGER "
                      "NOT NULL DEFAULT 0")
        c.execute("""
            CREATE TABLE IF NOT EXISTS remote_consent_modes(
              tenant_id TEXT NOT NULL,
              role TEXT NOT NULL,
              mode TEXT NOT NULL,
              updated_by TEXT,
              updated_at REAL,
              PRIMARY KEY(tenant_id, role)
            )""")
    remote_recording.init_db()
    secure_audit.init_db()


# ── signed agent credential ────────────────────────────────────────────────
_key: bytes | None = None


def _secret() -> bytes:
    global _key
    if _key is None:
        with _lock:
            if _key is None:
                env = os.environ.get("REMOTE_JWT_SECRET", "").strip().encode()
                if env and len(env) < keyfile.MIN_BYTES:
                    raise RuntimeError("REMOTE_JWT_SECRET minimal %d karakter" % keyfile.MIN_BYTES)
                _key = env or keyfile.load_or_create(JWT_KEY_PATH)
    return _key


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


def _decode_jwt(token: str, check_exp: bool = True) -> dict:
    try:
        h, p, s = str(token or "").split(".")
        msg = (h + "." + p).encode()
        expect = _b64(hmac.new(_secret(), msg, hashlib.sha256).digest())
        if not hmac.compare_digest(expect, s):
            return {}
        payload = json.loads(_unb64(p).decode())
        if check_exp and int(payload.get("exp") or 0) < time.time():
            return {}
        return payload
    except Exception:
        return {}


# Remote-assist agent tokens are intentionally non-expiring: a provisioned
# endpoint must remain reachable for support at any time.  Revocation and
# re-provisioning still work through status/token_hash; there is no `exp`
# claim and remote_agents.token_expires_at is kept NULL for new tokens.
LAST_SEEN_INTERVAL = 30.0
_last_seen_mem: dict[str, float] = {}


# Computer names are shown in the dashboard and come from the endpoint itself,
# so only plain host name characters are accepted.
HOST_RE = re.compile(r"^[\w][\w.\-]{0,62}$")


def clean_host(raw: str) -> str:
    """Computer name sent by an agent (percent-encoded), or "" if unusable."""
    host = unquote(str(raw or "")[:400]).strip()
    return host if HOST_RE.match(host) else ""


def set_reported_host(agent_id: str, host: str) -> bool:
    """Store the computer name the agent reported. True when it changed."""
    with events.db(write=True) as c:
        row = c.execute("SELECT host FROM remote_agents WHERE agent_id=?",
                        (agent_id,)).fetchone()
        if not row or (row["host"] or "") == host:
            return False
        c.execute("UPDATE remote_agents SET host=? WHERE agent_id=?", (host, agent_id))
    secure_audit.append("agent:" + agent_id, "REMOTE_AGENT_HOST_CHANGED",
                        {"agent_id": agent_id, "old": row["host"] or "", "new": host})
    return True


def known_hosts(tenant: str | None = None) -> list[dict]:
    """Computer names seen in endpoint DLP events, newest first."""
    w = " AND tenant_id=?" if tenant else ""
    args = [time.time() - 90 * 86400, *([tenant] if tenant else [])]
    with events.db() as c:
        return [dict(r) for r in c.execute(
            "SELECT host, MAX(ts) AS last_event FROM siem_events "
            "WHERE type='dlp_endpoint' AND ts>=? AND host<>''%s "
            "GROUP BY host ORDER BY last_event DESC LIMIT 300" % w, args).fetchall()]


def provision_agent(agent_id: str, host: str, actor: str, tenant: str = "default") -> dict:
    agent_id = str(agent_id or "").strip()[:128]
    if not agent_id:
        raise ValueError("agent_id wajib")
    now = time.time()
    token = _jwt({"scope": "remote.agent", "agent_id": agent_id,
                  "tenant": tenant, "iat": int(now),
                  "jti": uuid.uuid4().hex})
    th = hashlib.sha256(token.encode()).hexdigest()
    with _lock, events.db(write=True) as c:
        old = c.execute("SELECT tenant_id FROM remote_agents WHERE agent_id=? "
                        "AND status='active'", (agent_id,)).fetchone()
        if old and old["tenant_id"] != tenant:
            raise ValueError("agent ID ini sudah dipakai tenant lain")
        # An empty host keeps the known name when a token is rotated.
        c.execute(
            "INSERT INTO remote_agents(agent_id,host,token_hash,status,created_by,created_at,"
            "tenant_id,token_expires_at) VALUES(?,?,?,?,?,?,?,?) "
            "ON CONFLICT(agent_id) DO UPDATE SET "
            "host=CASE WHEN excluded.host='' THEN remote_agents.host ELSE excluded.host END,"
            "token_hash=excluded.token_hash,status='active',created_by=excluded.created_by,"
            "created_at=excluded.created_at,revoked_at=NULL,tenant_id=excluded.tenant_id,"
            "token_expires_at=excluded.token_expires_at",
            (agent_id, str(host or "")[:240], th, "active", actor, now, tenant, None))
    hub().kick_agent(agent_id)  # the previous token just stopped working
    secure_audit.append(actor, "REMOTE_AGENT_PROVISIONED",
                        {"agent_id": agent_id, "host": host, "expires": None})
    return {"ok": True, "agent_id": agent_id, "token": token,
            "expires_at": None,
            "note": "Token tidak kedaluwarsa; simpan di config.user.json; tampil sekali."}


def verify_agent_token(token: str) -> dict | None:
    payload = _decode_jwt(token, check_exp=False)
    if not payload or payload.get("scope") != "remote.agent":
        return None
    agent_id = str(payload.get("agent_id") or "")
    th = hashlib.sha256(str(token).encode()).hexdigest()
    now = time.time()
    with events.db() as c:
        row = c.execute("SELECT * FROM remote_agents WHERE agent_id=? AND status='active'",
                        (agent_id,)).fetchone()
        if not row:
            return None
        if not hmac.compare_digest(str(row["token_hash"]), th):
            return None
    # T12: polling agents write at most once per LAST_SEEN_INTERVAL.  Expiry is
    # deliberately absent; only revocation and token replacement invalidate it.
    if last_seen_due(agent_id):
        with events.db(write=True) as c:
            if not c.execute("UPDATE remote_agents SET last_seen=? "
                             "WHERE id=? AND status='active' AND token_hash=?",
                             (now, row["id"], th)).rowcount:
                return None  # revoked or replaced since the read
        with _lock:
            _last_seen_mem[agent_id] = now
    out = dict(row)
    out.pop("token_hash", None)
    out["token_expires_at"] = None
    out["scope"] = "remote.agent"
    return out


def touch_agent(agent_id: str, force: bool = False) -> bool:
    """W24: refresh last_seen on agent traffic, at most every
    LAST_SEEN_INTERVAL seconds per agent (blocking; call via the RA pool)."""
    now = time.time()
    with _lock:
        if not force and now - _last_seen_mem.get(agent_id, 0.0) < LAST_SEEN_INTERVAL:
            return False
        _last_seen_mem[agent_id] = now
    with events.db() as c:
        c.execute("UPDATE remote_agents SET last_seen=? WHERE agent_id=?", (now, agent_id))
    return True


def last_seen_due(agent_id: str) -> bool:
    """Cheap in-memory check (safe on the event loop) before touch_agent."""
    with _lock:
        return time.time() - _last_seen_mem.get(agent_id, 0.0) >= LAST_SEEN_INTERVAL


def agent_token_active(agent_id: str, token: str) -> bool:
    """T3: is this still the agent's token? Unlike verify_agent_token this does
    not touch last_seen or the expiry; an open socket may outlive the latter."""
    with events.db() as c:
        row = c.execute("SELECT token_hash FROM remote_agents WHERE agent_id=? AND status='active'",
                        (agent_id,)).fetchone()
    return bool(row) and hmac.compare_digest(
        str(row["token_hash"]), hashlib.sha256(str(token).encode()).hexdigest())


def revoke_agent(agent_id: str, actor: str) -> dict:
    with events.db() as c:
        c.execute("UPDATE remote_agents SET status='revoked', revoked_at=? WHERE agent_id=?",
                  (time.time(), agent_id))
    hub().kick_agent(agent_id)
    secure_audit.append(actor, "REMOTE_AGENT_REVOKED", {"agent_id": agent_id})
    return {"ok": True, "agent_id": agent_id, "status": "revoked"}


def list_agents(tenant: str | None = None) -> list[dict]:
    where, args = " WHERE tenant_id=?" if tenant else "", [tenant] if tenant else []
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT id,agent_id,host,status,created_by,created_at,last_seen,revoked_at,"
            "tenant_id,token_expires_at FROM remote_agents%s ORDER BY id DESC LIMIT 200" % where,
            args).fetchall()]
    for r in rows:
        r["online"] = hub().agent_online(r["agent_id"])
        r["outdated_version"] = hub().agent_outdated(r["agent_id"])
        r["agent_version"] = hub().agent_version(r["agent_id"])
        r["screen_unavailable"] = SCREEN_REASONS.get(hub().agent_screen(r["agent_id"]), "")
        r["duplicate_agent_warning"] = hub().duplicate_warning(r["agent_id"])
    return rows


# CAKRA-87: a Linux agent says whether its screen can be viewed
# (X-Cakra-Remote-Screen: ok | unavailable:<reason>). It declines every request
# when it cannot; the Remote page shows why and disables "Minta Sesi".
SCREEN_REASONS = {
    "wayland": "Layar PC ini tidak bisa dilihat: sesi Wayland. Minta pengguna masuk dengan "
               "sesi \"Ubuntu on Xorg\".",
    "no-display": "Layar PC ini tidak bisa dilihat: tidak ada sesi grafis.",
    "no-tk": "Dialog persetujuan tidak bisa tampil: paket python3-tk belum terpasang di PC ini.",
    "error": "Layar PC ini tidak bisa dilihat (agent gagal membaca sesi).",
}


def clean_screen(raw: str) -> str:
    """'' when the agent can show its screen (or sends nothing: Windows), else a
    known reason code."""
    raw = str(raw or "").strip().lower()
    if not raw.startswith("unavailable"):
        return ""
    why = raw.split(":", 1)[1].strip() if ":" in raw else "error"
    return why if why in SCREEN_REASONS else "error"


# CAKRA-36/38: Python agents before 2.3.0 are refused. Up to 2.1.1 and the
# team build 2.2.2 accept every session without asking; 2.2.0 and 2.2.1 do not
# know the "direct" mode and its bar. The agent names itself in the
# User-Agent; the PowerShell agent sends none. This header is written by the
# endpoint and anybody can fake it, so the check is a safety net against
# forgotten old installs. It does not prove that an agent asked anybody.
PY_AGENT_MIN = (2, 3, 0)
PY_AGENT_MIN_TEXT = "2.3.0"
PY_AGENT_RE = re.compile(r"^CakraDlpRemote\b/?([\d.]*)", re.I)
OUTDATED_ERROR = ("agent Python %s terlalu lama: remote assist butuh versi 2.3.0 atau lebih "
                  "baru (versi lama tidak menampilkan dialog atau tanda sesi dengan benar). "
                  "Perbarui agent di endpoint.")


def agent_version(user_agent: str) -> str:
    """Version a Python agent reports, "" for other clients."""
    m = PY_AGENT_RE.match(str(user_agent or "").strip())
    return (m.group(1)[:20] or "tanpa versi") if m else ""


def outdated_agent(user_agent: str) -> str:
    """Version of a Python agent that is too old for remote sessions, else ""."""
    m = PY_AGENT_RE.match(str(user_agent or "").strip())
    if not m:
        return ""
    parts = [int(p[:6]) for p in m.group(1).split(".") if p][:3]
    if tuple(parts + [0] * (3 - len(parts))) >= PY_AGENT_MIN:
        return ""
    return m.group(1)[:20] or "tanpa versi"


# ── consent mode per role (CAKRA-38) ───────────────────────────────────────
# ask:    the employee gets the dialog and must click accept.
# direct: no dialog; the agent shows the red bar with the operator name and the
#         end button first and confirms it, only then the session is active.
# The server picks the mode when the session is made; the agent follows it.
# Anything that is not exactly "direct" is "ask".
CONSENT_MODES = ("ask", "direct")
DEFAULT_CONSENT_MODE = "ask"
DIRECT_MIN_PURPOSE = 5


def normalize_mode(mode) -> str:
    return "direct" if str(mode or "").strip().lower() == "direct" else "ask"


def consent_modes(tenant: str = "default") -> dict:
    """{role: mode} for every known role, "ask" where nothing is stored."""
    from . import auth
    out = {r: DEFAULT_CONSENT_MODE for r in sorted(auth.VALID_ROLES)}
    meta = {}
    with events.db() as c:
        for r in c.execute("SELECT role,mode,updated_by,updated_at FROM remote_consent_modes "
                           "WHERE tenant_id=?", (tenant or "default",)).fetchall():
            if r["role"] in out:
                out[r["role"]] = normalize_mode(r["mode"])
                meta[r["role"]] = {"updated_by": r["updated_by"], "updated_at": r["updated_at"]}
    return {"modes": out, "updated": meta}


def consent_mode_for(role: str, tenant: str = "default") -> str:
    with events.db() as c:
        r = c.execute("SELECT mode FROM remote_consent_modes WHERE tenant_id=? AND role=?",
                      (tenant or "default", str(role or ""))).fetchone()
    return normalize_mode(r["mode"]) if r else DEFAULT_CONSENT_MODE


def set_consent_mode(role: str, mode: str, actor: str, tenant: str = "default") -> dict:
    """Admins only (checked by the caller). Every change goes to the audit chain
    with the old and the new value."""
    from . import auth
    role = str(role or "").strip().lower()
    mode = str(mode or "").strip().lower()
    if role not in auth.VALID_ROLES:
        raise ValueError("role tidak dikenal")
    if mode not in CONSENT_MODES:
        raise ValueError("mode harus ask atau direct")
    tenant = tenant or "default"
    old = consent_mode_for(role, tenant)
    now = time.time()
    with events.db(write=True) as c:
        c.execute("INSERT INTO remote_consent_modes(tenant_id,role,mode,updated_by,updated_at) "
                  "VALUES(?,?,?,?,?) ON CONFLICT(tenant_id,role) DO UPDATE SET "
                  "mode=excluded.mode,updated_by=excluded.updated_by,"
                  "updated_at=excluded.updated_at", (tenant, role, mode, actor, now))
    secure_audit.append(actor, "REMOTE_CONSENT_MODE_CHANGED", {
        "tenant_id": tenant, "role": role, "old": old, "new": mode})
    obs.log(_log, "consent_mode_changed", tenant=tenant, role=role, old=old, new=mode,
            actor=actor)
    return {"ok": True, "role": role, "mode": mode, "old": old}


def refuse_outdated(sid: str, agent_id: str, version: str) -> None:
    """Close a waiting session whose agent cannot be trusted to ask."""
    secure_audit.append("agent:" + agent_id, "REMOTE_OLD_AGENT_REFUSED",
                        {"session_id": sid, "agent_id": agent_id, "version": version})
    obs.log(_log, "old_agent_refused", level="warning", session_id=sid, agent_id=agent_id,
            version=version)
    s = _row(sid)
    if s and s["status"] == "pending_consent":
        _close(sid, "denied", OUTDATED_ERROR % version, "system")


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


# W27: control messages (events, consent, terminate, commands, the close
# sentinel) and live frames share one socket but not one queue.  Frames go to
# a small byte-bounded buffer that drops the OLDEST frame first; control
# messages are never dropped to make room for frames.  A peer that cannot even
# keep up with control traffic is disconnected (it re-syncs on reconnect)
# instead of silently losing events.
FRAME_QUEUE_MAX = 8
FRAME_QUEUE_BYTES = 24 * 1024 * 1024
CONTROL_QUEUE_MAX = 1000
CLOSE_OVERFLOW = "__overflow__"  # sentinel: close 1013, peer too slow


def _msg_bytes(msg) -> int:
    if isinstance(msg, (str, bytes)):
        return len(msg)
    if isinstance(msg, dict):
        return len(str(msg.get("data_b64") or "")) + 256
    return 64


def _is_frame(msg) -> bool:
    if isinstance(msg, dict):
        return msg.get("type") == "frame"
    if isinstance(msg, str):  # pre-serialized frame (W28)
        return msg.startswith('{"type":"frame"')
    return False


class _ConnQueue:
    """asyncio-loop-confined two-lane queue: control first, then frames."""

    def __init__(self):
        self.control: deque = deque()
        self.frames: deque = deque()
        self.frame_bytes = 0
        self.dropped_frames = 0
        self._ev = asyncio.Event()

    def qsize(self) -> int:
        return len(self.control) + len(self.frames)

    def empty(self) -> bool:
        return not self.control and not self.frames

    def put_nowait(self, msg) -> None:
        if _is_frame(msg):
            n = _msg_bytes(msg)
            self.frames.append((msg, n))
            self.frame_bytes += n
            # always keep the newest frame, drop the oldest beyond the bounds
            while len(self.frames) > 1 and (len(self.frames) > FRAME_QUEUE_MAX
                                            or self.frame_bytes > FRAME_QUEUE_BYTES):
                _, old = self.frames.popleft()
                self.frame_bytes -= old
                self.dropped_frames += 1
        else:
            if len(self.control) >= CONTROL_QUEUE_MAX and msg is not None:
                self.control.clear()
                self.control.append(CLOSE_OVERFLOW)
            elif not (self.control and self.control[-1] == CLOSE_OVERFLOW):
                self.control.append(msg)
        self._ev.set()

    def get_nowait(self):
        if self.control:
            msg = self.control.popleft()
        elif self.frames:
            msg, n = self.frames.popleft()
            self.frame_bytes -= n
        else:
            raise asyncio.QueueEmpty
        if self.empty():
            self._ev.clear()
        return msg

    async def get(self):
        while True:
            try:
                return self.get_nowait()
            except asyncio.QueueEmpty:
                self._ev.clear()
                await self._ev.wait()


class _Conn:
    __slots__ = ("ws", "loop", "queue", "ip", "replaced", "opened", "stats", "kicked", "outdated",
                 "version", "screen")

    def __init__(self, ws, loop, ip: str = ""):
        self.ws = ws
        self.loop = loop
        self.ip = ip
        self.outdated = ""  # version, when too old for remote sessions (CAKRA-36)
        self.version = ""   # what a Python agent reports (CAKRA-38)
        self.screen = ""    # CAKRA-87: why its screen cannot be viewed, "" = it can
        self.replaced: list[str] = []  # client IPs of the conns this one replaced
        self.queue = _ConnQueue()
        self.opened = time.time()
        self.kicked = asyncio.Event()  # credential revoked: close the socket (4401)
        self.stats = {"msgs_in": 0, "bytes_in": 0, "msgs_out": 0, "bytes_out": 0}

    def put(self, msg) -> None:
        """Enqueue on the owning loop thread (never blocks; see _ConnQueue)."""
        self.queue.put_nowait(msg)


class Hub:
    def __init__(self):
        self.agents: dict[str, list[_Conn]] = {}
        self.dash: dict[str, list[_Conn]] = {}
        self.replacements: dict[str, deque] = {}
        self.dup_rejected: dict[str, tuple[float, int]] = {}  # agent_id -> (ts, count)
        self.lock = threading.RLock()

    def register_agent(self, agent_id: str, ws, loop, ip: str = "",
                       host: str = "", outdated: str = "", version: str = "",
                       screen: str = "") -> _Conn:
        """Register an agent socket. A newer connection for the same agent_id
        replaces older ones (zombie sockets): the old conns get a None
        sentinel so their handler closes the stale socket (4000).  When the
        same agent_id replaces more than REPLACE_MAX times within
        REPLACE_WINDOW seconds, raise DuplicateAgent and keep the existing
        connection instead."""
        c = _Conn(ws, loop, ip)
        c.outdated = outdated
        c.version = version
        c.screen = screen          # CAKRA-87: "" = can be viewed, else the reason code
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

    def kick_agent(self, agent_id: str) -> None:
        with self.lock:
            conns = self.agents.pop(agent_id, None) or []
        for c in conns:
            try:
                c.loop.call_soon_threadsafe(c.kicked.set)
            except RuntimeError:  # loop closed: socket is going away
                pass

    def agent_online(self, agent_id: str) -> bool:
        with self.lock:
            return bool(self.agents.get(agent_id))

    def agent_outdated(self, agent_id: str) -> str:
        with self.lock:
            conns = self.agents.get(agent_id)
            return conns[-1].outdated if conns else ""

    def agent_version(self, agent_id: str) -> str:
        with self.lock:
            conns = self.agents.get(agent_id)
            return conns[-1].version if conns else ""

    def agent_screen(self, agent_id: str) -> str:
        with self.lock:
            conns = self.agents.get(agent_id)
            return conns[-1].screen if conns else ""

    def dashboard_sids(self) -> set[str]:
        with self.lock:
            return set(self.dash)

    def stats(self) -> dict:
        with self.lock:
            return {"agents_online": len(self.agents),
                    "agent_sockets": sum(len(v) for v in self.agents.values()),
                    "dashboard_sockets": sum(len(v) for v in self.dash.values()),
                    "replacements_recent": {
                        k: len(v) for k, v in self.replacements.items()
                        if v and time.time() - v[-1] <= REPLACE_WINDOW}}

    def _send(self, conns, msg) -> None:
        for c in list(conns):
            try:
                c.loop.call_soon_threadsafe(c.put, msg)
            except RuntimeError as exc:  # loop closed: socket is going away
                obs.log(_log, "ws_enqueue_failed", level="warning", ip=c.ip,
                        error=str(exc)[:200])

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


OPEN_STATUSES = ("pending_consent", "active")
CLOSED_STATUSES = ("terminated", "denied", "expired")


def publish_agent_status(agent_id: str, reason: str) -> int:
    """C4: tell dashboards of the agent's open sessions whether the agent is
    online right now.  Blocking (DB); call via the RA pool."""
    watched = hub().dashboard_sids()
    if not watched:
        return 0
    with events.db() as c:
        sids = [r[0] for r in c.execute(
            "SELECT id FROM remote_sessions WHERE agent_id=? AND status IN (?,?)",
            (agent_id, *OPEN_STATUSES)).fetchall()]
    msg = {"type": "agent_status", "agent_id": agent_id,
           "online": hub().agent_online(agent_id), "reason": str(reason)[:40],
           "ts": time.time()}
    n = 0
    for sid in sids:
        if sid in watched:
            n += hub().publish_dashboard(sid, msg)
    return n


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
    with _lock, events.db(write=True) as c:
        row = c.execute("SELECT COALESCE(MAX(seq),0) FROM session_events WHERE session_id=?",
                        (sid,)).fetchone()
        seq = int(row[0]) + 1
        now = time.time()
        payload_json = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
        cur = c.execute("INSERT INTO session_events(session_id,seq,ts,kind,actor,payload_json) "
                        "VALUES(?,?,?,?,?,?)", (sid, seq, now, kind, actor, payload_json))
        eid = cur.lastrowid
        c.execute("UPDATE remote_sessions SET last_seq=? WHERE id=?", (seq, sid))
    ev = {"type": "event", "session_id": sid, "seq": seq, "ts": now,
          "kind": kind, "actor": actor, "payload": payload}
    # C4/W17: push the persisted event live, same shape as session_view events
    hub().publish_dashboard(sid, {"type": "session_event", "session_id": sid,
                                  "event": _view_event(sid, {
                                      "id": eid, "seq": seq, "ts": now, "kind": kind,
                                      "actor": actor, "payload_json": payload_json})})
    return ev


def _view_event(sid: str, e: dict) -> dict:
    try:
        e["payload"] = json.loads(e.pop("payload_json") or "{}")
    except ValueError:
        e["payload"] = {}
    if e["payload"].get("artifact"):
        e["payload"]["artifact_url"] = "/api/dlp/remote/sessions/%s/artifacts/%d" % (sid, e["id"])
    return e


def create_session(actor: str, agent_id: str, purpose: str = "",
                   tenant: str = "default", notice_version: str = "v1",
                   role: str = "") -> dict:
    """`role` is the operator's role; the consent mode stored for it (default
    ask) is fixed here for the whole session."""
    if not enabled():
        raise PermissionError("remote assist dimatikan")
    agent = _agent_row(str(agent_id or ""))
    if not agent:
        raise ValueError("agent belum diprovisikan atau sudah dicabut")
    mode = consent_mode_for(role, tenant) if role else DEFAULT_CONSENT_MODE
    purpose = str(purpose or "").strip()
    if mode == "direct" and len(purpose) < DIRECT_MIN_PURPOSE:
        raise ValueError("alasan wajib diisi (minimal %d karakter) untuk akses langsung"
                         % DIRECT_MIN_PURPOSE)
    old = hub().agent_outdated(agent["agent_id"])
    if old:
        refuse_outdated("", agent["agent_id"], old)
        raise ValueError(OUTDATED_ERROR % old)
    now = time.time()
    with events.db() as c:
        pending = c.execute("SELECT COUNT(*) FROM remote_sessions WHERE actor=? AND status='pending_consent'",
                            (actor,)).fetchone()[0]
        if int(pending) >= 1:
            raise ValueError("masih ada permintaan consent yang menunggu")
    sid = uuid.uuid4().hex
    timeout = consent_timeout()
    with events.db() as c:
        c.execute(
            "INSERT INTO remote_sessions(id,ts,actor,agent_id,host,purpose,status,"
            "consent_deadline,expires_at,notice_version,tenant_id,consent_mode,actor_role) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (sid, now, actor, agent["agent_id"], agent.get("host") or "", purpose[:500],
             "pending_consent", now + timeout, now + timeout, str(notice_version)[:32], tenant,
             mode, str(role or "")[:32]))
    ev = _event(sid, "consent_requested", actor, {
        "purpose": purpose[:500], "deadline": now + timeout,
        "notice_version": str(notice_version)[:32], "mode": mode, "role": str(role or "")[:32],
    })
    hub().publish_agent(agent["agent_id"], {
        "type": "consent_request", "session_id": sid, "actor": actor,
        "purpose": purpose[:500], "deadline": now + timeout,
        "notice_version": str(notice_version)[:32],
        "mode": mode,
        "commands": list(COMMANDS),
        # durations, so the agent does not depend on the clock of its PC
        "consent_seconds": timeout, "session_seconds": session_ttl(),
    })
    secure_audit.append(actor, "REMOTE_SESSION_REQUESTED", {
        "session_id": sid, "agent_id": agent["agent_id"], "purpose": purpose[:500],
        "consent_deadline": now + timeout, "consent_mode": mode, "role": str(role or "")[:32],
    })
    obs.log(_log, "session_requested", session_id=sid, agent_id=agent["agent_id"], actor=actor,
            mode=mode)
    return {**(_row(sid) or {}), "event": ev}


def consent(sid: str, decision: str, actor: str = "endpoint-user", mode: str = "",
            indicator: bool = False, recording_notice: bool = False) -> dict:
    """The agent's answer. `mode` is the mode the agent handled the request
    in and `indicator` whether the bar with the end button is on screen.
    `recording_notice`: the agent (2.5.0+) told the employee that live view is
    recorded; without it live frames of this session are not recorded.
    A direct session becomes active only with mode=direct and indicator=True;
    an ask session refuses an answer that claims direct."""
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
    want = normalize_mode(s.get("consent_mode"))
    said = str(mode or "").strip().lower()
    if want == "direct" and (said != "direct" or indicator is not True):
        _close(sid, "denied", "agent tidak mengonfirmasi tanda sesi di layar", "system")
        raise ValueError("akses langsung butuh konfirmasi tanda sesi dari agent 2.3.0")
    if want == "ask" and said not in ("", "ask"):
        _close(sid, "denied", "agent menjawab dengan mode yang salah", "system")
        raise ValueError("sesi ini harus disetujui pengguna")
    with events.db() as c:
        c.execute("UPDATE remote_sessions SET status='active',consent_at=?,consent_by=?,"
                  "expires_at=?,indicator_at=?,recording_notice=? WHERE id=?",
                  (now, actor, now + session_ttl(), now if indicator is True else None,
                   1 if recording_notice is True else 0, sid))
    _event(sid, "indicator_confirmed" if want == "direct" else "consent_accepted", actor,
           {"expires_at": now + session_ttl(), "mode": want, "indicator": indicator is True,
            "recording_notice": recording_notice is True})
    hub().publish_agent(s["agent_id"], {"type": "session_active", "session_id": sid,
                                        "expires_at": now + session_ttl(), "mode": want})
    secure_audit.append(actor, "REMOTE_SESSION_DIRECT_STARTED" if want == "direct"
                        else "REMOTE_SESSION_CONSENTED",
                        {"session_id": sid, "consent_mode": want, "indicator": indicator is True,
                         "recording_notice": recording_notice is True})
    obs.log(_log, "session_consented", session_id=sid, actor=actor, mode=want)
    return {"ok": True, "session_id": sid, "status": "active",
            "expires_at": now + session_ttl()}


def _close(sid: str, status: str, reason: str, actor: str = "system") -> None:
    now = time.time()
    with events.db(write=True) as c:
        row = c.execute("SELECT status FROM remote_sessions WHERE id=?", (sid,)).fetchone()
        if not row:
            return
        if row["status"] in ("terminated", "denied", "expired"):
            return
        c.execute("UPDATE remote_sessions SET status=?,terminated_at=?,termination_reason=? "
                  "WHERE id=?", (status, now, str(reason)[:300], sid))
    with _lock:
        _cmd_queue.pop(sid, None)
    try:  # CAKRA-30: the open live stretch becomes a recording
        remote_recording.session_closed(sid, status)
    except Exception as exc:
        obs.log(_log, "recording_close_failed", level="error", session_id=sid,
                error=str(exc)[:200])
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


def end_by_endpoint(sid: str, user: str, reason: str = "") -> dict:
    """The employee (or their agent) ends an active session."""
    s = _row(sid)
    if not s or s["status"] != "active":
        raise ValueError("sesi tidak aktif")
    _close(sid, "terminated", str(reason or "") or "diakhiri di endpoint",
           "endpoint:" + str(user or "user")[:64])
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
                                        "expires_at": new_exp, "seconds": new_exp - now})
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
    old = hub().agent_outdated(s["agent_id"])
    if old:
        raise ValueError(OUTDATED_ERROR % old)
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
    queued = False
    if not delivered and cmd != "frame":  # C5: hold it until the agent is back
        _enqueue_cmd(sid, msg)
        queued = True
        if hub().agent_online(s["agent_id"]):  # agent reconnected meanwhile
            for m in take_queued(s["agent_id"], [sid]):
                hub().publish_agent(s["agent_id"], m)
    mode = normalize_mode(s.get("consent_mode"))
    if cmd != "frame" or _first_frame(sid):  # live view: only its start is audited
        secure_audit.append(actor, "REMOTE_COMMAND", {"session_id": sid, "cmd": cmd,
                                                      "cmd_id": cid, "delivered": delivered,
                                                      "queued": queued, "consent_mode": mode})
    out = {"ok": True, "session_id": sid, "cmd": cmd, "cmd_id": cid,
           "delivered": delivered > 0}
    if queued:
        out["queued"] = True
    return out


_live_started: dict[str, float] = {}


def _first_frame(sid: str) -> bool:
    """True once per session, for the first live frame (CAKRA-38: every kind of
    command shows up in the audit chain, without 1-2 entries per second)."""
    with _lock:
        if sid in _live_started:
            return False
        now = time.time()
        for k in [k for k, ts in _live_started.items() if now - ts > 86400]:
            _live_started.pop(k, None)
        _live_started[sid] = now
        return True


# C5/W10: non-frame commands for an offline agent are held per session and
# delivered after the agent's next hello.  Bounded per session, and dropped
# after ISSUED_CMD_TTL (the agent's result would be rejected after that).
CMD_QUEUE_PER_SESSION = 20
_cmd_queue: dict[str, deque] = {}


def _enqueue_cmd(sid: str, msg: dict) -> None:
    with _lock:
        dq = _cmd_queue.setdefault(sid, deque())
        dq.append((time.time(), msg))
        while len(dq) > CMD_QUEUE_PER_SESSION:
            _, old = dq.popleft()
            obs.log(_log, "command_queue_dropped", level="warning", session_id=sid,
                    cmd=old.get("cmd"), cmd_id=old.get("cmd_id"))


def take_queued(agent_id: str, sids: list[str] | None = None) -> list[dict]:
    """Pop queued commands for the agent's ACTIVE, unexpired sessions
    (oldest first).  Blocking (DB); call via the RA pool."""
    with _lock:
        if not _cmd_queue:
            return []
        cand = [k for k in _cmd_queue if sids is None or k in sids]
    if not cand:
        return []
    now = time.time()
    with events.db() as c:
        live = {r[0] for r in c.execute(
            "SELECT id FROM remote_sessions WHERE agent_id=? AND status='active' "
            "AND expires_at>=? AND id IN (%s)" % ",".join("?" * len(cand)),
            (agent_id, now, *cand)).fetchall()}
    out: list[tuple[float, dict]] = []
    with _lock:
        for sid in live:
            for ts, msg in _cmd_queue.pop(sid, ()):
                if now - ts <= ISSUED_CMD_TTL:
                    out.append((ts, msg))
    out.sort(key=lambda t: t[0])
    if out:
        obs.log(_log, "command_queue_flushed", agent_id=agent_id, count=len(out))
    return [m for _, m in out]


def _purge_cmd_queue() -> None:
    now = time.time()
    with _lock:
        for sid in list(_cmd_queue):
            dq = _cmd_queue[sid]
            while dq and now - dq[0][0] > ISSUED_CMD_TTL:
                dq.popleft()
            if not dq:
                _cmd_queue.pop(sid, None)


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


def _image_mime(raw: bytes) -> str:
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if raw.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    return ""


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
        mime = _image_mime(raw)  # C1/W25: PNG (old agents) or JPEG
        if not mime:
            raise ValueError("snapshot bukan PNG/JPEG")
        art = secure_store.write_artifact(_artifact_path(sid, "snap"),
                                          raw, aad=sid.encode())
        _event(sid, "snapshot", actor, {"artifact": str(art["path"]),
                                         "sha256": art["sha256"], "bytes": len(raw),
                                         "mime": mime})
    elif cmd == "frame":
        try:
            raw = base64.b64decode(data_b64, validate=True)
        except Exception:
            raise ValueError("frame base64 tidak valid")
        if len(raw) > MAX_FRAME_BYTES:
            raise ValueError("frame terlalu besar")
        mime = _image_mime(raw)
        if not mime:
            raise ValueError("frame bukan PNG/JPEG")
        # W28: serialize once here (RA thread) instead of once per dashboard
        # socket on the event loop; _is_frame() relies on "type" coming first.
        hub().publish_dashboard(sid, json.dumps({
            "type": "frame", "session_id": sid, "ts": time.time(),
            "mime": mime, "bytes": len(raw), "data_b64": data_b64,
        }, separators=(",", ":")))
        # CAKRA-30: after the dashboards got it; only a bounded queue put here
        try:
            remote_recording.offer_frame(s, raw, mime)
        except Exception as exc:  # a recording problem never stops live view
            obs.log(_log, "recording_offer_failed", level="error", session_id=sid,
                    error=str(exc)[:200])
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
            "SELECT id,actor,host,purpose,consent_deadline,notice_version,consent_mode "
            "FROM remote_sessions "
            "WHERE agent_id=? AND status='pending_consent' AND consent_deadline>=? "
            "ORDER BY ts ASC", (agent_id, now)).fetchall()]
    for r in rows:
        r["consent_seconds"] = float(r["consent_deadline"]) - now
        r["session_seconds"] = session_ttl()
        r["mode"] = normalize_mode(r.pop("consent_mode", ""))
    return rows


def session_view(sid: str) -> dict:
    s = _row(sid)
    if not s:
        raise ValueError("sesi tidak ditemukan")
    with events.db() as c:  # W33: the LATEST MAX_EVENTS, returned oldest first
        evs = [dict(r) for r in c.execute(
            "SELECT id,seq,ts,kind,actor,payload_json FROM session_events "
            "WHERE session_id=? ORDER BY seq DESC LIMIT ?", (sid, MAX_EVENTS)).fetchall()]
    evs.reverse()
    evs = [_view_event(sid, e) for e in evs]
    return {"ok": True, "session": s, "events": evs,
            "agent_online": hub().agent_online(s["agent_id"]),
            "duplicate_agent_warning": hub().duplicate_warning(s["agent_id"]),
            "recording": remote_recording.session_status(sid)}


def artifact(sid: str, event_id: int) -> tuple[bytes, str]:
    with events.db() as c:
        r = c.execute("SELECT payload_json FROM session_events WHERE id=? AND session_id=?",
                      (int(event_id), sid)).fetchone()
    if not r:
        raise ValueError("artifact tidak ditemukan")
    p = json.loads(r["payload_json"] or "{}")
    path = p.get("artifact")
    if not path:
        if p.get("artifact_purged_at"):
            raise ValueError("artifact sudah dihapus (retensi)")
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
            "agents": list_agents(tenant), "connections": hub().stats(),
            "consent_modes": consent_modes(tenant or "default")["modes"],
            "min_python_agent": PY_AGENT_MIN_TEXT}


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


def artifact_retention_days() -> int:
    """REMOTE_ARTIFACT_RETENTION_DAYS (default 180, above one 3-monthly backup
    cycle; CAKRA-31); 0 disables purging. Recordings follow the same rule."""
    return max(0, min(3650, _env_int("REMOTE_ARTIFACT_RETENTION_DAYS", 180)))


ARTIFACT_PURGE_INTERVAL = 3600.0


def purge_artifacts(days: int | None = None, now: float | None = None) -> dict:
    """W32: delete artifact files of CLOSED sessions that ended more than
    `days` ago and mark their events (artifact -> artifact_purged_at).
    Sessions that are pending/active are never touched.  Blocking."""
    days = artifact_retention_days() if days is None else int(days)
    if days <= 0:
        return {"ok": True, "disabled": True, "sessions": 0, "files": 0}
    now = time.time() if now is None else now
    cutoff = now - days * 86400
    with events.db() as c:
        sids = [r[0] for r in c.execute(
            "SELECT id FROM remote_sessions WHERE status IN (?,?,?) "
            "AND artifacts_purged_at IS NULL AND COALESCE(terminated_at, expires_at, ts) < ? "
            "ORDER BY ts ASC LIMIT 200", (*CLOSED_STATUSES, cutoff)).fetchall()]
    root = ARTIFACT_DIR.resolve()
    total_files = 0
    for sid in sids:
        files = 0
        with events.db(write=True) as c:
            st = c.execute("SELECT status FROM remote_sessions WHERE id=?", (sid,)).fetchone()
            if not st or st[0] not in CLOSED_STATUSES:  # re-check: never active ones
                continue
            evs = c.execute("SELECT id,payload_json FROM session_events WHERE session_id=? "
                            "AND payload_json LIKE '%\"artifact\"%'", (sid,)).fetchall()
            for eid, pj in evs:
                try:
                    p = json.loads(pj or "{}")
                except ValueError:
                    continue
                path = p.pop("artifact", None)
                if not path:
                    continue
                try:
                    fp = Path(path).resolve()
                    if fp.parent.parent == root and fp.parent.name == sid:
                        fp.unlink(missing_ok=True)
                        files += 1
                except OSError as exc:
                    obs.log(_log, "artifact_purge_error", level="warning", session_id=sid,
                            error=str(exc)[:200])
                p["artifact_purged_at"] = now
                c.execute("UPDATE session_events SET payload_json=? WHERE id=?",
                          (json.dumps(p, ensure_ascii=False, sort_keys=True, default=str), eid))
            c.execute("UPDATE remote_sessions SET artifacts_purged_at=? WHERE id=?", (now, sid))
            remote_recording.mark_purged(sid, now)  # CAKRA-30: files go with the folder
        sdir = ARTIFACT_DIR / sid
        try:
            if sdir.resolve().parent == root and sdir.is_dir():
                for leftover in sdir.iterdir():  # e.g. *.tmp from a crashed write
                    if leftover.is_file():
                        leftover.unlink(missing_ok=True)
                sdir.rmdir()
        except OSError:
            pass
        total_files += files
        secure_audit.append("system", "REMOTE_ARTIFACTS_PURGED",
                            {"session_id": sid, "files": files, "retention_days": days})
    if sids:
        remote_recording.rescan_usage()
        obs.log(_log, "artifacts_purged", sessions=len(sids), files=total_files,
                retention_days=days)
    return {"ok": True, "sessions": len(sids), "files": total_files}


def start_sweeper() -> None:
    global _sweeper_started
    if _sweeper_started:
        return
    _sweeper_started = True
    remote_recording.start()  # CAKRA-30: writer, builder, finish what a restart left

    def loop():
        next_purge = time.time() + 60  # first purge shortly after startup
        while True:
            time.sleep(5)
            try:
                sweep()
                _purge_cmd_queue()
                remote_recording.tick()
            except Exception as exc:
                obs.log(_log, "sweep_error", level="error", error=str(exc))
            if time.time() >= next_purge:
                next_purge = time.time() + ARTIFACT_PURGE_INTERVAL
                try:
                    purge_artifacts()
                except Exception as exc:
                    obs.log(_log, "artifact_purge_error", level="error", error=str(exc))

    threading.Thread(target=loop, daemon=True, name="remote-assist-sweeper").start()
