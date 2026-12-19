"""CAKRA SIAGA Orchestrator — API + pipeline + HITL + terminal ter-scope.

Urutan pipeline: scout → analyst → soc → infra(report). Deterministik; LLM tidak
pernah jadi ketergantungan utama demo. Demo TIDAK BOLEH mati — error dicatat audit.

PERBAIKAN vs GarudaSecOps:
  - SEMUA /api/* dilindungi token (Depends(require_auth)) kecuali /api/login & /api/health.
  - Terminal SSH ter-scope via WebSocket /ws/terminal/{id} (auth via cookie sesi).
  - Audit AUTH_DISABLED saat startup bila password admin kosong (mode dev/playback).
"""
from __future__ import annotations

import asyncio
import functools
import html
import json
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

from fastapi import (Query, Depends, FastAPI, File, Header, HTTPException, Request, UploadFile, WebSocket,
                     WebSocketDisconnect)
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .agents import analyst, infra, scout, soc
from .core import agent_loop, agent_progress, auth, c2, events, fleet, gateway, intel, radar, radar_v2, terminal, tools
from .core import body_limit, legacy, lifecycle, summary
from .core import endpoint_activity, endpoint_activity_api  # CAKRA-64
from .core import backup_export  # CAKRA-31
from . import device_policy_api  # CAKRA-63
from . import uninstall_api  # CAKRA-66
from . import agent_update_api  # CAKRA-90
from .core import dlp_agent_update  # CAKRA-90
from . import enroll_api  # CAKRA-91
from . import backup_export_api  # CAKRA-31
from .core import (access, casemgmt, deception, dlp, dlp_connectors, dlp_device_policy, dlp_encrypt, dlp_flow, dlp_malware, dlp_playbooks, dlp_policy, dlp_token_bind, dlp_uninstall, dlp_watermark, dspm, edr, hunts,
                   identity, misp, netparse, obs, pam, pam_access, remote_assist, remote_recording, runtime, secure_audit, tenancy,
                   otparse, sandbox_service, siem, sigma, soar, sourcehealth, ueba, vulnmgmt, web_session)

PANEL_VERSION = "0.4.0-hardened"  # the one place for the panel version (shown in the page footer)
app = FastAPI(title="CAKRA SIAGA", version=PANEL_VERSION)

BASE_DIR = Path(__file__).resolve().parent
TPL_PATH = BASE_DIR / "web" / "templates"

# Cockpit UI overlay. Mount before /static: Starlette matches the first mount.
UI_TPL_PATH = TPL_PATH / "ui"
UI_STATIC_DIR = BASE_DIR / "web" / "ui"
if UI_STATIC_DIR.is_dir():
    app.mount("/static/ui", StaticFiles(directory=UI_STATIC_DIR), name="ui_static")

app.mount("/static", StaticFiles(directory=BASE_DIR / "web" / "static"), name="static")


def _env_pos_int(name: str, default: int, lo: int = 1, hi: int = 256) -> int:
    try:
        return max(lo, min(hi, int(os.environ.get(name, str(default)))))
    except (TypeError, ValueError):
        return default


# Dedicated pool for Remote Assist blocking work (DB, crypto, hash-chain audit)
# so live frames/consent never queue behind LLM, SSH, SSE or recon jobs that
# share the default executor.
RA_POOL_WORKERS = _env_pos_int("RA_POOL_WORKERS", 4, 1, 32)
DEFAULT_POOL_WORKERS = _env_pos_int("DEFAULT_POOL_WORKERS", 32, 8, 256)
ANYIO_THREAD_TOKENS = _env_pos_int("ANYIO_THREAD_TOKENS", 40, 8, 512)
_ra_pool_obj: ThreadPoolExecutor | None = None
_ra_pool_lock = threading.Lock()


def _ra_pool() -> ThreadPoolExecutor:
    global _ra_pool_obj
    if _ra_pool_obj is None:
        with _ra_pool_lock:
            if _ra_pool_obj is None:
                _ra_pool_obj = ThreadPoolExecutor(max_workers=RA_POOL_WORKERS,
                                                  thread_name_prefix="ra")
    return _ra_pool_obj


async def _ra(fn, *args, **kwargs):
    """Run a blocking Remote Assist call on the dedicated RA executor."""
    if kwargs:
        fn = functools.partial(fn, *args, **kwargs)
        args = ()
    return await asyncio.get_running_loop().run_in_executor(_ra_pool(), fn, *args)


def _ui_page(page: str):
    """Return new cockpit UI HTML if present, else None (fallback to legacy)."""
    p = UI_TPL_PATH / page
    if p.is_file():
        return HTMLResponse(p.read_text())
    return None


# CAKRA-56 (M8): the one Content-Security-Policy for every HTML page. Scripts come
# only from this origin (no inline code, no eval): page scripts live in
# web/ui/assets/js/pages/, inline on*= handlers became data-on-* (cakra-boot.js).
# style-src keeps 'unsafe-inline' for style="" attributes and xterm's injected
# <style>. connect-src 'self' covers same-origin ws:/wss: (PAM terminal, Remote
# Assist live). data:/blob: images and blob: media are the remote screenshots,
# live frames and recordings.
CSP_POLICY = "; ".join((
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "media-src 'self' blob:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "worker-src 'self'",
    "frame-src 'none'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
))
# Non-HTML responses (JSON, downloads) keep the small policy they always had.
CSP_BASELINE = "frame-ancestors 'none'; base-uri 'self'"
# CAKRA_CSP_REPORT_ONLY=1: send CSP_POLICY as Content-Security-Policy-Report-Only
# (browser only logs violations); the baseline above stays enforced.
CSP_REPORT_ONLY = os.environ.get("CAKRA_CSP_REPORT_ONLY", "").strip().lower() in ("1", "true", "yes")


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    resp = await call_next(request)
    is_html = "text/html" in resp.headers.get("content-type", "")
    if is_html:
        resp.headers["Cache-Control"] = "no-store, max-age=0"
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    resp.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    resp.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    if is_html and CSP_REPORT_ONLY:
        resp.headers.setdefault("Content-Security-Policy-Report-Only", CSP_POLICY)
    resp.headers.setdefault("Content-Security-Policy",
                            CSP_POLICY if is_html and not CSP_REPORT_ONLY else CSP_BASELINE)
    if request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").lower() == "https":
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return resp


_SENSITIVE_PREFIXES = (
    "/admin", "/auth", "/pam", "/api/users", "/api/mfa",
    "/api/dlp/remote", "/api/remote",
)


# High-rate read-only polling of Remote Assist state: the session page polls
# the session view every ~2.5 s and the live view asks for frames 1-2.5x/s.
# Auditing each hit filled the hash chain and blocked the event loop (L8).
# Control actions (create, consent, snapshot, chat, processes, connections,
# terminate, extend, agent provisioning) and artifact reads stay audited.
_AUDIT_QUIET_GET = re.compile(
    r"^/api/dlp/remote/(?:state|agents|sessions|pending|sessions/[^/]+)/?$")
_SKIP_AUDIT_SCOPE_KEY = "cakra.skip_sensitive_audit"


def _skip_sensitive_audit(request: Request) -> None:
    """Called by a route to mark its own request as not worth auditing."""
    request.scope[_SKIP_AUDIT_SCOPE_KEY] = True


def _sensitive_audit_write(token: str, method: str, path: str, status: int, query: str,
                           ip: str, ua: str) -> None:
    try:
        actor = auth.get_token_actor(token) if token else ""
        if not actor:
            return
        user = auth.get_user_by_username(actor)
        actor_id = int(user["id"]) if user else None
        if method in ("GET", "HEAD"):  # repeated reads are counted, not written one by one
            secure_audit.record_access(actor, method, path, status, query, ip=ip,
                                       user_agent=ua, actor_id=actor_id)
        else:
            secure_audit.append(actor, "sensitive_access",
                                {"method": method, "status": status, "query": query},
                                actor_id=actor_id, target=path, ip=ip, user_agent=ua,
                                mirror=False)
    except Exception as exc:
        events.audit("auth", "PAM_AUDIT_ERROR", f"{type(exc).__name__}: {exc}"[:240])


@app.on_event("shutdown")
def _flush_access_audit() -> None:
    secure_audit.flush_access()


@app.middleware("http")
async def _pam_sensitive_request_audit(request: Request, call_next):
    response = await call_next(request)
    path = request.url.path
    if not path.startswith(_SENSITIVE_PREFIXES):
        return response
    if path in ("/auth/login", "/api/login", "/api/health"):
        return response
    if request.scope.get(_SKIP_AUDIT_SCOPE_KEY):
        return response
    if request.method in ("GET", "HEAD") and _AUDIT_QUIET_GET.match(path):
        return response
    token = ""
    authz = request.headers.get("authorization", "")
    if authz.lower().startswith("bearer "):
        token = authz.split(" ", 1)[1].strip()
    if not token:
        token = request.cookies.get("garuda_token", "")
    if not token:
        return response
    ip = request.client.host if request.client else ""
    args = (token, request.method, path, response.status_code,
            str(request.url.query)[:300], ip, request.headers.get("user-agent", "")[:300])
    # Token lookup + hash-chain append are blocking SQLite work: keep them off
    # the event loop (Remote Assist paths use their dedicated pool).
    try:
        if path.startswith(("/api/dlp/remote", "/api/remote")):
            await _ra(_sensitive_audit_write, *args)
        else:
            await asyncio.to_thread(_sensitive_audit_write, *args)
    except Exception as exc:  # pool gone or database unusable: the request already ran
        obs.log(_ws_log, "sensitive_audit_error", level="error", path=path,
                error="%s: %s" % (type(exc).__name__, str(exc)[:200]))
    return response


_MB = 1024 * 1024  # multipart framing gets 1 MB on top of the file itself
app.add_middleware(body_limit.BodyLimitMiddleware, limits=(
    ("/api/dlp/playbooks/fingerprint", dlp_playbooks.MAX_FINGERPRINT + _MB),
    ("/api/dlp/protected-docs", dlp_playbooks.MAX_FINGERPRINT + _MB),  # CAKRA-80
    ("/api/dlp/playbooks", 16 * _MB),
    ("/api/dlp/encrypt/decrypt", dlp_encrypt.MAX_FILE + _MB),   # CAKRA-81
    # CAKRA-72: raw body; the handler stops at MAX_FILE itself with a clean 413, this
    # is the backstop (a limit hit inside receive() turns into a 500 behind the
    # BaseHTTPMiddleware of the security headers).
    ("/api/siem/evidence/upload/", casemgmt.MAX_FILE + _MB),
    ("/api/sandbox/submit", sandbox_service.MAX_SAMPLE + _MB)))
# CAKRA-84 (N8): added after BodyLimit = runs before it, after the cookie is a Bearer
# header (CookieAuth below runs first). Login and role are checked before any byte
# of these bodies is read.
app.add_middleware(body_limit.UploadAuthMiddleware, identify=auth.identity, guards=(
    ("POST", "/api/dlp/encrypt/decrypt", access.ADMIN, True),
    ("POST", "/api/dlp/playbooks/fingerprint", access.FLOW, True),   # raw body since N8 fix
    ("POST", "/api/dlp/protected-docs", access.FLOW, True),
    ("POST", "/api/siem/evidence/upload/", access.CASE, False),
    ("POST", "/api/sandbox/submit", access.CASE, True)))
# Added last = runs first: the audit above only sees URLs without a token.
app.add_middleware(web_session.CookieAuthMiddleware)
# CAKRA-43: added after that one, so it runs before it. Legacy module APIs answer
# 404 to everyone unless CAKRA_LEGACY_MODULES=1; the endpoint map is in core/legacy.py.
app.add_middleware(legacy.LegacyGateMiddleware)


def _openapi() -> dict:
    """The schema at /openapi.json leaves the gated routes out too."""
    from fastapi.openapi.utils import get_openapi
    schema = get_openapi(title=app.title, version=app.version, routes=app.routes)
    if not legacy.enabled():
        schema["paths"] = {path: {m: op for m, op in ops.items() if not legacy.is_legacy(m, path)}
                           for path, ops in schema.get("paths", {}).items()}
        schema["paths"] = {path: ops for path, ops in schema["paths"].items() if ops}
    return schema


app.openapi = _openapi

PATROL_INTERVAL = int(os.environ.get("PATROL_INTERVAL", "30"))
DEMO_MODE = os.environ.get("DEMO_MODE", "playback")


class EnrollBody(BaseModel):
    name: str
    host: str
    ssh_port: int = 22
    user: str
    agent_dir: str = "/opt/garuda"


class LoginBody(BaseModel):
    username: str = "admin"
    password: str
    mfa_code: str = ""


class MfaCodeBody(BaseModel):
    code: str = ""


class DlpPlaybookBody(BaseModel):
    name: str
    description: str = ""
    label: str = ""
    mode: str = "warn"
    rules: list[dict] = []
    note: str = ""


class PlaybookRuleBody(BaseModel):
    rule_type: str
    name: str = ""
    description: str = ""
    config: dict = {}
    positive_examples: list[str] = []
    negative_examples: list[str] = []
    enabled: bool = True


class PlaybookActivateBody(BaseModel):
    version: int | None = None
    note: str = ""


class PlaybookRollbackBody(BaseModel):
    target_version: int


class PlaybookTestBody(BaseModel):
    text: str = ""  # limit: _playbook_test_text
    filename: str = Field("", max_length=1000)
    path: str = Field("", max_length=4000)
    sha256: str = Field("", max_length=128)
    size: int = 0
    version: int | None = None


class RemoteAgentBody(BaseModel):
    agent_id: str
    host: str = ""


class RemoteSessionBody(BaseModel):
    agent_id: str
    purpose: str = ""
    notice_version: str = "v1"


class RemoteConsentBody(BaseModel):
    decision: str
    user: str = "endpoint-user"
    mode: str = ""            # CAKRA-38: mode the agent handled the request in
    indicator: bool = False   # the bar with the end button is on screen


class RemoteCommandBody(BaseModel):
    cmd: str
    text: str = ""
    quality: int = 60


class CreateUserBody(BaseModel):
    username: str
    password: str
    role: str = "operator"
    full_name: str = ""
    email: str = ""
    is_active: bool = True
    tenant: str = ""  # empty = tenant of whoever creates the user


class UpdateUserBody(BaseModel):
    password: str | None = None
    role: str | None = None
    full_name: str | None = None
    email: str | None = None
    is_active: bool | None = None
    tenant: str | None = None


class RegisterBody(BaseModel):
    username: str
    password: str
    role: str = "user"
    full_name: str = ""
    email: str = ""
    is_active: bool = True
    tenant: str = ""


class RoleBody(BaseModel):
    role: str


class DisableBody(BaseModel):
    is_active: bool | None = None
    disabled: bool | None = None


class RefreshBody(BaseModel):
    refresh_token: str = ""  # browsers send the cookie instead


class BreakGlassBody(BaseModel):
    reason: str
    duration_minutes: int = 15


class PatchProposeBody(BaseModel):
    server_id: int
    path: str
    bug: str = ""
    severity: str = "medium"


class TestConnBody(BaseModel):
    host: str
    ssh_port: int = 22
    user: str


class UpdateServerBody(BaseModel):
    name: str | None = None
    host: str | None = None
    ssh_port: int | None = None
    user: str | None = None
    agent_dir: str | None = None


class ModeBody(BaseModel):
    mode: str


class TenantCreateBody(BaseModel):
    name: str
    display_name: str = ""
    note: str = ""


class TenantUpdateBody(BaseModel):
    display_name: str | None = None
    status: str | None = None
    note: str | None = None


@app.on_event("startup")
async def _startup_executors() -> None:
    """Size the shared thread pools for the single-worker demo box: the stock
    default executor (min(32, cpu+4) = 8 threads on 4 cores) is shared by
    asyncio.to_thread callers, and anyio's limiter (40) by sync routes."""
    loop = asyncio.get_running_loop()
    loop.set_default_executor(ThreadPoolExecutor(max_workers=DEFAULT_POOL_WORKERS,
                                                 thread_name_prefix="default"))
    try:
        import anyio.to_thread
        anyio.to_thread.current_default_thread_limiter().total_tokens = ANYIO_THREAD_TOKENS
    except Exception:  # anyio API drift must not stop the panel (DB not ready yet)
        pass
    _ra_pool()


@app.on_event("shutdown")
def _shutdown_executors() -> None:
    global _ra_pool_obj
    with _ra_pool_lock:
        pool, _ra_pool_obj = _ra_pool_obj, None
    if pool is not None:
        pool.shutdown(wait=False, cancel_futures=True)


def _install_access_log_redaction() -> None:
    """Redaksi kredensial di query string dari access log uvicorn.

    Uvicorn access record membawa args = (client, method, full_path, version,
    status); full_path ada di index 2 dan memuat query string. Kita mutasi
    full_path di dalam args, TIDAK mengganti record.msg/args, supaya formatter
    uvicorn (yang meng-unpack 5-tuple) tidak rusak.
    """
    import logging
    import re as _re

    pattern = _re.compile(r"([?&](?:token|access_token|api_key|key|secret)=)[^&\s\"]+",
                          _re.IGNORECASE)

    def _redact_text(text: str) -> str:
        return pattern.sub(r"\1***", text)

    class _Redact(logging.Filter):
        def filter(self, record: logging.LogRecord) -> bool:
            try:
                # Path uvicorn: args adalah 5-tuple, full_path di index 2.
                args = record.args
                if isinstance(args, tuple) and len(args) >= 3:
                    full_path = args[2]
                    if isinstance(full_path, str) and ("token=" in full_path or
                                                       "secret=" in full_path or
                                                       "api_key=" in full_path or
                                                       "key=" in full_path):
                        red = _redact_text(full_path)
                        if red != full_path:
                            record.args = args[:2] + (red,) + args[3:]
                    return True
                # Path generik (bukan uvicorn 5-tuple): redaksi teks pesan.
                msg = record.getMessage()
            except Exception:
                return True
            red = _redact_text(msg)
            if red != msg:
                record.msg = red
                record.args = ()
            return True

    def _attach(lg: "logging.Logger") -> None:
        if not any(isinstance(f, _Redact) for f in lg.filters):
            lg.addFilter(_Redact())
        for h in lg.handlers:
            if not any(isinstance(f, _Redact) for f in h.filters):
                h.addFilter(_Redact())

    for name in ("uvicorn.access", "uvicorn", "gunicorn.access", ""):
        _attach(logging.getLogger(name) if name else logging.getLogger())


@app.on_event("startup")
def _startup() -> None:
    _install_access_log_redaction()
    lifecycle.claim()  # before anything touches the database
    lifecycle.begin()
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    runtime.init_db()
    auth.ensure_superadmin()
    auth.audit_startup()
    fleet.ensure_keypair()
    c2.init_db()
    siem.init_db()
    siem.ensure_source("cakra-panel", "auth", "Panel login audit bridge")
    edr.init_db()
    soar.init_db()
    identity.init_db()
    sigma.init_db()
    misp.init_db()
    vulnmgmt.init_db()
    hunts.init_db()
    casemgmt.init_db()
    ueba.init_db()
    deception.init_db()
    dlp.init_db()
    dlp_playbooks.init_db()
    dlp_agent_update.init_db()  # CAKRA-90
    remote_assist.init_db()
    remote_assist.start_sweeper()
    dspm.init_db()
    dlp_connectors.init_db()
    endpoint_activity.init_db()  # CAKRA-64
    backup_export.init_db()  # CAKRA-31
    backup_export.recover()
    soar.ensure_dlp_playbooks()
    soar.ensure_detection_playbooks()
    siem.register_hook(soar.on_detection)  # DLP response playbooks run on this hook
    if legacy.enabled():  # CAKRA-43: fleet patrol only serves the legacy fleet module
        _start_patrol_loop()
    _start_ops_loop()


@app.on_event("shutdown")
def _stop_background() -> None:
    """Inside systemd's TimeoutStopSec=20: uvicorn gives open connections 10 s first."""
    _SECOPS.stop()
    lifecycle.stop(2)
    soar.shutdown(6)


def _start_patrol_loop() -> None:
    def tick() -> None:
        for s in events.rows("servers", order="id ASC", limit=100):
            if lifecycle.stopping():
                return
            # satu server bermasalah tidak merusak siklus
            lifecycle.job("patrol:%s" % s["id"], fleet.patrol, s["id"], actor="panel",
                          action="PATROL_LOOP_ERROR", label=s["name"])
    lifecycle.start_loop("patrol", PATROL_INTERVAL, tick)


LEGACY_JOBS = ("hunts", "source-health")


def _start_ops_loop() -> None:
    """Jadwal hunt, kesehatan sumber, dan skor UEBA — satu thread, interval tetap."""
    jobs = (("siem-maintenance", siem.maintenance, "SIEM_MAINT_ERROR"),
            ("hunts", hunts.scheduler_tick, "HUNT_LOOP_ERROR"),
            ("source-health", sourcehealth.check, "SOURCE_HEALTH_ERROR"),
            ("dlp-spool", dlp.poll_spool, "DLP_SPOOL_ERROR"),
            ("dlp-connectors", dlp_connectors.scheduler_tick, "DLP_CONNECTOR_ERROR"),
            ("dspm", dspm.scheduler_tick, "DSPM_SCHEDULE_ERROR"),
            ("pam-expiry", pam_access.sweep, "PAM_SWEEP_ERROR"),  # CAKRA-29
            ("activity-retention", endpoint_activity.sweep, "ENDPOINT_ACTIVITY_ERROR"),  # CAKRA-64
            ("backup-export-expiry", backup_export.sweep, "BACKUP_EXPORT_ERROR"),  # CAKRA-31
            ("pam-rotation", pam_rotation.scheduler_tick, "PAM_ROTATE_ERROR"))  # CAKRA-62
    if not legacy.enabled():
        # CAKRA-43: saved hunts and SIEM source health only serve the legacy
        # modules; with their ingest gated, token sources would all go silent.
        jobs = tuple(j for j in jobs if j[0] not in LEGACY_JOBS)
    count = 0

    def tick() -> None:
        nonlocal count
        count += 1
        for name, fn, action in jobs:
            if lifecycle.stopping():
                return
            lifecycle.job(name, fn, action=action)
        if count % 10 == 0:
            lifecycle.job("ueba", ueba.recompute, "scheduler", action="UEBA_ERROR")
    lifecycle.start_loop("ops-scheduler", 30, tick)


# ── auth, user management & health ───────────────────────────
@app.post("/api/login")
def login(body: LoginBody, request: Request):
    return _login_response(body, request)


def _bearer(request: Request) -> str:
    """Token of this request; for browsers it comes from the session cookie."""
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


def _session_response(request: Request, out: dict, token: str, expires_at: float,
                      refresh: str) -> JSONResponse:
    if web_session.wants_cookies_only(request):
        out = {k: v for k, v in out.items() if k not in ("token", "access_token", "refresh_token")}
    resp = JSONResponse(out, headers={"Cache-Control": "no-store"})
    web_session.set_cookies(request, resp, token, expires_at, refresh)
    return resp


def _login_response(body: LoginBody, request: Request) -> JSONResponse:
    try:
        out = auth.login(username=body.username, password=body.password,
                         client=request.client.host if request.client else "panel",
                         mfa_code=body.mfa_code,
                         user_agent=request.headers.get("user-agent", "")[:300])
    except HTTPException as exc:
        if not hasattr(exc, "mfa_secret"):
            raise
        return JSONResponse({"detail": exc.detail, "mfa_secret": exc.mfa_secret,
                             "mfa_otpauth": exc.mfa_otpauth}, exc.status_code, exc.headers)
    return _session_response(request, out, out["token"],
                             time.time() + out.get("expires_in", auth.ACCESS_TTL),
                             out.get("refresh_token", ""))


_BUILD: list[str] = []


def build_label() -> str:
    """CAKRA-80: the version in the page footer, never empty: panel version, the agent
    version this panel serves, and the short git commit when the tree has one
    (CAKRA_BUILD overrides the commit part; a deploy without .git has none)."""
    if not _BUILD:
        import subprocess
        root = Path(__file__).resolve().parent.parent
        parts = ["Panel " + PANEL_VERSION]
        try:
            cfg = json.loads((root / "agent" / "python" / "dlp_config.json").read_text(encoding="utf-8"))
            if cfg.get("agent_version"):
                parts.append("agen " + str(cfg["agent_version"])[:20])
        except (OSError, ValueError):
            pass
        commit = os.environ.get("CAKRA_BUILD", "").strip()[:40]
        if not commit and (root / ".git").exists():
            try:
                commit = subprocess.run(["git", "-C", str(root), "rev-parse", "--short", "HEAD"],
                                        capture_output=True, text=True, timeout=3).stdout.strip()[:12]
            except (OSError, subprocess.SubprocessError):
                commit = ""
        if commit:
            parts.append(commit)
        _BUILD.append(" · ".join(parts))
    return _BUILD[0]


@app.get("/api/me")
def api_me(actor: str = Depends(auth.require_auth)):
    user = auth.get_user_by_username(actor)
    if not user:
        if auth.AUTH_ENABLED:
            raise HTTPException(401, "token tidak valid atau telah kedaluwarsa")
        return {"username": actor, "role": "superadmin", "build": build_label()}
    return {
        "build": build_label(),
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "full_name": user.get("full_name") or user["username"],
        "email": user.get("email") or "",
        "tenant": user["tenant_id"],
        "mfa_enabled": bool(user.get("mfa_enabled")),
        "mfa_required": user["role"] in auth.MFA_ROLES,
    }


@app.get("/api/mfa/status")
def api_mfa_status(actor: str = Depends(auth.require_auth)):
    return auth.mfa_status(actor)


@app.post("/api/mfa/enroll")
def api_mfa_enroll(body: MfaCodeBody | None = None, actor: str = Depends(auth.require_auth)):
    return auth.mfa_enroll(actor, body.code if body else "")


@app.post("/api/mfa/confirm")
def api_mfa_confirm(body: MfaCodeBody, actor: str = Depends(auth.require_auth)):
    return auth.mfa_confirm(actor, body.code)


@app.post("/api/mfa/disable")
def api_mfa_disable(body: MfaCodeBody, actor: str = Depends(auth.require_auth)):
    return auth.mfa_disable(actor, body.code)


@app.post("/api/users/{user_id}/mfa-reset")
def api_mfa_reset(user_id: int, actor: str = Depends(auth.require_superadmin)):
    return auth.mfa_reset(user_id, actor)


@app.get("/api/users")
def api_list_users(tenant: str | None = Depends(access.tenant_or_all),
                   _actor: str = Depends(auth.require_superadmin)):
    return {"ok": True, "users": auth.list_users(tenant)}


@app.post("/api/users")
def api_create_user(body: CreateUserBody, actor: str = Depends(auth.require_superadmin)):
    user = auth.create_user(
        username=body.username,
        password=body.password,
        role=body.role,
        full_name=body.full_name,
        email=body.email,
        is_active=body.is_active,
        actor=actor,
        tenant=body.tenant,
    )
    return {"ok": True, "user": user}


@app.put("/api/users/{user_id}")
def api_update_user(user_id: int, body: UpdateUserBody, request: Request,
                    actor: str = Depends(auth.require_superadmin)):
    user = auth.update_user(
        user_id=user_id,
        password=body.password,
        role=body.role,
        full_name=body.full_name,
        email=body.email,
        is_active=body.is_active,
        actor=actor,
        keep_token=_bearer(request),
        tenant=body.tenant,
    )
    return {"ok": True, "user": user}


@app.delete("/api/users/{user_id}")
def api_delete_user(user_id: int, actor: str = Depends(auth.require_superadmin)):
    auth.delete_user(user_id=user_id, actor=actor)
    return {"ok": True, "deleted_id": user_id}


# ── Track 2: JWT auth, MFA, PAM, audit ───────────────────────
@app.post("/auth/login")
def auth_login(body: LoginBody, request: Request):
    return _login_response(body, request)


@app.post("/auth/session")
def auth_session_adopt(body: RefreshBody, request: Request):
    """Move a session from localStorage (pages before CAKRA-13) into cookies."""
    token = _bearer(request)
    payload = auth.get_token_payload(token)
    if not payload:
        raise HTTPException(401, "token tidak valid atau telah kedaluwarsa")
    refresh = body.refresh_token if auth.refresh_belongs_to(body.refresh_token, token) else ""
    return _session_response(request, {"ok": True}, token, float(payload["exp"]), refresh)


@app.post("/auth/register")
def auth_register(body: RegisterBody, actor: str = Depends(auth.require_superadmin)):
    user = auth.create_user(
        username=body.username, password=body.password, role=body.role,
        full_name=body.full_name, email=body.email, is_active=body.is_active, actor=actor,
        tenant=body.tenant,
    )
    return {"ok": True, "user": user}


@app.get("/auth/me")
def auth_me(request: Request, actor: str = Depends(auth.require_auth)):
    user = auth.get_user_by_username(actor)
    if not user:
        return {"username": actor, "role": "superadmin", "auth_enabled": auth.AUTH_ENABLED}
    payload = auth.get_token_payload(_bearer(request))
    return {
        "ok": True,
        "user": {
            "id": user["id"], "username": user["username"], "role": user["role"],
            "full_name": user.get("full_name") or user["username"],
            "email": user.get("email") or "",
            "is_active": bool(user.get("is_active")),
            "mfa_enabled": bool(user.get("mfa_enabled")),
            "mfa_required": user["role"] in auth.MFA_ROLES,
            "last_login": user.get("last_login"),
        },
        "session": {k: payload.get(k) for k in ("jti", "iat", "exp", "kind")} if payload else None,
    }


@app.post("/auth/logout")
def auth_logout(request: Request):
    """Also works with an expired access token: the refresh token ends too."""
    token, refresh = _bearer(request), web_session.cookie_refresh(request)
    if refresh and not web_session.csrf_ok(request):
        refresh = ""
    actor = auth.get_token_actor(token)
    if not actor and not refresh:
        resp = JSONResponse({"detail": "butuh Bearer token — silakan login terlebih dahulu"}, 401)
        web_session.clear_cookies(request, resp)
        return resp
    count = auth.revoke_session(token)
    ended, owner = auth.revoke_refresh(refresh)
    count, actor = count + ended, actor or owner
    auth.audit_event(actor, "logout", target=actor,
                     detail={"revoked": count},
                     ip=request.client.host if request.client else "",
                     user_agent=request.headers.get("user-agent", "")[:300])
    resp = JSONResponse({"ok": True, "revoked": count})
    web_session.clear_cookies(request, resp)
    return resp


@app.post("/auth/refresh")
def auth_refresh(body: RefreshBody, request: Request):
    raw = body.refresh_token
    if not raw:
        raw = web_session.cookie_refresh(request)
        if raw and not web_session.csrf_ok(request):
            raise HTTPException(403, "Permintaan ditolak, muat ulang halaman")
    session = auth.refresh_session(
        raw,
        ip=request.client.host if request.client else "",
        user_agent=request.headers.get("user-agent", "")[:300],
    )
    payload = auth.get_token_payload(session["token"]) or {}
    auth.audit_event(str(payload.get("sub") or ""), "session_refresh",
                     target=str(payload.get("sub") or ""),
                     detail={"jti": session["jti"]},
                     ip=request.client.host if request.client else "",
                     user_agent=request.headers.get("user-agent", "")[:300])
    return _session_response(request, {"ok": True, **session, "token_type": "Bearer"},
                             session["token"], session["expires_at"], session["refresh_token"])


@app.post("/auth/mfa/setup")
def auth_mfa_setup(body: MfaCodeBody | None = None, actor: str = Depends(auth.require_auth)):
    return auth.mfa_enroll(actor, body.code if body else "")


@app.post("/auth/mfa/verify")
def auth_mfa_verify(body: MfaCodeBody, actor: str = Depends(auth.require_auth)):
    return auth.mfa_confirm(actor, body.code)


@app.get("/auth/sessions")
def auth_sessions(actor: str = Depends(auth.require_auth)):
    user = auth.get_user_by_username(actor)
    if not user:
        return {"ok": True, "sessions": []}
    return {"ok": True, "sessions": auth.list_sessions(user["id"], active_only=False)}


@app.get("/admin/users")
def admin_list_users(tenant: str | None = Depends(access.tenant_or_all),
                     _actor: str = Depends(auth.require_superadmin)):
    return {"ok": True, "users": auth.list_users(tenant)}


@app.patch("/admin/users/{user_id}/role")
def admin_set_role(user_id: int, body: RoleBody, request: Request,
                   actor: str = Depends(auth.require_superadmin)):
    user = auth.update_user(user_id=user_id, role=body.role, actor=actor,
                            keep_token=_bearer(request))
    return {"ok": True, "user": user}


@app.patch("/admin/users/{user_id}/disable")
def admin_disable_user(user_id: int, body: DisableBody, actor: str = Depends(auth.require_superadmin)):
    target = body.is_active
    if target is None and body.disabled is not None:
        target = not body.disabled
    if target is None:
        raise HTTPException(400, "Isi is_active atau disabled")
    user = auth.update_user(user_id=user_id, is_active=bool(target), actor=actor)
    return {"ok": True, "user": user}


@app.post("/admin/users/{user_id}/mfa-reset")
def admin_mfa_reset(user_id: int, actor: str = Depends(auth.require_superadmin)):
    return auth.mfa_reset(user_id, actor)


@app.get("/admin/audit")
def admin_audit(limit: int = 200, actor: str = "", action: str = "",
                since: float = 0, _actor: str = Depends(access.admin_platform)):
    return {"ok": True, "audit": auth.list_audit(limit=limit, actor=actor, action=action,
                                                 since=since or None)}


@app.get("/api/summary")
def api_summary(tenant: str = Depends(access.tenant), _actor: str = Depends(access.read)):
    """CAKRA-41 (U2): the headline numbers every page shows, one definition each."""
    return summary.counts(tenant)


@app.get("/admin/overview")
def admin_overview(tenant: str = Depends(access.tenant),
                   _actor: str = Depends(access.admin_platform)):
    return pam.overview(tenant)


@app.get("/admin/alerts")
def admin_alerts(limit: int = 200, severity: str = "", rule: str = "", channel: str = "",
                 status: str = "", since: float = 0, q: str = "",
                 tenant: str | None = Depends(access.tenant_or_all),
                 _actor: str = Depends(auth.require_superadmin)):
    return {"ok": True, "alerts": pam.alerts(limit=limit, severity=severity, rule=rule,
                                             channel=channel, status=status,
                                             since=since, q=q, tenant=tenant)}


@app.get("/admin/alerts/{det_id}",
         dependencies=[access.own_row("detection", "det_id")])
def admin_alert_detail(det_id: int, _actor: str = Depends(auth.require_superadmin)):
    item = pam.alert_detail(det_id)
    if not item:
        raise HTTPException(404, "Alert tidak ditemukan")
    return {"ok": True, "alert": item}


@app.post("/admin/alerts/{det_id}/ack",
         dependencies=[access.own_row("detection", "det_id")])
def admin_alert_ack(det_id: int, actor: str = Depends(auth.require_superadmin)):
    return pam.set_alert_status(det_id, "ack", actor)


@app.post("/admin/alerts/{det_id}/escalate",
         dependencies=[access.own_row("detection", "det_id")])
def admin_alert_escalate(det_id: int, actor: str = Depends(auth.require_superadmin)):
    try:
        return pam.escalate_alert(det_id, actor)
    except ValueError as exc:
        raise HTTPException(404, str(exc))


@app.get("/my/alerts")
def my_alerts(who: dict = Depends(access.current)):
    return {"ok": True, "alerts": pam.my_alerts(who["username"], tenant=who["tenant_id"])}


@app.get("/my/status")
def my_status(actor: str = Depends(auth.require_auth)):
    user = auth.get_user_by_username(actor) or {}
    return pam.my_status(actor, user.get("email") or "")


@app.get("/my/notifications")
def my_notifications(actor: str = Depends(auth.require_auth)):
    return {"ok": True, "notifications": pam.my_notifications(actor)}


@app.get("/my/privacy")
def my_privacy(who: dict = Depends(access.current)):
    """CAKRA-41 (U18): consent date and the remote mode that applies to this user."""
    return pam.privacy_state(who["username"], who["tenant_id"], REMOTE_CONTROL_ROLES)


@app.post("/my/privacy-ack")
def my_privacy_ack(request: Request, actor: str = Depends(auth.require_auth)):
    return pam.privacy_ack(actor, ip=request.client.host if request.client else "",
                           user_agent=request.headers.get("user-agent", "")[:300])


@app.post("/pam/break-glass")
def pam_break_glass(body: BreakGlassBody, request: Request,
                    actor: str = Depends(auth.require_auth)):
    client_ip = request.client.host if request.client else ""
    if not pam.ip_allowed(client_ip):
        raise HTTPException(403, "IP tidak diizinkan untuk break-glass")
    bearer = request.headers.get("authorization", "").partition(" ")[2].strip()
    if (auth.get_token_payload(bearer) or {}).get("kind") == auth.BREAK_GLASS:
        raise HTTPException(403, "Sesi break-glass tidak bisa diperpanjang; login ulang")
    reason = (body.reason or "").strip()
    if not reason:
        raise HTTPException(400, "Reason wajib diisi")
    user = auth.get_user_by_username(actor)
    if not user or user.get("role") not in ("superadmin", "admin", "supervisor"):
        raise HTTPException(403, "Break-glass hanya untuk admin/supervisor")
    minutes = max(1, min(int(body.duration_minutes or 15), 15))
    session = auth.create_session(user, ip=client_ip,
                                  user_agent=request.headers.get("user-agent", "")[:300],
                                  ttl=minutes * 60, kind="break_glass", reason=reason)
    auth.audit_event(actor, "break_glass", target=actor,
                     detail={"reason": reason, "duration_minutes": minutes,
                             "jti": session["jti"]},
                     ip=client_ip, user_agent=request.headers.get("user-agent", "")[:300])
    return {"ok": True, "token": session["token"], "access_token": session["token"],
            "token_type": "Bearer", "expires_in": session["expires_in"],
            "expires_at": session["expires_at"], "jti": session["jti"],
            "kind": "break_glass", "reason": reason}


@app.post("/pam/revoke-all/{user_id}")
def pam_revoke_all(user_id: int, request: Request,
                   actor: str = Depends(auth.require_superadmin)):
    target = auth.get_user_by_id(user_id)
    if not target:
        raise HTTPException(404, "User tidak ditemukan")
    auth.check_can_manage(actor, target)
    if target["role"] == "superadmin" and not auth.is_superadmin(actor):
        raise HTTPException(403, "Hanya Super Admin yang dapat mencabut sesi Super Admin")
    count = auth.revoke_all_sessions(user_id)
    auth.audit_event(actor, "revoke_all", target=target["username"],
                     detail={"user_id": user_id, "revoked": count},
                     ip=request.client.host if request.client else "",
                     user_agent=request.headers.get("user-agent", "")[:300])
    return {"ok": True, "user_id": user_id, "revoked": count}


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "garuda-opsec", "mode": runtime.mode(),
            "auth_enabled": auth.AUTH_ENABLED, "ts": time.time(),
            "background": lifecycle.health()}


@app.get("/api/mode")
def api_mode(_actor: str = Depends(access.read_platform)):
    return {"ok": True, **runtime.state()}


@app.put("/api/mode")
def api_mode_set(body: ModeBody, actor: str = Depends(access.admin_platform)):
    try:
        return runtime.set_mode(body.mode, actor=actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


# ── halaman ───────────────────────────────────────────────────
ROLE_LABELS = {"superadmin": "Super Admin", "admin": "Admin", "supervisor": "Supervisor",
               "operator": "Operator", "auditor": "Auditor", "investigator": "Investigator",
               "user": "User"}


def _denied_page(role: str = "", path: str = "") -> HTMLResponse:
    """CAKRA-41 U13: a refused page keeps the app frame (menu from garuda.js), says who
    may open it and which role this login has, and leads back to the dashboard."""
    name = path.strip("/").removesuffix(".html")
    admin_only = tuple(access.PAGE_ROLES.get(name, ())) == tuple(access.ADMIN)
    title = "Halaman ini khusus admin" if admin_only else "Halaman ini tidak untuk peran Anda"
    label = html.escape(ROLE_LABELS.get(role, role or "tidak dikenal"))
    body = f"""<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<title>CAKRA SIAGA — Akses ditolak</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<script src="/static/ui/assets/js/cakra-boot.js?v=3"></script>
<link rel="stylesheet" href="/static/ui/assets/css/garuda.css?v=12">
<script src="/static/cakra-auth.js?v=3"></script>
<script src="/static/ui/assets/js/garuda.js?v=14" defer></script>
<link rel="icon" href="/static/ui/assets/favicon-32.png" type="image/png" sizes="32x32">
<link rel="apple-touch-icon" href="/static/ui/assets/favicon-180.png">
</head>
<body class="infra-console-page">
<div class="app">
  <main class="content" id="main">
    <div class="topbar">
      <div class="title-block">
        <div class="eyebrow">Akses ditolak</div>
        <h1>{title}</h1>
        <div class="topbar-subtitle">Anda masuk sebagai <b>{label}</b>. Minta admin bila Anda perlu halaman ini.</div>
      </div>
    </div>
    <div class="denied-box">
      <a class="btn primary" href="/index.html">Ke Dashboard</a>
      <a class="btn" href="/my.html">Portal Saya</a>
    </div>
  </main>
</div>
</body>
</html>
"""
    return HTMLResponse(body, status_code=403)


def _page_guard(request: Request, token: str = ""):
    """Server-side page guard: redirect ke dashboard bila tak ada sesi valid.

    Cookie sesi (HttpOnly, diset server) sudah diubah CookieAuthMiddleware jadi
    header Bearer. Tanpa token valid → Redirect '/'. Auth OFF (dev/demo) → lolos.
    `?token=` di link lama tidak dipakai lagi (T10): middleware sudah membuangnya,
    di sini hanya URL di address bar yang dibersihkan.
    """
    if web_session.QUERY_TOKEN in request.scope:
        query = request.url.query
        return RedirectResponse(url=quote(request.url.path) + ("?" + query if query else ""),
                                status_code=303)
    if not auth.AUTH_ENABLED:
        return None
    who = auth.token_identity(_bearer(request))
    if who:
        if access.page_allowed(who, request.url.path):
            return None
        if who["role"] not in access.READ:  # role `user` only has its own page
            return None if request.url.path in ("/my", "/my.html") else \
                RedirectResponse(url="/my", status_code=303)
        return _denied_page(who.get("role", ""), request.url.path)
    # landing page stays reachable so the client-side login overlay can show;
    # guarding "/" would loop (no-token → redirect "/" → guarded → redirect "/").
    if request.url.path in ("/", "/dashboard"):
        return None
    # simpan tujuan awal supaya setelah login operator dikembalikan ke halaman itu
    nxt = request.url.path
    if request.url.query:
        nxt += "?" + request.url.query
    return RedirectResponse(url="/?next=" + quote(nxt, safe="/?=&"), status_code=303)


def _page_user(request: Request, token: str = "") -> dict | None:
    if not auth.AUTH_ENABLED:
        return {"username": "admin", "role": "superadmin", "full_name": "Dev Superadmin"}
    actor = auth.get_token_actor(_bearer(request))
    if not actor:
        return None
    return auth.get_user_by_username(actor)


@app.get("/admin")
@app.get("/admin.html")
def admin_dashboard_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    user = _page_user(request, token)
    if not user or user.get("role") not in ("superadmin", "admin"):
        return _denied_page((user or {}).get("role", ""), request.url.path)
    _ui = _ui_page("admin.html")
    if _ui is not None:
        return _ui
    raise HTTPException(404, "halaman admin belum tersedia")


@app.get("/my")
@app.get("/my.html")
def user_dashboard_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    _ui = _ui_page("my.html")
    if _ui is not None:
        return _ui
    raise HTTPException(404, "halaman user belum tersedia")


@app.get("/")
@app.get("/dashboard")
def dashboard(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    _ui = _ui_page("index.html")
    if _ui is not None:
        return _ui
    raise HTTPException(404, "halaman dashboard tidak ditemukan")


@app.get("/users")
def users_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    _ui = _ui_page("users.html")
    if _ui is not None:
        return _ui
    raise HTTPException(404, "halaman pengguna tidak ditemukan")


# New UI navigates via ".html" links; resolve each under the same guard.
_HTML_PAGES = (
    "index", "dashboard", "users", "report", "dlp", "remote",
    "akses",  # CAKRA-29
    "pengaturan",  # CAKRA-35
    "panduan",  # CAKRA-42
    "aktivitas",  # CAKRA-64
)

# Pages taken out in CAKRA-26 (siem and soar in the follow-up: DLP only). Bookmarks
# of them go to the DLP page. Exact paths only, so the APIs and websockets of these
# modules are not touched.
_REMOVED_PAGES = (
    "unified", "fleet", "terminal", "agents", "hunting", "secops",
    "ops", "radar", "c2", "sandbox", "edr", "siem", "soar",
)


def _removed_page(request: Request, token: str = ""):
    return _page_guard(request, token) or RedirectResponse(url="/dlp.html", status_code=302)


for _name in _REMOVED_PAGES:  # before "/{page}.html" below, the first match wins
    app.add_api_route(f"/{_name}", _removed_page, methods=["GET"], include_in_schema=False)
    app.add_api_route(f"/{_name}.html", _removed_page, methods=["GET"], include_in_schema=False)


# CAKRA-80: the Playbook Builder page is gone. Protected documents (fingerprints)
# live in Pengaturan > Kebijakan; the playbook API and the agent payload stay.
def _playbooks_moved(request: Request, token: str = ""):
    return _page_guard(request, token) or RedirectResponse(url="/pengaturan.html#kebijakan",
                                                          status_code=302)


app.add_api_route("/playbooks", _playbooks_moved, methods=["GET"], include_in_schema=False)
app.add_api_route("/playbooks.html", _playbooks_moved, methods=["GET"], include_in_schema=False)


def _html_page(request: Request, page: str, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    _ui = _ui_page(f"{page}.html")
    if _ui is not None:
        return _ui
    raise HTTPException(404, "halaman tidak ditemukan")


@app.get("/index")
def index_alias(request: Request, token: str = ""):
    return _html_page(request, "index", token)


@app.get("/index.html")
def index_html(request: Request, token: str = ""):
    return _html_page(request, "index", token)


@app.get("/pengaturan")  # CAKRA-35
def pengaturan_page(request: Request, token: str = ""):
    return _html_page(request, "pengaturan", token)


@app.get("/panduan")  # CAKRA-42: user guide, every logged-in role
def panduan_page(request: Request, token: str = ""):
    return _html_page(request, "panduan", token)


@app.get("/aktivitas")  # CAKRA-64: endpoint activity
def aktivitas_page(request: Request, token: str = ""):
    return _html_page(request, "aktivitas", token)


app.include_router(endpoint_activity_api.router)  # CAKRA-64: /api/dlp/activity*


@app.get("/{page}.html")
def html_alias(page: str, request: Request, token: str = ""):
    if page not in _HTML_PAGES:
        raise HTTPException(404, "halaman tidak ditemukan")
    return _html_page(request, "index" if page == "dashboard" else page, token)


# ── emerging threat / 0-day radar (ValtersIT + ProjectDiscovery publik) ──
class RadarCveBody(BaseModel):
    cvss_min: float = 7.0
    only_exploit: bool = True
    only_unpatched: bool = False
    limit: int = 40


class RadarIpBody(BaseModel):
    threat_type: str = ""
    limit: int = 60


class RadarLeakBody(BaseModel):
    domain: str


@app.post("/api/radar/cve")
def api_radar_cve(body: RadarCveBody, _actor: str = Depends(access.read)):
    return radar.cve_feed(body.cvss_min, body.only_exploit, body.only_unpatched, body.limit)


@app.post("/api/radar/threat-ip")
def api_radar_ip(body: RadarIpBody, _actor: str = Depends(access.read)):
    return radar.threat_ip_feed(body.threat_type, body.limit)


@app.post("/api/radar/leaks")
def api_radar_leaks(body: RadarLeakBody, _actor: str = Depends(access.read)):
    return radar.leak_radar(body.domain)


# ── 0-day radar v2 — multi-source mendalam (NVD + KEV + EDB + GitHub) ──
class RadarFeedBody(BaseModel):
    days: int = 14
    category: str = ""
    vendor: str = ""
    limit: int = 30


class RadarCveDetailBody(BaseModel):
    cve: str


class RadarPocBody(BaseModel):
    per_page: int = 20


@app.post("/api/radar/v2/feed")
def api_radar2_feed(body: RadarFeedBody, _actor: str = Depends(access.read)):
    return radar_v2.feed(body.days, body.category, body.vendor, body.limit)


@app.post("/api/radar/v2/cve")
def api_radar2_cve(body: RadarCveDetailBody, _actor: str = Depends(access.read)):
    return radar_v2.cve_detail(body.cve)


@app.post("/api/radar/v2/poc-fresh")
def api_radar2_poc(body: RadarPocBody, _actor: str = Depends(access.read)):
    return radar_v2.poc_fresh(body.per_page)


class RadarVendorBody(BaseModel):
    vendor: str = ""
    limit: int = 40


@app.post("/api/radar/v2/vendors")
def api_radar2_vendors(_actor: str = Depends(access.read)):
    return radar_v2.vit_vendors()


@app.post("/api/radar/v2/vendor-cves")
def api_radar2_vendor_cves(body: RadarVendorBody, _actor: str = Depends(access.read)):
    return radar_v2.vit_vendor_cves(body.vendor, body.limit)


class RadarAgentBody(BaseModel):
    task: str
    model: str = ""


@app.post("/api/radar/v2/agent")
def api_radar2_agent(body: RadarAgentBody, actor: str = Depends(access.ops_platform)):
    from .agents import radar_agent
    return radar_agent.ask(body.task, actor=actor, model=body.model or None)


class RadarChatBody(BaseModel):
    message: str
    session_id: str = ""
    model: str = ""


@app.post("/api/radar/chat")
def api_radar_chat(body: RadarChatBody, actor: str = Depends(access.ops_platform)):
    """Chat multi-turn dengan RadarAgent — PUNYA MEMORI (tiap sesi ingat konteks topik
    sebelumnya, kayak opencode). Bisa petakan CVE ke server fleet (fleet_affected) +
    validasi SSH. Return {session_id, answer, steps, ...} — session_id dipakai untuk
    giliran berikutnya agar nyambung."""
    import asyncio
    from .agents import radar_agent
    msg = (body.message or "").strip()
    if not msg:
        return {"ok": False, "error": "message kosong"}
    sid = body.session_id or events.chat_new_session("radar-agent", title=msg)
    history = events.chat_history(sid, limit=40)
    events.chat_add(sid, "user", msg)  # simpan pesan user ke memori
    try:
        r = radar_agent.ask(msg, actor=actor, model=body.model or None, history=history)
    except Exception as e:
        return {"ok": False, "session_id": sid, "error": f"{type(e).__name__}: {e}"}
    answer = r.get("answer", "")
    events.chat_add(sid, "assistant", answer)  # simpan jawaban ke memori
    return {"ok": r.get("ok", True), "session_id": sid, "answer": answer,
            "steps": r.get("steps", []), "used_tools": r.get("used_tools", []),
            "model": r.get("model")}


@app.get("/api/radar/chat/sessions")
def api_radar_chat_sessions(_actor: str = Depends(access.ops_platform)):
    """Daftar sesi chat radar (untuk sidebar UI — riwayat topik per sesi)."""
    return {"ok": True, "sessions": events.chat_sessions("radar-agent", limit=30)}


@app.post("/api/radar/chat/sessions")
def api_radar_chat_sessions_post(_actor: str = Depends(access.ops_platform)):
    return api_radar_chat_sessions(_actor)


@app.get("/api/radar/chat/{session_id}")
def api_radar_chat_get(session_id: str, _actor: str = Depends(access.ops_platform)):
    """Muat ulang riwayat satu sesi (balik ke topik lama tanpa kehilangan konteks)."""
    return {"ok": True, "session_id": session_id,
            "messages": events.chat_history(session_id, limit=200)}


@app.post("/api/radar/chat/{session_id}")
def api_radar_chat_get_post(session_id: str, _actor: str = Depends(access.ops_platform)):
    return api_radar_chat_get(session_id, _actor)


@app.post("/api/radar/v2/agent/models")
def api_radar2_agent_models(_actor: str = Depends(access.read)):
    from .agents import radar_agent
    return {"ok": True, "models": radar_agent.available_models()}


# ── pipeline (proteksi) ──────────────────────────────────────
def run_pipeline() -> dict:
    t0 = time.time()
    events.audit("orchestrator", "PIPELINE_START", f"mode={runtime.mode()}")
    try:
        out = {"scout": scout.run(), "analyst": analyst.run(), "soc": soc.analyze()}
        out["report"] = infra.make_report()
        out["dt_seconds"] = round(time.time() - t0, 1)
        events.audit("orchestrator", "PIPELINE_DONE", f"dt={out['dt_seconds']}s")
        return out
    except Exception as e:  # demo tidak boleh mati — catat + teruskan terbuka
        events.audit("orchestrator", "PIPELINE_ERROR", f"{type(e).__name__}: {e}")
        raise


_RUN_LOCK = threading.Lock()
_RUNS: dict[str, dict] = {}
_RUN_KEEP = 20


def _prune_runs() -> None:
    if len(_RUNS) <= _RUN_KEEP:
        return
    for rid in sorted(_RUNS, key=lambda r: _RUNS[r]["started"])[:-_RUN_KEEP]:
        _RUNS.pop(rid, None)


def _start_pipeline(actor: str) -> dict:
    with _RUN_LOCK:
        for rid, st in _RUNS.items():
            if st["status"] == "running":
                return {"ok": True, "run_id": rid, "status": "running",
                        "reused": True, "poll": f"/api/run/status/{rid}"}
        run_id = f"run-{int(time.time() * 1000)}"
        _RUNS[run_id] = {"run_id": run_id, "status": "running", "actor": actor,
                         "started": time.time(), "finished": None,
                         "result": None, "error": None}
        _prune_runs()

    def _bg() -> None:
        try:
            out = run_pipeline()
            with _RUN_LOCK:
                _RUNS[run_id].update(status="done", result=out, finished=time.time())
        except Exception as e:
            with _RUN_LOCK:
                _RUNS[run_id].update(status="error", finished=time.time(),
                                     error=f"{type(e).__name__}: {e}")

    threading.Thread(target=_bg, daemon=True, name="pipeline-run").start()
    return {"ok": True, "run_id": run_id, "status": "running",
            "poll": f"/api/run/status/{run_id}"}


@app.post("/api/run")
def run(actor: str = Depends(access.ops_platform)):
    return _start_pipeline(actor)


@app.get("/api/run/status/{run_id}")
def run_status(run_id: str, _actor: str = Depends(access.read_platform)):
    with _RUN_LOCK:
        st = _RUNS.get(run_id)
        if not st:
            raise HTTPException(404, f"run {run_id} tidak ditemukan")
        return {"ok": True, **st}


async def _stream_pause(seconds: int) -> bool:
    """Wait between two messages; False when the server stops. uvicorn waits for
    open streams, so without this every restart ran into its timeout."""
    for _ in range(seconds * 2):
        if lifecycle.stopping():
            return False
        await asyncio.sleep(0.5)
    return not lifecycle.stopping()


_SSE_HEADERS = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
PARKED_STREAMS_MAX = 50
PARKED_STREAM_S = 600
_parked_streams = 0


async def _parked_stream():
    """Dashboards opened before CAKRA-13 retry a 401 every 5 s, forever. Those
    tabs (recognisable by ?token=) get a silent stream that they leave alone."""
    global _parked_streams
    _parked_streams += 1
    try:
        for _ in range(PARKED_STREAM_S // 25):
            yield ": sesi berakhir\n\n"
            if not await _stream_pause(25):
                return
    finally:
        _parked_streams -= 1


@app.get("/api/stream")
async def api_stream(request: Request):
    """SSE feed untuk dashboard — menggantikan polling /api/state tiap 2,5 detik.
    EventSource tidak bisa mengirim header, jadi sesi dibaca dari cookie."""
    ref = await asyncio.to_thread(auth.session_ref, _bearer(request))
    who = await asyncio.to_thread(auth.token_identity, _bearer(request)) if ref else None
    if not who:
        if web_session.QUERY_TOKEN in request.scope and _parked_streams < PARKED_STREAMS_MAX:
            return StreamingResponse(_parked_stream(), media_type="text/event-stream",
                                     headers=_SSE_HEADERS)
        raise HTTPException(401, "token tidak valid")
    access.check(who, access.READ)  # a role or tenant change ends the session, so once is enough
    tenant, platform = access.tenant_or_all(request, who), access.on_platform(who)

    async def gen():
        while True:
            try:
                if not await asyncio.to_thread(auth.session_alive, ref):  # T3
                    yield "event: logout\ndata: {}\n\n"
                    return
                payload = await asyncio.to_thread(_state, tenant, platform)
                yield "data: " + json.dumps(payload, default=str) + "\n\n"
            except asyncio.CancelledError:
                break
            except Exception as e:
                yield "event: error\ndata: " + json.dumps({"error": str(e)[:200]}) + "\n\n"
            if not await _stream_pause(5):
                return

    return StreamingResponse(gen(), media_type="text/event-stream", headers=_SSE_HEADERS)


@app.get("/api/state")
def state(tenant: str | None = Depends(access.tenant_or_all),
          who: dict = Depends(access.current), _actor: str = Depends(access.read)):
    return _state(tenant, access.on_platform(who))


def _state(tenant: str | None, platform: bool) -> dict:
    # Live feed dashboard: gabungkan deteksi SIEM (siem_detections) dengan
    # tabel alerts legacy. Tanpa ini dashboard tidak pernah menampilkan
    # deteksi karena pipeline SIEM tidak menulis ke tabel alerts.
    feed = []
    for d in siem.list_detections(limit=30, tenant=tenant):
        entity = str(d.get("entity") or "")
        feed.append({
            "id": "det-%s" % d.get("id"),
            "ts": d.get("ts"),
            "severity": d.get("severity"),
            "event": " · ".join(x for x in (
                str(d.get("rule_id") or "DET"), str(d.get("title") or "")) if x),
            "detail": " · ".join(x for x in (
                entity, "tenant=%s" % (d.get("tenant_id") or "default"), str(d.get("status") or "open")) if x),
        })
    def rows(table: str, order: str, limit: int) -> list[dict]:
        return events.rows(table, order=order, limit=limit) if platform else []

    alerts = feed + rows("alerts", "id DESC", 30)
    alerts.sort(key=lambda a: float(a.get("ts") or 0), reverse=True)
    return {
        "mode": runtime.mode(),
        "ts": time.time(),
        "findings": rows("findings", "id DESC", 50),
        "alerts": alerts[:30],
        "actions": rows("actions", "id DESC", 30),
        "assets": rows("assets", "id ASC", 25),
        "audit": list(reversed(rows("audit", "id DESC", 40))),
    }


@app.post("/api/approve/{action_id}")
def approve(action_id: int, actor: str = Depends(access.ops_platform)):
    acts = {a["id"]: a for a in events.rows("actions", order="id DESC", limit=300)}
    a = acts.get(action_id)
    if a is None:
        raise HTTPException(404, "action tidak dikenal")
    if a["status"] != "proposed":
        raise HTTPException(400, f"aksi #{action_id} tidak dalam status proposed")
    with events.db() as c:
        c.execute("UPDATE actions SET status='executed', "
                  "detail=detail || ' [HITL: approved by operator]' WHERE id=?", (action_id,))
    events.audit(actor, "HITL_APPROVED",
                 f"action#{action_id} {a.get('kind','')} {a.get('target','')} diizinkan manusia")
    return {"ok": True, "action_id": action_id}


# ── fleet (proteksi) ─────────────────────────────────────────
@app.get("/api/fleet/pubkey")
def fleet_pubkey(_actor: str = Depends(access.ops_platform)):
    """Public key ed25519 panel — dipakai bootstrap node klien untuk memasang
    akses keyless di authorized_keys (one-command onboarding multi-server)."""
    pub = fleet.ensure_keypair()
    return {"ok": True, "key": pub, "comment": "garuda-panel"}


@app.post("/api/fleet/enroll")
def fleet_enroll(body: EnrollBody, _actor: str = Depends(access.ops_platform)):
    return fleet.enroll(body.name, body.host, body.ssh_port, body.user, body.agent_dir)


@app.post("/api/fleet/test")
def fleet_test(body: TestConnBody, _actor: str = Depends(access.ops_platform)):
    return fleet.test_connection(body.host, body.ssh_port, body.user)


@app.put("/api/fleet/server/{server_id}")
def fleet_update(server_id: int, body: UpdateServerBody,
                 _actor: str = Depends(access.ops_platform)):
    return fleet.update_server(server_id, name=body.name, host=body.host,
                               ssh_port=body.ssh_port, user=body.user,
                               agent_dir=body.agent_dir)


@app.delete("/api/fleet/server/{server_id}")
def fleet_delete(server_id: int, _actor: str = Depends(access.ops_platform)):
    return fleet.delete_server(server_id)


@app.get("/api/fleet/state")
def fleet_state(_actor: str = Depends(access.read_platform)):
    return {
        "ts": time.time(),
        "auto_patrol": True,
        "interval": PATROL_INTERVAL,
        "servers": events.rows("servers", order="id ASC", limit=50),
        "patrols": events.rows("patrols", order="id DESC", limit=50),
        "captures": events.rows("captures", order="id DESC", limit=50),
        "patches": events.rows("patches", order="id DESC", limit=50),
    }


@app.post("/api/fleet/patrol")
@app.post("/api/fleet/patrol/{server_id}")
def fleet_patrol(server_id: int | None = None, body: dict | None = None,
                 _actor: str = Depends(access.ops_platform)):
    sid = server_id if server_id is not None else int((body or {}).get("server_id", 0))
    return fleet.patrol(sid)


@app.post("/api/fleet/recon/{server_id}")
async def fleet_recon_one(server_id: int, _actor: str = Depends(access.ops_platform)):
    """Recon menyeluruh SATU node via SSH (webroot/stack/kernel/webshell/log/LeakIX) —
    simpan asset ter-index, kembalikan {ok, asset} untuk panel detail Fleet."""
    import asyncio
    return await asyncio.to_thread(fleet.recon, server_id)


@app.post("/api/fleet/analyze")
@app.post("/api/fleet/capture/{capture_id}/analyze")
def fleet_analyze(capture_id: int | None = None, body: dict | None = None,
                  _actor: str = Depends(access.ops_platform)):
    cid = capture_id if capture_id is not None else int((body or {}).get("capture_id", 0))
    return fleet.analyze_capture(cid)


@app.post("/api/fleet/patch/propose")
def patch_propose(body: PatchProposeBody, _actor: str = Depends(access.ops_platform)):
    return fleet.propose_patch(body.server_id, body.path, body.bug, body.severity)


@app.post("/api/fleet/patch/{patch_id}/verify")
def patch_verify(patch_id: int, _actor: str = Depends(access.ops_platform)):
    return fleet.verify_patch(patch_id)


@app.post("/api/fleet/patch/{patch_id}/apply")
def patch_apply(patch_id: int, _actor: str = Depends(access.ops_platform)):
    return fleet.apply_patch(patch_id, actor=_actor)


# ── terminal SSH ter-scope (auth via cookie sesi di handler) ─────
@app.websocket("/ws/terminal/{server_id}")
async def ws_terminal(ws: WebSocket, server_id: int, cols: int = 120, rows: int = 32):
    session = asyncio.ensure_future(terminal.terminal_ws(ws, server_id, cols, rows))
    ref = await asyncio.to_thread(auth.session_ref, web_session.ws_token(ws))
    tasks = [session]
    if ref:  # otherwise terminal_ws itself rejects the socket
        tasks.append(asyncio.ensure_future(
            web_session.wait_revoked(lambda: auth.session_alive(ref))))
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        if session.done():
            session.result()
        else:  # T3: login revoked or expired
            await ws.close(code=4401, reason="sesi login berakhir")
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


# ── AI Agents (multi-agent + multi-model, gaya Cerberus) ─────
# Roster agent pipeline: tiap agent punya peran + route LLM + model.
AGENT_ROSTER = [
    {"id": "scout",   "name": "Scout",   "role": "Recon — petakan aset & permukaan serangan", "route": "classify"},
    {"id": "analyst", "name": "Analyst", "role": "Analisis temuan → severity & vuln_id",      "route": "analyze"},
    {"id": "soc",     "name": "SOC",     "role": "Triage alert → respons AUTO / HITL",        "route": "classify"},
    {"id": "infra",   "name": "Infra",   "role": "Susun laporan eksekutif & remediasi",       "route": "prose"},
]


@app.get("/api/agents")
def api_agents(_actor: str = Depends(access.read_platform)):
    st = gateway.status()
    models_by_route = {m["route"]: m for m in st["models"]}
    agents = []
    for a in AGENT_ROSTER:
        m = models_by_route.get(a["route"], {})
        agents.append({**a, "model": m.get("model", "—"), "calls": m.get("calls", 0),
                       "last_ok": m.get("last_ok"), "last_ts": m.get("last_ts")})
    return {"gateway": st, "agents": agents, "demo_mode": runtime.mode()}


class AgentTestBody(BaseModel):
    route: str = "prose"
    prompt: str = "Jelaskan 1 kalimat: apa itu scope-lock?"


@app.post("/api/agents/test")
async def api_agents_test(body: AgentTestBody, _actor: str = Depends(access.ops_platform)):
    import asyncio
    # gateway.ask sinkron & bisa lambat (kimi/glm) → lepas ke threadpool agar event loop tak tersumbat
    out = await asyncio.to_thread(
        gateway.ask, body.route,
        "Kamu analis keamanan CAKRA SIAGA. Ringkas & tegas.", body.prompt)
    model = gateway.MODELS.get(body.route, gateway.MODELS["prose"])
    await asyncio.to_thread(events.audit, "panel", "AGENT_TEST", f"route={body.route} model={model} ok={out is not None}")
    if out is None:
        return {"ok": False, "route": body.route, "model": model,
                "error": "LLM tak tersedia (rules-only). Cek asisten AI_API_KEY / provider."}
    return {"ok": True, "route": body.route, "model": model, "output": out}


# ── Agent yang BEKERJA (tool-use loop) + Threat Intel ──────────────────────

class AgentRunBody(BaseModel):
    task: str
    route: str | None = None


@app.get("/api/agent/tools")
def api_agent_tools(_actor: str = Depends(access.read_platform)):
    return {"tools": tools.schemas(), "intel_providers": intel.enabled_providers(),
            "agent_model": gateway.MODELS.get(agent_loop.AGENT_ROUTE)}


@app.post("/api/agent/run")
async def api_agent_run(body: AgentRunBody, actor: str = Depends(access.ops_platform)):
    """Jalankan agent otonom (tool-calling loop). Sinkron di threadpool — bisa belasan detik."""
    import asyncio
    return await asyncio.to_thread(agent_loop.run, body.task, actor, body.route)


class SecOpsBody(BaseModel):
    target: str
    model: str = ""


class _BoundedAgents:
    """Each agent keeps an SSH session and an LLM loop busy for minutes: few at a
    time, a short queue, and one per target."""
    WORKERS = 2
    WAITING = 4

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._runs: dict[str, str] = {}  # target -> run_id, until finished
        self._pool: ThreadPoolExecutor | None = None

    def start(self, target: str, new_run, work) -> tuple[str, bool]:
        """(run_id, reused). `work(run_id)` runs on the pool."""
        key = " ".join(target.lower().split())
        with self._lock:
            if key in self._runs:
                return self._runs[key], True
            if lifecycle.stopping():
                raise HTTPException(503, "server sedang berhenti")
            if len(self._runs) >= self.WORKERS + self.WAITING:
                raise HTTPException(429, "agent penuh, coba lagi setelah yang berjalan selesai")
            if self._pool is None:
                self._pool = ThreadPoolExecutor(self.WORKERS, thread_name_prefix="secops")
            run_id = new_run()
            if len(self._runs) >= self.WORKERS:
                agent_progress.emit("think", "info", run_id=run_id, summary="menunggu giliran")
            self._runs[key] = run_id
            future = self._pool.submit(work, run_id)
        future.add_done_callback(lambda _f: self._done(key))
        return run_id, False

    def _done(self, key: str) -> None:
        with self._lock:
            self._runs.pop(key, None)

    def stop(self) -> None:
        with self._lock:
            pool, self._pool = self._pool, None
        if pool is not None:  # not under the lock: cancelling calls _done
            pool.shutdown(wait=False, cancel_futures=True)


_SECOPS = _BoundedAgents()


@app.post("/api/agents/secops")
def api_secops(body: SecOpsBody, actor: str = Depends(access.ops_platform)):
    """SecOps Agent: investigasi node fleet (reasoning + auto-response). NON-BLOCKING —
    langsung return run_id; agent jalan di thread background. UI poll progres live via
    GET /api/agents/progress/{run_id} (langkah per-SSH + jawaban akhir saat done)."""
    from .agents import secops_agent
    from .core import gateway as _gw
    model = body.model or _gw.MODELS.get(agent_loop.AGENT_ROUTE)
    task_desc = f"SecOps investigasi: {body.target}"

    def _bg(run_id: str) -> None:
        try:
            secops_agent.investigate(body.target, actor, body.model or None,
                                     run_id=run_id)
        except Exception as e:  # jangan biarkan thread mati tanpa jejak
            agent_progress.emit("final", "done", run_id=run_id, ok=False,
                                summary=f"agent error: {type(e).__name__}: {e}")
            agent_progress.finish(run_id, ok=False)

    run_id, reused = _SECOPS.start(
        body.target, lambda: agent_progress.new_run(task_desc, actor, model), _bg)
    return {"ok": True, "run_id": run_id, "status": "running", "reused": reused,
            "poll": f"/api/agents/progress/{run_id}"}


@app.get("/api/agents/progress/{run_id}")
def api_agent_progress(run_id: str, _actor: str = Depends(access.read_platform)):
    """Poll progres live satu run agent — tiap langkah/tool-call/SSH yang sudah di-emit.
    UI memanggil ini berulang (polling ~1s) sampai status != 'running'."""
    run = agent_progress.get(run_id)
    if not run:
        return {"ok": False, "error": f"run_id {run_id} tidak ditemukan / kedaluwarsa"}
    return {"ok": True, **run}


@app.get("/api/agents/progress")
def api_agent_progress_list(_actor: str = Depends(access.read_platform)):
    """Daftar run agent terbaru (ringkas, tanpa steps) untuk riwayat/dropdown UI."""
    return {"ok": True, "runs": agent_progress.list_runs()}


class IntelBody(BaseModel):
    indicator: str


@app.post("/api/agent/intel")
def api_intel(body: IntelBody, _actor: str = Depends(access.case)):
    return intel.lookup(body.indicator)


class HuntingBody(BaseModel):
    query: str
    scope: str = "leak"
    page: int = 0
    pages: int = 1
    limit: int = 200


@app.post("/api/hunting/search")
def api_hunting(body: HuntingBody, actor: str = Depends(access.case)):
    # Threat hunting proaktif via LeakIX premium — YQL. Ter-audit; tidak mengubah state.
    events.audit(actor, "HUNTING", f"q={body.query!r} scope={body.scope} p{body.page}+{body.pages}")
    try:
        return intel.leakix_search(body.query, scope=body.scope, page=body.page,
                                   pages=min(body.pages, 10), limit=min(body.limit, 500))
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}",
                "hint": "provider lambat/down — coba lagi atau perkecil pages/limit"}


@app.get("/api/hunting/providers")
def api_hunting_providers(_actor: str = Depends(access.read)):
    return {"providers": intel.enabled_providers(), "leakix": bool(intel._PROVIDERS.get("leakix"))}


@app.get("/api/hunting/plugins")
def api_hunting_plugins(_actor: str = Depends(access.read)):
    return intel.leakix_plugins()


# ── report ────────────────────────────────────────────────────
@app.get("/api/report")
@app.get("/report")
def report(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    if auth.AUTH_ENABLED:  # a page without a session was redirected above
        access.check(access.current(request.headers.get("authorization", "")), access.READ,
                     platform=True)
    path = os.path.join(infra.REPORTS_DIR, "latest.html")
    if not os.path.exists(path):
        raise HTTPException(404, "laporan belum ada — jalankan POST /api/run dulu")
    return FileResponse(path, media_type="text/html")


# ── Malware Analysis Sandbox (static-only, isolated) ──────────────────────────
from fastapi import File, UploadFile
from .core import sandbox_service as _sandbox


# CATATAN KEAMANAN: semua page route kini dilindungi `_page_guard` (lihat atas
# file) — server-side guard via cookie sesi (HttpOnly), redirect 303 ke '/' bila
# invalid. '/' dan '/dashboard' sengaja
# dikecualikan agar overlay login klien tetap bisa tampil (menghindari redirect
# loop). Semua /api/* wajib Bearer plus role (lihat core/access.py).
@app.get("/api/sandbox/health")
def api_sandbox_health(_actor: str = Depends(access.read_platform)):
    import shutil
    return {"ok": True, "docker": bool(shutil.which("docker")),
            "worker_image": _sandbox.WORKER_IMAGE, "profile": "static-v1",
            "isolation": "disposable container: net=none, ro, cap_drop=ALL, non-root"}


@app.get("/api/sandbox/jobs")
def api_sandbox_jobs(_actor: str = Depends(access.read_platform)):
    return _sandbox.list_jobs(30)


@app.post("/api/sandbox/submit")
def api_sandbox_submit(file: UploadFile = File(...),
                       _actor: str = Depends(access.case_platform)):
    return _sandbox.submit_file(file.file, file.filename or "sample",
                                source="ui", submitted_by=_actor)


@app.post("/api/sandbox/analyze/{job_id}")
def api_sandbox_analyze(job_id: str, _actor: str = Depends(access.case_platform)):
    return _sandbox.run_analysis(job_id)


@app.get("/api/sandbox/result/{job_id}")
def api_sandbox_result(job_id: str, _actor: str = Depends(access.read_platform)):
    return _sandbox.get_result(job_id)


@app.get("/api/sandbox/verify/{job_id}")
def api_sandbox_verify(job_id: str, _actor: str = Depends(access.read_platform)):
    return _sandbox.verify_custody(job_id)


# ── C2 CONSOLE (Sliver-style) ────────────────────────────────────────────────
# Operator surface: listeners, implant builds, sessions/beacons, tasking, loot.
# All operator routes require an operator session (access.ops_platform).
# The implant-facing ingress (/api/c2/register|poll|result) is authenticated by
# the per-implant `X-Implant-Key` instead — implants cannot hold panel tokens.

class C2ListenerBody(BaseModel):
    name: str = ""
    proto: str = "https"
    host: str = "0.0.0.0"
    port: int = 8443
    note: str = ""


class C2ImplantBody(BaseModel):
    name: str = ""
    os: str = "linux"
    arch: str = "amd64"
    mode: str = "session"
    proto: str = "https"
    listener_id: int | None = None
    c2_url: str = ""
    note: str = ""


class C2TaskBody(BaseModel):
    kind: str = "shell"
    command: str = ""
    argv: list[str] | None = None
    path: str = ""
    content_b64: str = ""


@app.get("/api/c2/state")
def api_c2_state(_actor: str = Depends(access.ops_platform)):
    return c2.state()


@app.post("/api/c2/listeners")
def api_c2_listener_create(body: C2ListenerBody, actor: str = Depends(access.ops_platform)):
    try:
        return c2.create_listener(body.name, body.proto, body.host, body.port,
                                  body.note, actor=actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/c2/listeners/{listener_id}")
def api_c2_listener_delete(listener_id: int, actor: str = Depends(access.ops_platform)):
    try:
        return c2.delete_listener(listener_id, actor=actor)
    except ValueError as e:
        raise HTTPException(404, str(e))


@app.post("/api/c2/implants")
def api_c2_implant_create(body: C2ImplantBody, request: Request,
                          actor: str = Depends(access.ops_platform)):
    c2_url = body.c2_url.strip() or str(request.base_url).rstrip("/")
    try:
        return c2.generate_implant(body.name, body.os, body.arch, body.mode,
                                   body.proto, body.listener_id, c2_url,
                                   body.note, actor=actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/c2/implants/{implant_id}/download")
def api_c2_implant_download(implant_id: int, _actor: str = Depends(access.ops_platform)):
    path = c2.implant_path(implant_id)
    if not path:
        raise HTTPException(404, "implant tidak ditemukan")
    return FileResponse(path, media_type="text/x-python",
                        filename=os.path.basename(path))


@app.get("/api/c2/loot/{loot_id}/download")
def api_c2_loot_download(loot_id: int, _actor: str = Depends(access.ops_platform)):
    path = c2.loot_path(loot_id)
    if not path:
        raise HTTPException(404, "loot tidak ditemukan")
    return FileResponse(path, media_type="application/octet-stream",
                        filename=os.path.basename(path))


@app.get("/api/c2/sessions/{sid}/tasks")
def api_c2_tasks(sid: str, _actor: str = Depends(access.ops_platform)):
    return {"ok": True, "sid": sid, "tasks": c2.list_tasks(sid)}


@app.post("/api/c2/sessions/{sid}/task")
def api_c2_task(sid: str, body: C2TaskBody, actor: str = Depends(access.ops_platform)):
    kind = (body.kind or "shell").strip().lower()
    if kind == "shell":
        argv = {"command": body.command}
    elif kind in ("exec", "run"):
        argv = {"argv": body.argv or ([body.command] if body.command else [])}
    elif kind in ("cat", "ls", "download"):
        argv = {"path": body.path}
    elif kind == "upload":
        argv = {"path": body.path, "content_b64": body.content_b64}
    else:
        argv = {"command": body.command}
    try:
        return c2.queue_task(sid, kind, argv, actor=actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/c2/sessions/{sid}/kill")
def api_c2_kill(sid: str, actor: str = Depends(access.ops_platform)):
    try:
        return c2.kill_session(sid, actor=actor)
    except ValueError as e:
        raise HTTPException(404, str(e))


@app.delete("/api/c2/sessions/{sid}")
def api_c2_session_delete(sid: str, actor: str = Depends(access.ops_platform)):
    try:
        return c2.delete_session(sid, actor=actor)
    except ValueError as e:
        raise HTTPException(404, str(e))


# ── implant ingress (plant-key auth, NOT panel bearer) ───────────────────────
class C2RegisterBody(BaseModel):
    hostname: str = ""
    username: str = ""
    os: str = ""
    arch: str = ""
    kernel: str = ""
    python: str = ""
    pid: int = 0
    cwd: str = ""
    name: str = ""
    target_os: str = ""
    target_arch: str = ""


class C2ResultBody(BaseModel):
    sid: str = ""
    task_id: int = 0
    output: str = ""
    ok: bool = True
    loot: list[dict] | None = None


@app.post("/api/c2/register")
def api_c2_register(body: C2RegisterBody, request: Request,
                    x_implant_key: str = Header(default="")):
    remote = request.client.host if request.client else "?"
    out = c2.register(x_implant_key, body.model_dump(), remote)
    if not out:
        raise HTTPException(403, "invalid implant key")
    return out


@app.get("/api/c2/poll")
@app.post("/api/c2/poll")
def api_c2_poll(sid: str = "", x_implant_key: str = Header(default="")):
    out = c2.poll(sid, x_implant_key)
    if out is None:
        raise HTTPException(403, "invalid implant key / session")
    return out


@app.post("/api/c2/result")
def api_c2_result(body: C2ResultBody, x_implant_key: str = Header(default="")):
    out = c2.submit_result(body.sid, x_implant_key, body.task_id, body.output,
                           body.ok, body.loot)
    if out is None:
        raise HTTPException(403, "invalid implant key / session")
    return out


# ── EDR / SIEM / SOAR CONSOLE ────────────────────────────────────────────────
# Operator surface requires the panel bearer. Agent & log-source ingress is
# authenticated by per-build `X-Agent-Key` / per-source `X-Source-Token`.

class EdrBuildBody(BaseModel):
    name: str = ""
    os: str = "linux"
    arch: str = "amd64"
    server_url: str = ""
    interval: int = 15
    enable_response: bool = True
    note: str = ""


class EdrActionBody(BaseModel):
    endpoint_id: int
    kind: str
    target: str


class EdrActionResultBody(BaseModel):
    action_id: int = 0
    result: dict = {}


class AllowBody(BaseModel):
    kind: str
    value: str
    note: str = ""


class DetectionStatusBody(BaseModel):
    status: str


class IncidentBody(BaseModel):
    title: str
    severity: str = "medium"
    detection_ids: list[int] = []
    summary: str = ""
    event_id: int | None = None  # CAKRA-49: opened from a DLP event row (tab Alur Data)


class IncidentNoteBody(BaseModel):
    note: str
    kind: str = "note"


class IncidentStatusBody(BaseModel):
    status: str


class IncidentAssignBody(BaseModel):
    assignee: str


class SourceBody(BaseModel):
    name: str
    kind: str = "log"
    note: str = ""


class SimBody(BaseModel):
    steps: list[dict] = []
    detection: dict | None = None


class SourceEnabledBody(BaseModel):
    enabled: bool = True


class SoarPlaybookBody(BaseModel):
    name: str
    description: str = ""
    steps: list[dict] = []
    enabled: bool = True


class PlaybookUpdateBody(BaseModel):
    name: str | None = None
    description: str | None = None
    steps: list[dict] | None = None
    enabled: bool | None = None


class TriggerBody(BaseModel):
    playbook_id: int
    rule_id: str = ""
    category: str = ""
    min_severity: str = "medium"
    name: str = ""


class HubBody(BaseModel):
    name: str = ""
    kind: str = "webhook"
    config: dict = {}


class GenerateBody(BaseModel):
    prompt: str
    create: bool = False


class SoarRunBody(BaseModel):
    playbook_id: int
    detection_id: int = 0
    force: bool = False  # run again for a detection that already had its run


class NetIngestBody(BaseModel):
    format: str = "auto"
    text: str = ""
    source: str = "network"


class DlpIngestBody(BaseModel):
    format: str = "auto"
    text: str = ""
    source: str = "dlp"
    channel: str = ""
    events: list[dict] = []
    decision_stats: dict | None = None   # CAKRA-39: drop counts of agent 2.6.0


class DlpSuppressionBody(BaseModel):
    kind: str
    value: str
    policy: str = ""
    note: str = ""
    scope: str = "auto"


class DlpModeBody(BaseModel):
    mode: str


class DlpTokenBody(BaseModel):
    channel: str = "email"
    name: str = ""
    note: str = ""
    host: str = ""   # CAKRA-53: the PC of an endpoint token; empty = first PC that uses it
    unit_id: int | None = None  # CAKRA-54: the department (iam unit) of a web token
    expires_days: int = dlp.TOKEN_TTL_DAYS  # renewed while in use


class DlpConnectorBody(BaseModel):
    name: str
    kind: str
    config: dict = {}


class DlpTuningBody(BaseModel):
    email_risk_min: int | None = None
    email_require_high: int | None = None
    web_risk_min: int | None = None
    endpoint_risk_min: int | None = None
    endpoint_confidence_min: int | None = None
    volume_hits: int | None = None
    volume_window: int | None = None
    volume_policies: int | None = None
    dspm_risk_min: int | None = None


class DspmRepoBody(BaseModel):
    name: str
    path: str = ""
    note: str = ""
    kind: str = "local"
    config: dict = {}
    scan_interval: int = 0


class DspmScheduleBody(BaseModel):
    scan_interval: int = 0


class DspmScanBody(BaseModel):
    repo_id: int


class SigmaToggleBody(BaseModel):
    name: str
    enabled: bool = True


class IdentityUserBody(BaseModel):
    username: str


class MispPushBody(BaseModel):
    items: list[dict] = []


class MispPullBody(BaseModel):
    limit: int = 100


class StixImportBody(BaseModel):
    bundle: dict = {}


class VulnSyncBody(BaseModel):
    source: str = "kev"


class HuntBody(BaseModel):
    name: str
    query: str = ""
    source: str = ""
    type: str = ""
    schedule_sec: int = 300
    threshold: int = 1


class HuntToggleBody(BaseModel):
    enabled: bool = True


class ObservableBody(BaseModel):
    otype: str
    value: str
    note: str = ""


class EvidenceBody(BaseModel):
    name: str = "evidence"
    content_b64: str = ""
    content: str = ""
    note: str = ""


class OtIngestBody(BaseModel):
    format: str = "json"
    events: list[dict] = []
    data_b64: str = ""
    source: str = "ot"


class DeceptionBody(BaseModel):
    kind: str
    value: str
    note: str = ""


class ArtifactBody(BaseModel):
    host_id: str = ""
    hostname: str = ""
    name: str = "artifact"
    content: str = ""
    content_b64: str = ""


@app.get("/dlp")
def dlp_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    _ui = _ui_page("dlp.html")
    if _ui is not None:
        return _ui
    raise HTTPException(404, "halaman DLP tidak ditemukan")


@app.get("/remote")
def remote_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    _ui = _ui_page("remote.html")
    if _ui is not None:
        return _ui
    raise HTTPException(404, "halaman remote assist tidak ditemukan")


@app.get("/api/edr/state")
def api_edr_state(tenant: str | None = Depends(access.tenant_or_all),
                  _actor: str = Depends(access.read_platform)):
    return edr.state(tenant)


@app.post("/api/edr/agents")
def api_edr_build(body: EdrBuildBody, request: Request,
                  actor: str = Depends(access.ops_platform)):
    url = body.server_url.strip() or str(request.base_url).rstrip("/")
    try:
        return edr.create_build(body.name, body.os, body.arch, url, body.interval,
                                enable_response=body.enable_response,
                                note=body.note, actor=actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/edr/agents/{build_id}/download")
def api_edr_download(build_id: int, _actor: str = Depends(access.ops_platform)):
    path = edr.build_path(build_id)
    if not path:
        raise HTTPException(404, "agent tidak ditemukan")
    return FileResponse(path, media_type="text/x-python",
                        filename=os.path.basename(path))


class EdrRotateBody(BaseModel):
    grace_hours: float = edr.ROTATE_GRACE_HOURS


@app.post("/api/edr/agents/{build_id}/rotate")
def api_edr_rotate(build_id: int, body: EdrRotateBody,
                   actor: str = Depends(access.ops_platform)):
    try:
        return edr.rotate_build(build_id, body.grace_hours, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/edr/agents/{build_id}/revoke")
def api_edr_revoke(build_id: int, actor: str = Depends(access.ops_platform)):
    try:
        return edr.revoke_build(build_id, actor)
    except ValueError as e:
        raise HTTPException(404, str(e))


@app.post("/api/edr/actions")
def api_edr_action(body: EdrActionBody, actor: str = Depends(access.ops_platform)):
    try:
        return edr.queue_action(body.endpoint_id, body.kind, body.target, actor=actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/edr/actions/{action_id}/approve")
def api_edr_approve(action_id: int, actor: str = Depends(access.ops_platform)):
    return edr.approve_action(action_id, actor)


@app.post("/api/edr/actions/{action_id}/cancel")
def api_edr_cancel(action_id: int, actor: str = Depends(access.ops_platform)):
    return edr.cancel_action(action_id, actor)


@app.delete("/api/edr/endpoints/{endpoint_id}")
def api_edr_endpoint_delete(endpoint_id: int, actor: str = Depends(access.ops_platform)):
    return edr.delete_endpoint(endpoint_id, actor)


@app.get("/api/tenants")
def api_tenants(who: dict = Depends(access.current), _actor: str = Depends(access.read)):
    items = [t for t in tenancy.list_tenants()
             if access.is_super(who) or t["name"] == who["tenant_id"]]
    # `tenants` tetap list nama untuk kompatibilitas selector lama;
    # `items` membawa metadata untuk halaman manajemen tenant.
    return {"ok": True, "tenants": [t["name"] for t in items], "items": items}


@app.post("/api/tenants")
def api_tenant_create(body: TenantCreateBody,
                      actor: str = Depends(access.superadmin)):
    try:
        return {"ok": True, "tenant": tenancy.create_tenant(
            body.name, body.display_name, body.note, actor=actor)}
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.put("/api/tenants/{name}")
def api_tenant_update(name: str, body: TenantUpdateBody,
                      actor: str = Depends(access.superadmin)):
    try:
        return {"ok": True, "tenant": tenancy.update_tenant(
            name, body.display_name, body.status, body.note, actor=actor)}
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/tenants/{name}")
def api_tenant_delete(name: str, force: bool = False,
                      actor: str = Depends(access.superadmin)):
    try:
        return tenancy.delete_tenant(name, force=force, actor=actor)
    except ValueError as e:
        raise HTTPException(409 if "masih punya" in str(e) else 400, str(e))


@app.get("/api/metrics/summary")
def api_metrics_summary(tenant: str | None = Depends(access.tenant_or_all), days: float = 7,
                        _actor: str = Depends(access.read)):
    from .core import metrics
    return {"ok": True, **metrics.summary(tenant=tenant, days=days)}


@app.get("/api/xdr/graph")
def api_xdr_graph(tenant: str | None = Depends(access.tenant_or_all), hours: float = 24, detection_id: int = 0,
                  _actor: str = Depends(access.read)):
    from .core import xdr
    return {"ok": True, **xdr.graph(tenant=tenant, hours=hours,
                                    detection_id=detection_id)}


@app.get("/api/hyperautomation/assess")
def api_hyper_assess(tenant: str | None = Depends(access.tenant_or_all), days: float = 7,
                     _actor: str = Depends(access.read)):
    from .core import hyper
    return {"ok": True, **hyper.assess(tenant=tenant, days=days)}


@app.get("/api/siem/state")
def api_siem_state(tenant: str | None = Depends(access.tenant_or_all), _actor: str = Depends(access.read)):
    return siem.state(tenant=tenant)


@app.post("/api/siem/allow")
def api_siem_allow(body: AllowBody, actor: str = Depends(access.ops_platform)):
    try:
        return siem.add_allow(body.kind, body.value, body.note, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/siem/allow/{allow_id}")
def api_siem_allow_delete(allow_id: int, actor: str = Depends(access.ops_platform)):
    return siem.del_allow(allow_id, actor)


@app.post("/api/siem/detections/{det_id}/status",
          dependencies=[access.own_row("detection", "det_id")])
def api_siem_detection_status(det_id: int, body: DetectionStatusBody,
                              actor: str = Depends(access.case)):
    try:
        return siem.set_detection_status(det_id, body.status, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/siem/incidents")
def api_siem_incident_create(body: IncidentBody, tenant: str = Depends(access.tenant),
                             who: dict = Depends(access.current),
                             actor: str = Depends(access.case)):
    if not all(access.owns(who, "detection", d) for d in body.detection_ids):
        raise HTTPException(404, "deteksi tidak ditemukan")
    # CAKRA-49 "Jadikan insiden": one incident per source row, the row is kept as
    # source_ref. A second request returns the incident that already exists.
    source_ref = ""
    if body.event_id is not None:
        ev_tenant = dlp_flow.event_tenant(body.event_id)
        if ev_tenant is None or not access.owns(who, "dlp_event", body.event_id):
            raise HTTPException(404, "event tidak ditemukan")
        source_ref, tenant = "dlp_event:%d" % body.event_id, ev_tenant
    elif len(body.detection_ids) == 1:
        det = siem.get_detection(body.detection_ids[0])
        if not det:
            raise HTTPException(404, "deteksi tidak ditemukan")
        if det.get("incident_id"):
            return {**(siem.get_incident(det["incident_id"]) or {"id": det["incident_id"]}),
                    "existing": True}
        source_ref = "detection:%d" % body.detection_ids[0]
    if source_ref:
        old = siem.incident_for_ref(source_ref)
        if old:
            return {**(siem.get_incident(old) or {"id": old}), "existing": True}
    return siem.create_incident(body.title, body.severity, body.detection_ids,
                                body.summary, actor, tenant=tenant, source_ref=source_ref)


@app.get("/api/siem/incidents/{incident_id}",
         dependencies=[access.own_row("incident", "incident_id")])
def api_siem_incident(incident_id: int, _actor: str = Depends(access.read)):
    out = siem.get_incident(incident_id)
    if not out:
        raise HTTPException(404, "insiden tidak ditemukan")
    return out


@app.post("/api/siem/incidents/{incident_id}/note",
          dependencies=[access.own_row("incident", "incident_id")])
def api_siem_incident_note(incident_id: int, body: IncidentNoteBody,
                           actor: str = Depends(access.case)):
    return siem.add_note(incident_id, body.note, actor, body.kind)


@app.post("/api/siem/incidents/{incident_id}/status",
          dependencies=[access.own_row("incident", "incident_id")])
def api_siem_incident_status(incident_id: int, body: IncidentStatusBody,
                             actor: str = Depends(access.case)):
    try:
        return siem.set_incident_status(incident_id, body.status, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/siem/incidents/{incident_id}/assign",
          dependencies=[access.own_row("incident", "incident_id")])
def api_siem_incident_assign(incident_id: int, body: IncidentAssignBody,
                             actor: str = Depends(access.case)):
    return siem.assign_incident(incident_id, body.assignee, actor)


@app.post("/api/siem/sources")
def api_siem_source_create(body: SourceBody, tenant: str = Depends(access.tenant),
                           actor: str = Depends(access.ops)):
    try:
        return siem.create_source(body.name, body.kind, body.note, actor,
                                  tenant=tenant)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/siem/sources/{source_id}",
            dependencies=[access.own_row("source", "source_id")])
def api_siem_source_delete(source_id: int, actor: str = Depends(access.ops)):
    return siem.delete_source(source_id, actor)


@app.post("/api/siem/sources/{source_id}/enabled",
          dependencies=[access.own_row("source", "source_id")])
def api_siem_source_enabled(source_id: int, body: SourceEnabledBody,
                            actor: str = Depends(access.ops)):
    return siem.set_source_enabled(source_id, body.enabled, actor)


@app.get("/api/siem/search")
def api_siem_search(q: str = "", source: str = "", type: str = "",
                    limit: int = Query(200, ge=1, le=1000), tenant: str | None = Depends(access.tenant_or_all),
                    _actor: str = Depends(access.read)):
    return {"ok": True, "events": siem.search_events(q, source, type, limit,
                                                     tenant=tenant),
            "window_days": siem.search_window_days() if q else 0}


# same roles as PLAYBOOK_ROLES; reading and simulating is open to every staff role
_soar_write = access.flow_platform


@app.get("/api/soar/state")
def api_soar_state(tenant: str | None = Depends(access.tenant_or_all),
                   _actor: str = Depends(access.read_platform)):
    return soar.state(tenant)


@app.post("/api/soar/playbooks")
def api_soar_playbook_create(body: SoarPlaybookBody, actor: str = Depends(_soar_write)):
    try:
        return soar.create_playbook(body.name, body.description, body.steps,
                                    actor, body.enabled)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.patch("/api/soar/playbooks/{playbook_id}")
def api_soar_playbook_update(playbook_id: int, body: PlaybookUpdateBody,
                             actor: str = Depends(_soar_write)):
    try:
        return soar.update_playbook(playbook_id, name=body.name,
                                    description=body.description, steps=body.steps,
                                    enabled=body.enabled, actor=actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/soar/playbooks/{playbook_id}")
def api_soar_playbook_delete(playbook_id: int, actor: str = Depends(_soar_write)):
    return soar.delete_playbook(playbook_id, actor)


@app.post("/api/soar/triggers")
def api_soar_trigger_create(body: TriggerBody, actor: str = Depends(_soar_write)):
    try:
        return soar.create_trigger(body.playbook_id, body.rule_id, body.category,
                                   body.min_severity, body.name, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/soar/triggers/{trigger_id}")
def api_soar_trigger_delete(trigger_id: int, actor: str = Depends(_soar_write)):
    return soar.delete_trigger(trigger_id, actor)


@app.post("/api/soar/simulate")
def api_soar_simulate(body: SimBody, _actor: str = Depends(access.read_platform)):
    try:
        return soar.simulate_playbook(body.steps, det=body.detection or {})
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/soar/runs")
def api_soar_run(body: SoarRunBody, tenant: str | None = Depends(access.tenant_or_all),
                 actor: str = Depends(_soar_write)):
    """Returns at once; the result is in GET /api/soar/runs/{id}."""
    try:
        return soar.run_manual(body.playbook_id, body.detection_id, actor, body.force, tenant)
    except LookupError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/soar/runs/{run_id}")
def api_soar_run_get(run_id: int, tenant: str | None = Depends(access.tenant_or_all),
                     _actor: str = Depends(access.read_platform)):
    run = soar.get_run(run_id, tenant)
    if not run:
        raise HTTPException(404, "run tidak ditemukan")
    return {"ok": True, "run": run}


@app.post("/api/soar/hubs")
def api_soar_hub_create(body: HubBody, actor: str = Depends(_soar_write)):
    try:
        return soar.create_hub(body.name, body.kind, body.config, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/soar/hubs/{hub_id}")
def api_soar_hub_delete(hub_id: int, actor: str = Depends(_soar_write)):
    return soar.delete_hub(hub_id, actor)


@app.post("/api/soar/hubs/{hub_id}/default")
def api_soar_hub_default(hub_id: int, actor: str = Depends(_soar_write)):
    try:
        return soar.set_default_hub(hub_id, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/soar/hubs/{hub_id}/test")
def api_soar_hub_test(hub_id: int, actor: str = Depends(_soar_write)):
    try:
        return soar.test_hub(hub_id, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/soar/generate")
def api_soar_generate(body: GenerateBody, actor: str = Depends(_soar_write)):
    try:
        gen = soar.generate_playbook(body.prompt)
        if body.create:
            pb = soar.create_from_generated(gen, actor)
            return {"ok": True, "generated": gen, "playbook": pb}
        return {"ok": True, "generated": gen}
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/soar/indexer")
def api_soar_indexer(q: str = "", kind: str = "all", limit: int = 100,
                     tenant: str | None = Depends(access.tenant_or_all),
                     _actor: str = Depends(access.read_platform)):
    return {"ok": True, "result": soar.indexer_search(q, kind, limit, tenant)}


# ── DLP & DSPM ──────────────────────────────────────────────────────────────
def _dlp_ingest_auth(request: Request) -> dict:
    raw = request.headers.get("x-dlp-token", "").strip()
    if raw:
        tok = dlp.verify_ingest_token(raw)
        if not tok:
            raise HTTPException(401, "DLP token tidak valid atau sudah dicabut")
        try:  # CAKRA-53: the tenant may refuse old shared endpoint tokens
            dlp_token_bind.check_shared(tok)
        except dlp_token_bind.SharedRefused as e:
            raise HTTPException(403, str(e))
        return {"actor": "dlp:%s" % tok.get("name", "source"),
                "tenant": tok.get("tenant_id") or "default",
                "channel": tok.get("channel") or "", "token_id": int(tok["id"]),
                "via": "token", "token": tok}
    who = access.current(request.headers.get("authorization", ""))
    actor = access.check(who, access.OPS)
    return {"actor": actor, "tenant": access.tenant(request, who),
            "channel": "", "token_id": 0, "via": "panel"}


@app.get("/api/dlp/agent/config")
def api_dlp_agent_config(request: Request, ctx: dict = Depends(_dlp_ingest_auth)):
    # Config endpoint hanya untuk token channel endpoint (atau panel).
    if ctx.get("token_id") and ctx.get("channel") not in ("endpoint", ""):
        raise HTTPException(403, "token ini untuk channel %s, bukan endpoint"
                            % ctx.get("channel"))
    host = ""
    if ctx.get("token_id"):  # CAKRA-35: agent 2.5.0 says which policy it runs
        h = request.headers
        try:  # CAKRA-53: a per-PC token reports for its own PC only
            pc = dlp_token_bind.enforce(ctx.get("token"), h.get("x-cakra-host", ""))
        except dlp_token_bind.HostMismatch as e:
            raise HTTPException(403, str(e))
        dlp_policy.record(ctx.get("tenant") or "default", pc or h.get("x-cakra-host", ""),
                          h.get("x-cakra-agent-version", ""), h.get("x-cakra-policy-version", ""),
                          h.get("x-cakra-policy-state", ""), h.get("x-cakra-policy-error", ""),
                          agent_os=h.get("x-cakra-os", ""),  # CAKRA-65
                          desktop=h.get("x-cakra-desktop", ""))  # CAKRA-87
        # CAKRA-63: agent 2.7.0 reports the USB policy set it runs
        dlp_device_policy.record(ctx.get("tenant") or "default", pc or h.get("x-cakra-host", ""),
                                 h.get("x-cakra-policyset-version", ""),
                                 h.get("x-cakra-usb-state", ""), h.get("x-cakra-usb-detail", ""))
        host = pc or h.get("x-cakra-host", "")
        dlp_malware.record(ctx.get("tenant") or "default", host,  # CAKRA-79
                           h.get("x-cakra-malware-version", ""), h.get("x-cakra-malware-state", ""),
                           h.get("x-cakra-malware-defender", ""),
                           h.get("x-cakra-malware-yara", ""), h.get("x-cakra-malware-amsi", ""))
        dlp_watermark.record(ctx.get("tenant") or "default", host,  # CAKRA-68
                             h.get("x-cakra-watermark", ""), h.get("x-cakra-watermark-detail", ""))
        dlp_agent_update.record(ctx.get("tenant") or "default", host,  # CAKRA-90
                                h.get("x-cakra-update", ""), h.get("x-cakra-update-detail", ""),
                                h.get("x-cakra-agent-version", ""), ctx.get("token"))
    cfg = dlp.agent_config({"tenant_id": ctx.get("tenant")})
    rh = request.headers if ctx.get("token_id") else {}
    cfg.update(dlp_malware.signed(   # CAKRA-79; CAKRA-83: no payload when the PC is current
        ctx.get("tenant") or "default", rh.get("x-cakra-malware-version", ""),
        rh.get("x-cakra-malware-state", ""), rh.get("x-cakra-malware-delta", "") == "1"))
    # CAKRA-63: signed USB policy set (`policy_set`) for this PC; 2.6.x ignores it
    cfg.update(dlp_device_policy.config_fields(ctx.get("tenant") or "default", host))
    # CAKRA-66: signed hashes of this PC's next uninstall codes (offline check)
    cfg.update(dlp_uninstall.config_fields(ctx.get("tenant") or "default", ctx.get("token")))
    # CAKRA-90: signed update entry for this PC while a rollout includes it; < 2.14 ignores it
    if host:
        cfg.update(dlp_agent_update.config_fields(ctx.get("tenant") or "default", host))
    return cfg


# ── CAKRA-35: agent policy per tenant and the Settings page ──────────────────
class AgentPolicyBody(BaseModel):
    policy: dict
    expected_version: int | None = None


@app.get("/api/dlp/agent/policy")
def api_dlp_agent_policy(tenant: str = Depends(access.tenant),
                         _actor: str = Depends(access.admin)):
    try:  # what -PolicyKeyPin of the installer expects
        key = dlp_playbooks.key_fingerprint()
    except Exception:
        key = ""
    return {**dlp_policy.get(tenant), "history": dlp_policy.history(tenant), "key_sha256": key}


@app.put("/api/dlp/agent/policy")
def api_dlp_agent_policy_set(body: AgentPolicyBody, tenant: str = Depends(access.tenant),
                             actor: str = Depends(access.admin)):
    try:
        return dlp_policy.save(body.policy, actor, tenant, body.expected_version)
    except dlp_policy.VersionConflict as e:
        raise HTTPException(409, str(e))
    except dlp_policy.PolicyError as e:
        # `field`: the policy key, so the page shows the message under that field
        return JSONResponse({"detail": str(e), "field": e.field}, 400)


# ── CAKRA-68: on-screen watermark (one key of the agent policy) ──────────────
class WatermarkBody(BaseModel):
    watermark: dict
    expected_version: int | None = None


@app.get("/api/dlp/agent/watermark")
def api_dlp_agent_watermark(tenant: str = Depends(access.tenant),
                            _actor: str = Depends(access.admin)):
    return dlp_watermark.page(tenant, dlp_policy.get(tenant))


@app.put("/api/dlp/agent/watermark")
def api_dlp_agent_watermark_set(body: WatermarkBody, tenant: str = Depends(access.tenant),
                                actor: str = Depends(access.admin)):
    cur = dlp_policy.get(tenant)
    if not cur["version"]:
        # Saving would issue a first panel policy and replace every PC's local file.
        return JSONResponse({"detail": "Simpan kebijakan agent PC dulu, baru watermark.",
                             "field": "watermark"}, 400)
    try:
        out = dlp_policy.save({**cur["policy"], "watermark": body.watermark}, actor, tenant,
                              body.expected_version)
    except dlp_policy.VersionConflict as e:
        raise HTTPException(409, str(e))
    except dlp_policy.PolicyError as e:
        return JSONResponse({"detail": str(e), "field": e.field}, 400)
    return {**dlp_watermark.page(tenant, dlp_policy.get(tenant)), "saved_version": out["version"],
            "changed": bool(out.get("changed"))}


# ── CAKRA-81: open a .cakra file made by the agent (admins only, audited) ───────
@app.post("/api/dlp/encrypt/decrypt")
def api_dlp_encrypt_decrypt(request: Request, file: UploadFile = File(...),
                            tenant: str = Depends(access.tenant),
                            actor: str = Depends(access.admin)):
    blob = file.file.read(dlp_encrypt.MAX_FILE + 1)
    ip = request.client.host if request.client else ""
    try:
        name, plain, _info = dlp_encrypt.decrypt(blob, actor, tenant, ip=ip,
                                                 upload_name=file.filename or "")
    except dlp_encrypt.DecryptError as e:
        raise HTTPException(400, str(e))
    return Response(plain, media_type="application/octet-stream", headers={
        "Content-Disposition": "attachment; filename*=UTF-8''%s" % quote(name),
        "X-Cakra-Name": quote(name), "Cache-Control": "no-store"})


@app.get("/api/dlp/agent/policy/status")
def api_dlp_agent_policy_status(tenant: str = Depends(access.tenant),
                                _actor: str = Depends(access.read)):
    return dlp_policy.fleet(tenant)


# ── CAKRA-79: malware detection: hash lists and switches (Pengaturan > Malware) ──
class MalwareHashBody(BaseModel):
    list: str
    sha256: str
    note: str = ""
    expected_version: int | None = None


class MalwareSettingsBody(BaseModel):
    enabled: bool | None = None
    quarantine: bool | None = None
    downloads: bool | None = None      # CAKRA-83
    macro: bool | None = None
    amsi: bool | None = None
    folders: list[str] | None = None


class MalwareYaraBody(BaseModel):     # CAKRA-83
    name: str = Field("", max_length=200)
    source: str = Field(..., max_length=70000)
    severity: str = "high"
    expected_version: int | None = None


class MalwareYaraCheckBody(BaseModel):
    source: str = Field(..., max_length=70000)


class MalwareEnabledBody(BaseModel):
    enabled: bool


@app.get("/api/dlp/malware")
def api_dlp_malware(tenant: str = Depends(access.tenant),
                    _actor: str = Depends(access.admin)):
    return dlp_malware.get(tenant)


@app.post("/api/dlp/malware/hashes")
def api_dlp_malware_add(body: MalwareHashBody, tenant: str = Depends(access.tenant),
                        actor: str = Depends(access.admin)):
    try:
        return dlp_malware.add_hash(body.list, body.sha256, body.note, actor, tenant,
                                    body.expected_version)
    except dlp_malware.MalwareError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/dlp/malware/hashes/{which}/{sha256}")
def api_dlp_malware_remove(which: str, sha256: str, tenant: str = Depends(access.tenant),
                           actor: str = Depends(access.admin)):
    try:
        return dlp_malware.remove_hash(which, sha256, actor, tenant)
    except dlp_malware.MalwareError as e:
        raise HTTPException(400, str(e))


@app.put("/api/dlp/malware/settings")
def api_dlp_malware_settings(body: MalwareSettingsBody, tenant: str = Depends(access.tenant),
                             actor: str = Depends(access.admin)):
    try:
        return dlp_malware.set_settings(
            {k: v for k, v in body.model_dump().items() if v is not None}, actor, tenant)
    except dlp_malware.MalwareError as e:
        raise HTTPException(400, str(e))


# CAKRA-83: YARA rules (Pengaturan > Malware), admin only, every change audited
@app.post("/api/dlp/malware/yara/check")
def api_dlp_malware_yara_check(body: MalwareYaraCheckBody, _tenant: str = Depends(access.tenant),
                               _actor: str = Depends(access.admin)):
    try:
        return {"ok": True, **dlp_malware.check_rule_source(body.source)}
    except dlp_malware.MalwareError as e:
        raise HTTPException(400, str(e))


@app.post("/api/dlp/malware/yara")
def api_dlp_malware_yara_add(body: MalwareYaraBody, tenant: str = Depends(access.tenant),
                             actor: str = Depends(access.admin)):
    try:
        return dlp_malware.add_rule(body.name, body.source, body.severity, actor, tenant,
                                    body.expected_version)
    except dlp_malware.MalwareError as e:
        raise HTTPException(400, str(e))


@app.get("/api/dlp/malware/yara/{rid}")
def api_dlp_malware_yara_get(rid: str, tenant: str = Depends(access.tenant),
                             _actor: str = Depends(access.admin)):
    try:
        return dlp_malware.rule_source(rid, tenant)
    except dlp_malware.MalwareError as e:
        raise HTTPException(404, str(e))


@app.put("/api/dlp/malware/yara/{rid}")
def api_dlp_malware_yara_toggle(rid: str, body: MalwareEnabledBody,
                                tenant: str = Depends(access.tenant),
                                actor: str = Depends(access.admin)):
    try:
        return dlp_malware.set_rule_enabled(rid, body.enabled, actor, tenant)
    except dlp_malware.MalwareError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/dlp/malware/yara/{rid}")
def api_dlp_malware_yara_remove(rid: str, tenant: str = Depends(access.tenant),
                                actor: str = Depends(access.admin)):
    try:
        return dlp_malware.remove_rule(rid, actor, tenant)
    except dlp_malware.MalwareError as e:
        raise HTTPException(400, str(e))


@app.put("/api/dlp/malware/yara-default/{name}")
def api_dlp_malware_yara_default(name: str, body: MalwareEnabledBody,
                                 tenant: str = Depends(access.tenant),
                                 actor: str = Depends(access.admin)):
    try:
        return dlp_malware.set_default_enabled(name, body.enabled, actor, tenant)
    except dlp_malware.MalwareError as e:
        raise HTTPException(400, str(e))


# CAKRA-63: USB device control (panel) and the external policy REST API
app.include_router(device_policy_api.router)
app.include_router(uninstall_api.router)  # CAKRA-66: uninstall code
app.include_router(agent_update_api.router)  # CAKRA-90: agent auto-update
app.include_router(enroll_api.router)  # CAKRA-91: enrollment codes
app.include_router(backup_export_api.router)  # CAKRA-31: backup export


@app.get("/api/settings/overview")
def api_settings_overview(tenant: str = Depends(access.tenant),
                          actor: str = Depends(access.admin),
                          who: dict = Depends(access.current)):
    """Read-only parts of the Settings page. No secret ever leaves here: LDAP shows
    whether a password is set, not the password."""
    ldap = identity._cfg()
    return {
        "ok": True, "tenant": tenant, "actor": actor, "role": who.get("role"),
        "platform": access.on_platform(who),
        "ldap": {"configured": identity.configured(), "mode": identity._mode(),
                 "url": ldap["url"], "base_dn": ldap["base_dn"], "bind_dn": ldap["bind_dn"],
                 "user_attr": ldap["user_attr"], "starttls": ldap["starttls"],
                 "password_set": bool(ldap["bind_password"])},
        "remote": {"enabled": remote_assist.enabled(),
                   "retention_days": remote_assist.artifact_retention_days(),
                   "consent_timeout": remote_assist.consent_timeout(),
                   "session_ttl": remote_assist.session_ttl()},
    }


@app.get("/api/dlp/browser/config")
def api_dlp_browser_config(ctx: dict = Depends(_dlp_ingest_auth)):
    """Check for the browser extension: token valid and scoped to the web channel.
    Returns no secrets; the internal domains decide direction on the server."""
    if ctx.get("token_id") and ctx.get("channel") != "web":
        raise HTTPException(403, "token ini untuk channel %s, bukan web" % ctx.get("channel"))
    return dlp.browser_config(ctx.get("tenant") or "default", ctx.get("token"))


@app.get("/api/dlp/state")
def api_dlp_state(tenant: str = Depends(access.tenant), _actor: str = Depends(access.read)):
    return dlp.state(tenant)


@app.get("/api/dlp/reasons")
def api_dlp_reasons(period: str = "24h", tenant: str = Depends(access.tenant),
                    _actor: str = Depends(access.read)):
    try:
        return dlp.reason_summary(tenant, period)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/dlp/flow")
def api_dlp_flow(days: int = Query(7, ge=1, le=90), direction: str = "", origin_type: str = "",
                 origin: str = "", dest_type: str = "", dest: str = "", person: str = "",
                 department: str = "", agent_incident: str = Query("", max_length=64),
                 limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0, le=10**7),
                 tenant: str = Depends(access.tenant), _actor: str = Depends(access.read)):
    return dlp_flow.search(tenant, days, direction, origin_type, origin, dest_type, dest,
                           person, limit, department, offset, agent_incident)


@app.get("/api/dlp/report")  # CAKRA-80: the report page in one request
def api_dlp_report(days: int = Query(7, ge=1, le=90), person: str = "", host: str = "",
                   tenant: str = Depends(access.tenant), _actor: str = Depends(access.read)):
    return dlp_flow.report(tenant, days, person, host)


@app.get("/api/dlp/flow/{event_id}/timeline")
def api_dlp_flow_timeline(event_id: int, tenant: str = Depends(access.tenant),
                          _actor: str = Depends(access.read)):
    out = dlp_flow.timeline(event_id, tenant)
    if not out:
        raise HTTPException(404, "event tidak ditemukan")
    return out


@app.get("/api/dlp/mode")
def api_dlp_mode(_actor: str = Depends(access.read)):
    return {"ok": True, "mode": dlp.mode(), "settings": dlp.settings()}


@app.put("/api/dlp/mode")
def api_dlp_mode_set(body: DlpModeBody, actor: str = Depends(access.ops_platform)):
    try:
        return dlp.set_mode(body.mode, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.put("/api/dlp/tuning")
def api_dlp_tuning(body: DlpTuningBody, actor: str = Depends(access.ops_platform)):
    return dlp.set_tuning(body.model_dump(exclude_none=True), actor)


class DlpSettingsBody(BaseModel):
    internal_domains: list[str] | str | None = None
    sensitive_labels: list[str] | str | None = None
    ingest_rpm: int | None = None
    ingest_events_pm: int | None = None


@app.put("/api/dlp/settings")
def api_dlp_settings_set(body: DlpSettingsBody,
                         actor: str = Depends(access.admin_platform)):
    try:
        return dlp.set_general_settings(body.model_dump(exclude_none=True), actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


PLAYBOOK_ROLES = access.FLOW
_playbook_write = access.flow
_playbook_read = access.read


def _require_playbooks() -> None:
    if not dlp_playbooks.enabled():
        raise HTTPException(403, "playbook dimatikan oleh feature flag")


def _playbook_test_text(body: PlaybookTestBody) -> str:
    if len(body.text) > dlp_playbooks.MAX_TEST_TEXT:
        raise HTTPException(413, "teks uji maksimal %d karakter" % dlp_playbooks.MAX_TEST_TEXT)
    return body.text


@app.post("/api/dlp/playbooks/test-all")
def api_playbook_test_all(body: PlaybookTestBody, tenant: str = Depends(access.tenant),
                          _actor: str = Depends(_playbook_read)):
    _require_playbooks()
    return dlp_playbooks.test_all_active(
        _playbook_test_text(body), body.filename, body.path, body.sha256, body.size,
        tenant)


async def _stream_fingerprint(request: Request, name: str) -> dict:
    """CAKRA-84 (N8): the body is the raw file (no multipart, so no plaintext temp
    file in /tmp); it is hashed while it streams in and never stored."""
    ctype = request.headers.get("content-type", "").lower()
    if ctype.startswith("multipart/"):
        raise HTTPException(415, "kirim isi file langsung (bukan multipart), nama file di ?name=")
    size = request.headers.get("content-length", "")
    if size.isdigit() and int(size) > dlp_playbooks.MAX_FINGERPRINT:
        raise HTTPException(413, "file contoh maksimal 64 MB")
    try:
        fp = dlp_playbooks.StreamFingerprint(name)
        async for chunk in request.stream():
            fp.feed(chunk)
        return fp.finish()
    except dlp_playbooks.RuleError as exc:
        raise HTTPException(413 if "maksimal" in str(exc) else 400, str(exc))


@app.post("/api/dlp/playbooks/fingerprint")
async def api_playbook_fingerprint(request: Request, name: str = Query("", max_length=300),
                                   _actor: str = Depends(_playbook_write)):
    _require_playbooks()
    return await _stream_fingerprint(request, name)


@app.get("/api/dlp/protected-docs")  # CAKRA-80: Pengaturan > Kebijakan
def api_protected_docs(tenant: str = Depends(access.tenant), _actor: str = Depends(_playbook_read)):
    _require_playbooks()
    return {"ok": True, "docs": dlp_playbooks.protected_docs(tenant),
            "max_mb": dlp_playbooks.MAX_FINGERPRINT // _MB}


@app.post("/api/dlp/protected-docs")
async def api_protected_doc_add(request: Request, name: str = Query("", max_length=300),
                                tenant: str = Depends(access.tenant),
                                actor: str = Depends(_playbook_write)):
    _require_playbooks()
    fp = await _stream_fingerprint(request, name)
    if not fp["size"]:
        raise HTTPException(400, "file kosong")
    try:
        return await asyncio.to_thread(dlp_playbooks.add_protected_doc, fp, actor, tenant)
    except dlp_playbooks.RuleError as exc:
        raise HTTPException(409 if "sudah" in str(exc) else 400, str(exc))


@app.delete("/api/dlp/protected-docs/{sha256}")
def api_protected_doc_remove(sha256: str, playbook_id: int = Query(..., ge=1),
                             tenant: str = Depends(access.tenant),
                             actor: str = Depends(_playbook_write)):
    _require_playbooks()
    try:
        return dlp_playbooks.remove_protected_doc(sha256, playbook_id, actor, tenant)
    except dlp_playbooks.RuleError as exc:
        raise HTTPException(404, str(exc))


@app.get("/api/dlp/playbooks/agent-key")
def api_playbook_agent_key(_actor: str = Depends(_playbook_read)):
    _require_playbooks()
    try:
        return {"ok": True, "public_key": dlp_playbooks.public_key(),
                "key_sha256": dlp_playbooks.key_fingerprint(), "alg": "RS256"}
    except Exception as exc:
        raise HTTPException(503, "signing key belum siap: %s" % exc)


@app.get("/api/dlp/playbooks/audit")
def api_playbook_audit(limit: int = 200, action: str = "", full: bool = False,
                       _actor: str = Depends(access.flow_platform)):
    _require_playbooks()
    return {"ok": True, "audit": secure_audit.list_log(limit, action),
            "chain": secure_audit.verify_chain(full=full)}


@app.get("/api/dlp/playbooks")
def api_playbooks(tenant: str = Depends(access.tenant), include_archived: bool = True,
                  _actor: str = Depends(_playbook_read)):
    _require_playbooks()
    return {"ok": True, "playbooks": dlp_playbooks.list_playbooks(
        tenant, include_archived)}


@app.post("/api/dlp/playbooks")
def api_playbook_create(body: DlpPlaybookBody, tenant: str = Depends(access.tenant),
                        actor: str = Depends(_playbook_write)):
    _require_playbooks()
    try:
        return dlp_playbooks.create_playbook(
            body.model_dump(), actor, tenant)
    except dlp_playbooks.RuleError as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/dlp/playbooks/{pid}")
def api_playbook_get(pid: int, version: int | None = None,
                     tenant: str | None = Depends(access.tenant_or_all),
                     _actor: str = Depends(_playbook_read)):
    _require_playbooks()
    try:
        return {"ok": True, "playbook": dlp_playbooks.get_playbook(pid, version, tenant)}
    except dlp_playbooks.RuleError as exc:
        raise HTTPException(404, str(exc))


@app.put("/api/dlp/playbooks/{pid}")
def api_playbook_update(pid: int, body: DlpPlaybookBody, tenant: str = Depends(access.tenant),
                        actor: str = Depends(_playbook_write)):
    _require_playbooks()
    try:
        return dlp_playbooks.update_playbook(
            pid, body.model_dump(), actor, tenant)
    except dlp_playbooks.RuleError as exc:
        raise HTTPException(400, str(exc))


@app.post("/api/dlp/playbooks/{pid}/rules")
def api_playbook_add_rule(pid: int, body: PlaybookRuleBody, tenant: str = Depends(access.tenant),
                          actor: str = Depends(_playbook_write)):
    _require_playbooks()
    try:
        return dlp_playbooks.add_rule(
            pid, body.model_dump(), actor, tenant)
    except dlp_playbooks.RuleError as exc:
        raise HTTPException(400, str(exc))


@app.post("/api/dlp/playbooks/{pid}/activate")
def api_playbook_activate(pid: int, body: PlaybookActivateBody, tenant: str = Depends(access.tenant),
                          actor: str = Depends(_playbook_write)):
    _require_playbooks()
    try:
        return dlp_playbooks.activate(
            pid, body.version, actor, body.note, tenant)
    except dlp_playbooks.RuleError as exc:
        raise HTTPException(400, str(exc))


@app.post("/api/dlp/playbooks/{pid}/rollback")
def api_playbook_rollback(pid: int, body: PlaybookRollbackBody, tenant: str = Depends(access.tenant),
                          actor: str = Depends(_playbook_write)):
    _require_playbooks()
    try:
        return dlp_playbooks.rollback(
            pid, body.target_version, actor, tenant)
    except dlp_playbooks.RuleError as exc:
        raise HTTPException(400, str(exc))


@app.post("/api/dlp/playbooks/{pid}/archive")
def api_playbook_archive(pid: int, tenant: str = Depends(access.tenant),
                         actor: str = Depends(_playbook_write)):
    _require_playbooks()
    try:
        return dlp_playbooks.archive(
            pid, actor, tenant)
    except dlp_playbooks.RuleError as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/dlp/playbooks/{pid}/history")
def api_playbook_history(pid: int, tenant: str | None = Depends(access.tenant_or_all),
                         _actor: str = Depends(_playbook_read)):
    _require_playbooks()
    try:
        return {"ok": True, "versions": dlp_playbooks.history(pid, tenant)}
    except dlp_playbooks.RuleError as exc:
        raise HTTPException(404, str(exc))


@app.get("/api/dlp/playbooks/{pid}/diff")
def api_playbook_diff(pid: int, a: int, b: int,
                      tenant: str | None = Depends(access.tenant_or_all),
                      _actor: str = Depends(_playbook_read)):
    _require_playbooks()
    try:
        return dlp_playbooks.diff_versions(pid, a, b, tenant)
    except dlp_playbooks.RuleError as exc:
        raise HTTPException(400, str(exc))


@app.post("/api/dlp/playbooks/{pid}/test")
def api_playbook_test(pid: int, body: PlaybookTestBody,
                      tenant: str | None = Depends(access.tenant_or_all),
                      _actor: str = Depends(_playbook_read)):
    _require_playbooks()
    try:
        return dlp_playbooks.test_playbook(
            pid, _playbook_test_text(body), body.filename, body.path, body.sha256, body.size, body.version,
            tenant)
    except dlp_playbooks.RuleError as exc:
        raise HTTPException(404, str(exc))


REMOTE_READ_ROLES = access.READ
REMOTE_CONTROL_ROLES = ("superadmin", "admin", "supervisor", "investigator")
_remote_read = auth.require_roles(*REMOTE_READ_ROLES)
_remote_control = auth.require_roles(*REMOTE_CONTROL_ROLES)
_remote_admin = auth.require_roles("superadmin", "admin")


def _remote_require() -> None:
    if not remote_assist.enabled():
        raise HTTPException(404, "remote assist dimatikan")


def _actor_role(actor: str) -> str:
    u = auth.get_user_by_username(actor)
    return (u or {}).get("role") or "operator"


def _remote_allowed(actor: str, session: dict | None, roles: tuple, every: tuple) -> bool:
    """roles: may use the feature at all; every: not limited to their own sessions."""
    user = auth.get_user_by_username(actor) if auth.AUTH_ENABLED else {"role": "superadmin"}
    if not session or not user or user["role"] not in roles:
        return False
    if user["role"] != "superadmin" and session.get("tenant_id") != user["tenant_id"]:
        return False
    return user["role"] in every or session.get("actor") == actor


def _remote_can_view(actor: str, session: dict | None) -> bool:
    return _remote_allowed(actor, session, REMOTE_READ_ROLES, (*access.ADMIN, "auditor"))


def _remote_can_control(actor: str, session: dict | None) -> bool:
    return _remote_allowed(actor, session, REMOTE_CONTROL_ROLES, access.ADMIN)


class RemoteConsentModeBody(BaseModel):
    role: str
    mode: str


@app.get("/api/dlp/remote/consent-modes")
async def api_remote_consent_modes(tenant: str = Depends(access.tenant),
                                   actor: str = Depends(_remote_read)):
    """CAKRA-38: ask or direct per operator role."""
    def _run():
        _remote_require()
        out = remote_assist.consent_modes(tenant)
        role = _actor_role(actor)
        # CAKRA-41 (U14): the page shows only what this role may use
        out.update(ok=True, can_edit=(not auth.AUTH_ENABLED or role in access.ADMIN),
                   role=role,
                   can_request=(not auth.AUTH_ENABLED or role in REMOTE_CONTROL_ROLES),
                   can_view_recordings=(not auth.AUTH_ENABLED
                                        or role in remote_recording.allowed_roles()),
                   session_roles=list(REMOTE_CONTROL_ROLES),
                   min_python_agent=remote_assist.PY_AGENT_MIN_TEXT)
        return out
    return await _ra(_run)


@app.put("/api/dlp/remote/consent-modes")
async def api_remote_consent_mode_set(body: RemoteConsentModeBody,
                                      tenant: str = Depends(access.tenant),
                                      actor: str = Depends(_remote_admin)):
    def _run():
        _remote_require()
        try:
            return remote_assist.set_consent_mode(body.role, body.mode, actor, tenant)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
    return await _ra(_run)


@app.get("/api/dlp/remote/state")
async def api_remote_state(tenant: str = Depends(access.tenant), actor: str = Depends(_remote_read)):
    def _run():
        _remote_require()
        st = remote_assist.state(tenant)
        role = _actor_role(actor)
        if role not in ("superadmin", "admin", "auditor"):
            st["sessions"] = remote_assist.list_sessions(actor, role, None, 50)
        return st
    return await _ra(_run)


@app.get("/api/dlp/remote/audit")
async def api_remote_audit(limit: int = 100, full: bool = False,
                           _actor: str = Depends(access.read_platform)):
    def _run():
        _remote_require()
        rows = secure_audit.list_log(limit, prefix="REMOTE_")
        return {"ok": True, "audit": rows, "chain": secure_audit.verify_chain(full=full)}
    return await _ra(_run)


@app.get("/api/dlp/remote/agents")
async def api_remote_agents(tenant: str = Depends(access.tenant), _actor: str = Depends(_remote_read)):
    def _run():
        _remote_require()
        return {"ok": True, "agents": remote_assist.list_agents(tenant),
                "known_hosts": remote_assist.known_hosts(tenant)}
    return await _ra(_run)


@app.post("/api/dlp/remote/agents")
async def api_remote_agent_add(body: RemoteAgentBody, tenant: str = Depends(access.tenant),
                               actor: str = Depends(_remote_admin)):
    def _run():
        _remote_require()
        try:
            return remote_assist.provision_agent(
                body.agent_id, body.host, actor, tenant)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
    return await _ra(_run)


@app.delete("/api/dlp/remote/agents/{agent_id}",
            dependencies=[access.own_row("remote_agent", "agent_id")])
async def api_remote_agent_revoke(agent_id: str, actor: str = Depends(_remote_admin)):
    def _run():
        _remote_require()
        return remote_assist.revoke_agent(agent_id, actor)
    return await _ra(_run)


@app.get("/api/dlp/remote/pending")
async def api_remote_pending(x_remote_token: str = Header(default="", alias="x-remote-token")):
    def _run():
        _remote_require()
        tok = remote_assist.verify_agent_token(x_remote_token)
        if not tok:
            raise HTTPException(401, "remote token tidak valid")
        return {"ok": True, "sessions": remote_assist.pending_for_agent(tok["agent_id"])}
    return await _ra(_run)


@app.get("/api/dlp/remote/sessions")
async def api_remote_sessions(tenant: str = Depends(access.tenant), actor: str = Depends(_remote_read)):
    def _run():
        _remote_require()
        role = _actor_role(actor)
        return {"ok": True, "sessions": remote_assist.list_sessions(
            actor, role, tenant, 100)}
    return await _ra(_run)


@app.post("/api/dlp/remote/sessions")
async def api_remote_session_create(body: RemoteSessionBody, tenant: str = Depends(access.tenant),
                                    who: dict = Depends(access.current),
                                    actor: str = Depends(_remote_control)):
    def _run():
        _remote_require()
        if not access.owns(who, "remote_agent", body.agent_id):
            raise HTTPException(400, "agent belum diprovisikan atau sudah dicabut")
        try:
            return remote_assist.create_session(
                actor, body.agent_id, body.purpose,
                tenant, body.notice_version,
                role=(who or {}).get("role") or _actor_role(actor))
        except PermissionError as exc:
            raise HTTPException(403, str(exc))
        except ValueError as exc:
            raise HTTPException(400, str(exc))
    return await _ra(_run)


@app.get("/api/dlp/remote/sessions/{sid}")
async def api_remote_session(sid: str, actor: str = Depends(_remote_read)):
    def _run():
        _remote_require()
        try:
            view = remote_assist.session_view(sid)
        except ValueError as exc:
            raise HTTPException(404, str(exc))
        if not _remote_can_view(actor, view["session"]):
            raise HTTPException(403, "Akses ditolak")
        return view
    return await _ra(_run)


@app.post("/api/dlp/remote/sessions/{sid}/consent")
async def api_remote_consent(sid: str, body: RemoteConsentBody, request: Request,
                             x_remote_token: str = Header(default="", alias="x-remote-token")):
    def _run():
        _remote_require()
        tok = remote_assist.verify_agent_token(x_remote_token)
        if not tok:
            raise HTTPException(401, "remote token tidak valid")
        session = remote_assist.get_session(sid)
        if not session or session.get("agent_id") != tok["agent_id"]:
            raise HTTPException(404, "sesi bukan milik agent ini")
        old = remote_assist.outdated_agent(request.headers.get("user-agent") or "")
        if old and body.decision.lower() != "deny":
            remote_assist.refuse_outdated(sid, tok["agent_id"], old)
            raise HTTPException(403, remote_assist.OUTDATED_ERROR % old)
        try:
            # CAKRA-40 N4: the name comes from the agent and goes to the audit chain
            who = "".join(ch for ch in str(body.user or "") if ch.isprintable()).strip()[:64]
            return remote_assist.consent(sid, body.decision, who or "endpoint-user",
                                         body.mode, body.indicator is True)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
    return await _ra(_run)


@app.post("/api/dlp/remote/sessions/{sid}/command")
async def api_remote_command(sid: str, body: RemoteCommandBody, request: Request,
                             actor: str = Depends(_remote_control)):
    if str(body.cmd or "").strip().lower() == "frame":
        _skip_sensitive_audit(request)  # live view: 1-2.5 req/s, not audited (L8)

    def _run():
        _remote_require()
        session = remote_assist.get_session(sid)
        if not _remote_can_control(actor, session):
            raise HTTPException(403, "Akses ditolak")
        try:
            return remote_assist.command(sid, body.cmd, actor,
                                         {"text": body.text, "quality": body.quality})
        except ValueError as exc:
            raise HTTPException(400, str(exc))
    return await _ra(_run)


@app.post("/api/dlp/remote/sessions/{sid}/terminate")
async def api_remote_terminate(sid: str, actor: str = Depends(_remote_control)):
    def _run():
        _remote_require()
        session = remote_assist.get_session(sid)
        if not _remote_can_control(actor, session):
            raise HTTPException(403, "Akses ditolak")
        try:
            return remote_assist.terminate(sid, actor)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
    return await _ra(_run)


@app.get("/api/dlp/remote/sessions/{sid}/artifacts/{event_id}")
async def api_remote_artifact(sid: str, event_id: int, download: bool = False,
                              actor: str = Depends(_remote_read)):
    def _run():
        _remote_require()
        session = remote_assist.get_session(sid)
        if not _remote_can_view(actor, session):
            raise HTTPException(403, "Akses ditolak")
        try:
            data, mime = remote_assist.artifact(sid, event_id)
        except ValueError as exc:
            raise HTTPException(404, str(exc))
        headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
        if download:
            ext = {"image/png": "png", "image/jpeg": "jpg"}.get(mime, "json")
            headers["Content-Disposition"] = 'attachment; filename="%s"' % _rec_filename(
                session, "snapshot", float(time.time()), ext, str(event_id))
        # CAKRA-30: every view and download of a session file is in the audit chain
        remote_recording.audit_access(
            actor, "REMOTE_ARTIFACT_DOWNLOADED" if download else "REMOTE_ARTIFACT_VIEWED",
            {"session_id": sid, "event_id": int(event_id), "mime": mime},
            dedupe="" if download else "%s:%d" % (sid, int(event_id)))
        return Response(content=data, media_type=mime, headers=headers)
    return await _ra(_run)


# ── CAKRA-30: recordings of Live Desktop ──────────────────────────────────
def _rec_user(actor: str) -> dict | None:
    if not auth.AUTH_ENABLED:
        return {"role": "superadmin", "tenant_id": "default"}
    return auth.get_user_by_username(actor)


def _rec_require(actor: str) -> dict:
    """Role from REMOTE_RECORDING_ROLES (default superadmin + investigator)."""
    _remote_require()
    user = _rec_user(actor)
    if not user or user["role"] not in remote_recording.allowed_roles():
        raise HTTPException(403, "Akses ditolak: rekaman hanya untuk peran %s"
                            % ", ".join(remote_recording.allowed_roles()))
    return user


def _rec_get(actor: str, rid: str) -> tuple[dict, dict]:
    """(recording, session) after the role and tenant check; 404 for a
    recording of another tenant, so ids cannot be probed."""
    user = _rec_require(actor)
    rec = remote_recording.get(rid)
    session = remote_assist.get_session(rec["session_id"]) if rec else None
    if not rec or not session or (user["role"] != "superadmin"
                                  and session.get("tenant_id") != user.get("tenant_id")):
        raise HTTPException(404, "rekaman tidak ditemukan")
    if rec.get("purged_at"):
        raise HTTPException(410, "rekaman sudah dihapus (retensi)")
    return rec, session


def _rec_filename(session: dict, kind: str, ts: float, ext: str, tail: str = "") -> str:
    host = re.sub(r"[^A-Za-z0-9._-]", "_", str(session.get("host") or session.get("agent_id")
                                                  or "pc"))[:40]
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(ts))
    return "%s_%s_%s%s.%s" % (kind, host, stamp, ("_" + tail[:12]) if tail else "", ext)


def _rec_audit_detail(rec: dict, session: dict) -> dict:
    return {"session_id": rec["session_id"], "recording_id": rec["id"],
            "host": session.get("host") or "", "operator": session.get("actor") or "",
            "consent_mode": session.get("consent_mode") or "ask"}


@app.get("/api/dlp/remote/recordings")
async def api_remote_recordings(limit: int = 100, tenant: str | None = Depends(access.tenant_or_all),
                                actor: str = Depends(_remote_read)):
    def _run():
        _rec_require(actor)
        return {"ok": True, "sessions": remote_recording.listing(tenant, limit),
                "storage": remote_recording.storage(),
                "roles": list(remote_recording.allowed_roles()),
                "retention_days": remote_assist.artifact_retention_days()}
    return await _ra(_run)


_RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$")


@app.get("/api/dlp/remote/recordings/{rid}/media")
async def api_remote_recording_media(rid: str, request: Request, download: bool = False,
                                     actor: str = Depends(_remote_read)):
    """The video with HTTP range support (decrypted chunk by chunk)."""
    rec, session = await _ra(_rec_get, actor, rid)
    if rec["status"] != "ready" or not rec.get("media_file"):
        raise HTTPException(409, "rekaman ini tidak berupa video; pakai frame atau unduh zip")
    total = int(rec["media_bytes"] or 0)
    start, end, status = 0, total - 1, 200
    m = _RANGE_RE.match(request.headers.get("range") or "")
    if m and not download and (m.group(1) or m.group(2)):
        if m.group(1):
            start = int(m.group(1))
            end = min(total - 1, int(m.group(2))) if m.group(2) else total - 1
        else:
            start = max(0, total - int(m.group(2)))
        if start > end or start >= total:
            raise HTTPException(416, "range tidak valid",
                                headers={"Content-Range": "bytes */%d" % total})
        status = 206
    mime = "video/mp4" if rec.get("format") == "mp4" else "video/webm"
    headers = {"Accept-Ranges": "bytes", "Content-Length": str(end - start + 1),
               "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
    if status == 206:
        headers["Content-Range"] = "bytes %d-%d/%d" % (start, end, total)
    detail = _rec_audit_detail(rec, session)
    if download:
        headers["Content-Disposition"] = 'attachment; filename="%s"' % _rec_filename(
            session, "rekaman", float(rec["started_at"]), rec.get("format") or "mp4")
        await _ra(remote_recording.audit_access, actor, "REMOTE_RECORDING_DOWNLOADED", detail)
    elif start == 0:  # a player starts at 0; later ranges are the same viewing
        await _ra(remote_recording.audit_access, actor, "REMOTE_RECORDING_VIEWED", detail,
                  rid)
    return StreamingResponse(remote_recording.media_ranges(rec, start, end),
                             status_code=status, media_type=mime, headers=headers)


@app.get("/api/dlp/remote/recordings/{rid}/frames")
async def api_remote_recording_frames(rid: str, actor: str = Depends(_remote_read)):
    """Frame list for the in-browser player (recordings without video)."""
    def _run():
        rec, session = _rec_get(actor, rid)
        idx = remote_recording.frame_index(rec)
        remote_recording.audit_access(actor, "REMOTE_RECORDING_VIEWED",
                                      _rec_audit_detail(rec, session), rid)
        return {"ok": True, "recording": remote_recording.public(rec),
                "frames": [round(t[0], 3) for t in idx]}
    return await _ra(_run)


@app.get("/api/dlp/remote/recordings/{rid}/frames/{index}")
async def api_remote_recording_frame(rid: str, index: int, actor: str = Depends(_remote_read)):
    def _run():
        rec, _session = _rec_get(actor, rid)
        try:
            data, mime = remote_recording.frame_at(rec, int(index))
        except ValueError as exc:
            raise HTTPException(404, str(exc))
        return Response(content=data, media_type=mime,
                        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})
    return await _ra(_run)


@app.get("/api/dlp/remote/recordings/{rid}/download")
async def api_remote_recording_download(rid: str, request: Request,
                                        actor: str = Depends(_remote_read)):
    """The video, or a zip of the frames with player.html when there is none."""
    rec, session = await _ra(_rec_get, actor, rid)
    if rec["status"] != "ready":
        raise HTTPException(409, "rekaman belum selesai dibuat")
    if rec.get("media_file"):
        return await api_remote_recording_media(rid, request, True, actor)
    await _ra(remote_recording.audit_access, actor, "REMOTE_RECORDING_DOWNLOADED",
              {**_rec_audit_detail(rec, session), "format": "zip"})
    meta = {"pc": session.get("host") or session.get("agent_id"),
            "operator": session.get("actor"), "pengguna": session.get("consent_by"),
            "mode": session.get("consent_mode"), "alasan": session.get("purpose"),
            "mulai": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(rec["started_at"])),
            "sesi": rec["session_id"], "rekaman": rec["id"], "host": session.get("host"),
            "started": time.strftime("%Y-%m-%d %H:%M", time.localtime(rec["started_at"]))}
    name = _rec_filename(session, "rekaman", float(rec["started_at"]), "zip")
    return StreamingResponse(remote_recording.iter_zip(rec, meta), media_type="application/zip",
                             headers={"Content-Disposition": 'attachment; filename="%s"' % name,
                                      "Cache-Control": "no-store"})


@app.post("/api/dlp/remote/sessions/{sid}/live/stop")
async def api_remote_live_stop(sid: str, actor: str = Depends(_remote_control)):
    """The operator closed Live Desktop: this live stretch becomes a recording."""
    def _run():
        _remote_require()
        session = remote_assist.get_session(sid)
        if not _remote_can_control(actor, session):
            raise HTTPException(403, "Akses ditolak")
        return {"ok": True, "recorded": remote_recording.finish(sid, "live_stopped")}
    return await _ra(_run)


WS_AGENT_IDLE_S = 120  # agent pings every ~25-30 s; silence this long = dead peer
WS_DASH_AUTH_TIMEOUT_S = 10.0  # C3: first-message auth window
WS_PARSE_OFFLOAD_BYTES = 64 * 1024  # W28: bigger agent messages parse in the RA pool
_ws_log = obs.get_logger("remote_ws")


def _ws_ip(ws: WebSocket) -> str:
    return ws.client.host if ws.client else ""


def _ws_bearer(ws: WebSocket) -> str:
    """C2: agent token from `Authorization: Bearer <token>`."""
    h = ws.headers.get("authorization") or ""
    if h[:7].lower() == "bearer ":
        return h[7:].strip()
    return ""


async def _ws_reject(ws: WebSocket, code: int, err: str, reason: str,
                     accepted: bool = False, close_reason: str | None = None) -> None:
    """Accept, tell the peer WHY, then close with an application code so the
    client can distinguish bad credentials (4401) from disabled feature (4403)
    instead of seeing an opaque pre-accept HTTP 403."""
    try:
        if not accepted:
            await ws.accept()
        await ws.send_json({"type": "error", "code": err, "error": reason})
        await ws.close(code=code, reason=(close_reason or reason)[:120])
    except Exception as exc:  # peer already gone
        obs.log(_ws_log, "ws_reject_send_failed", level="debug", code=code,
                error="%s: %s" % (type(exc).__name__, str(exc)[:200]))


def _ra_bg(fn, *args) -> None:
    """Fire-and-forget blocking call on the RA pool (status pushes from
    cleanup paths that must not await, e.g. while being cancelled)."""
    def run():
        try:
            fn(*args)
        except Exception as exc:
            obs.log(_ws_log, "ws_background_error", level="warning",
                    fn=getattr(fn, "__name__", "?"),
                    error="%s: %s" % (type(exc).__name__, str(exc)[:200]))
    try:
        _ra_pool().submit(run)
    except RuntimeError:  # pool shut down
        pass


async def _ws_pump(ws: WebSocket, conn, receiver, info: dict | None = None,
                   alive=None) -> None:
    """Run sender+receiver until the first finishes, then cancel and reap the
    other (no leaked sender blocked on queue.get).  Close details land in
    `info` (code/reason/by/error) for the lifecycle log.  `alive` is a blocking
    check of the credential: once False the socket closes with 4401 (T3)."""
    info = info if info is not None else {}

    async def sender():
        while True:
            msg = await conn.queue.get()
            if msg is None:  # replaced by a newer connection
                info.update(code=4000, reason="replaced", by="server")
                await ws.close(code=4000, reason="replaced by newer connection")
                return
            if msg == remote_assist.CLOSE_OVERFLOW:  # W27: peer too slow for control msgs
                info.update(code=1013, reason="slow_consumer", by="server")
                await ws.close(code=1013, reason="slow consumer")
                return
            try:
                if isinstance(msg, str):  # pre-serialized (W28)
                    await ws.send_text(msg)
                    n = len(msg)
                else:
                    await ws.send_json(msg)
                    n = 0
            except Exception as exc:
                info.setdefault("send_error", "%s: %s" % (type(exc).__name__, str(exc)[:200]))
                raise
            conn.stats["msgs_out"] += 1
            conn.stats["bytes_out"] += n

    async def watcher():
        await web_session.wait_revoked(alive, conn.kicked)
        info.update(code=4401, reason="revoked", by="server")
        # a stuck peer must not keep the socket: returning ends it anyway
        await asyncio.wait_for(_ws_reject(ws, 4401, "invalid_token", "Token dicabut atau kedaluwarsa",
                                          accepted=True, close_reason="invalid_token"), 5)

    tasks = [asyncio.ensure_future(sender()), asyncio.ensure_future(receiver())]
    if alive is not None:
        tasks.append(asyncio.ensure_future(watcher()))
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            if not t.done():
                t.cancel()
        res = await asyncio.gather(*tasks, return_exceptions=True)
        for r in res:
            if isinstance(r, WebSocketDisconnect):
                if info.get("code") is None:
                    info.update(code=r.code, reason=str(r.reason or "")[:120], by="peer")
            elif isinstance(r, Exception) and not info.get("error"):
                info["error"] = "%s: %s" % (type(r).__name__, str(r)[:200])


async def _ra_audit(action: str, detail: str) -> None:
    """Best-effort Remote Assist audit off the event loop; never raises."""
    try:
        await _ra(events.audit, "remote-assist", action, detail[:500])
    except Exception as exc:
        obs.log(_ws_log, "ws_audit_failed", level="warning", action=action,
                error="%s: %s" % (type(exc).__name__, str(exc)[:200]))


def _agent_status_reason(info: dict) -> str:
    code = info.get("code")
    if code == 4000:
        return "replaced"
    if code == 4408:
        return "idle_timeout"
    if code == 1013:
        return "slow_consumer"
    if code == 4401:
        return "revoked"
    if info.get("error") or info.get("send_error"):
        return "error"
    return "disconnected"


@app.websocket("/ws/dlp/remote/agent")
async def ws_remote_agent(ws: WebSocket):
    ip = _ws_ip(ws)
    if not remote_assist.enabled():
        await _ws_reject(ws, 4403, "remote_disabled", "Remote assist dinonaktifkan")
        return
    raw_token, auth_via = _ws_bearer(ws), "header"
    if not raw_token:  # legacy agents: ?token= (C2)
        raw_token, auth_via = ws.scope.get(web_session.QUERY_TOKEN, ""), "query"
    tok = await _ra(remote_assist.verify_agent_token, raw_token) if raw_token else None
    if not tok:
        obs.log(_ws_log, "ws_agent_rejected", level="warning", ip=ip, code=4401,
                reason="invalid_token", auth=auth_via if raw_token else "none")
        await _ws_reject(ws, 4401, "invalid_token", "Token agent tidak valid atau dicabut")
        return
    agent_id = tok["agent_id"]
    reported = remote_assist.clean_host(ws.headers.get("x-cakra-host") or "")
    host = reported or str(tok.get("host") or "")
    outdated = remote_assist.outdated_agent(ws.headers.get("user-agent") or "")
    version = remote_assist.agent_version(ws.headers.get("user-agent") or "")
    screen = remote_assist.clean_screen(ws.headers.get("x-cakra-remote-screen") or "")
    try:
        conn = remote_assist.hub().register_agent(agent_id, ws, asyncio.get_running_loop(),
                                                  ip=ip, host=host, outdated=outdated,
                                                  version=version, screen=screen)
    except remote_assist.DuplicateAgent as dup:
        # Contract with the Windows agent: 4409 + "duplicate_agent" means
        # another instance holds this token -> back off for a long time.
        obs.log(_ws_log, "ws_agent_rejected", level="warning", agent_id=agent_id, host=host,
                ip=ip, code=4409, reason="duplicate_agent", existing_ip=dup.existing_ip)
        await _ws_reject(ws, 4409, "duplicate_agent",
                         "duplicate_agent: another agent instance is using this token")
        _ra_bg(remote_assist.publish_agent_status, agent_id, "duplicate_rejected")
        await _ra_audit("REMOTE_AGENT_DUPLICATE_REJECTED",
                        "agent_id=%s host=%s new_ip=%s existing_ip=%s replacements=%d/%ds"
                        % (agent_id, host, ip, dup.existing_ip, dup.count,
                           int(remote_assist.REPLACE_WINDOW)))
        return
    info: dict = {"code": None, "reason": "", "by": ""}
    try:
        if conn.replaced:
            await _ra_audit("REMOTE_AGENT_REPLACED",
                            "agent_id=%s host=%s old_ip=%s new_ip=%s"
                            % (agent_id, host, ",".join(conn.replaced), ip))
        await ws.accept()
        obs.log(_ws_log, "ws_agent_open", agent_id=agent_id, host=host, ip=ip, auth=auth_via,
                replaced=",".join(conn.replaced))
        if reported:
            _ra_bg(remote_assist.set_reported_host, agent_id, reported)
        _ra_bg(remote_assist.publish_agent_status, agent_id,
               "reconnected" if conn.replaced else "connected")
        pending = await _ra(remote_assist.pending_for_agent, agent_id)
        if outdated:  # CAKRA-36: stays connected so the panel can show it, gets no sessions
            for p in pending:
                await _ra(remote_assist.refuse_outdated, p["id"], agent_id, outdated)
            pending = []
        await ws.send_json({"type": "hello", "agent_id": agent_id, "pending": pending})
        if not outdated:
            for m in await _ra(remote_assist.take_queued, agent_id):  # C5: after hello
                conn.put(m)

        async def receiver():
            while True:
                try:
                    raw = await asyncio.wait_for(ws.receive_text(), WS_AGENT_IDLE_S)
                except asyncio.TimeoutError:
                    info.update(code=4408, reason="idle_timeout", by="server")
                    obs.log(_ws_log, "ws_idle_timeout", level="warning", agent_id=agent_id,
                            ip=ip, idle_s=WS_AGENT_IDLE_S)
                    await ws.close(code=4408, reason="idle timeout")
                    return
                conn.stats["msgs_in"] += 1
                conn.stats["bytes_in"] += len(raw)
                if remote_assist.last_seen_due(agent_id):  # W24, throttled
                    await _ra(remote_assist.touch_agent, agent_id)
                if len(raw) > WS_PARSE_OFFLOAD_BYTES:
                    # W28: big results (snapshots/frames) are never pings;
                    # parse and handle them in one RA-pool hop.
                    try:
                        sid = await _ra(_agent_handle_raw, agent_id, raw, outdated)
                    except _AgentMsgError as exc:
                        await ws.send_json({"type": "error", "session_id": exc.sid,
                                            "error": str(exc)[:300]})
                        continue
                    if sid is not None:
                        await ws.send_json({"type": "ack", "session_id": sid, "ok": True})
                    continue
                try:
                    msg = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(msg, dict):
                    continue
                typ = str(msg.get("type") or "")
                if typ == "ping":
                    await ws.send_json({"type": "pong"})
                    continue
                if typ not in ("consent", "result", "end"):
                    continue
                sid = str(msg.get("session_id") or "")
                try:
                    await _ra(_agent_handle, agent_id, typ, sid, msg, outdated)
                    await ws.send_json({"type": "ack", "session_id": sid, "ok": True})
                except _AgentMsgError as exc:
                    await ws.send_json({"type": "error", "session_id": sid,
                                        "error": str(exc)[:300]})

        await _ws_pump(ws, conn, receiver, info,
                       lambda: remote_assist.agent_token_active(agent_id, raw_token))
    except WebSocketDisconnect as exc:
        if info.get("code") is None:
            info.update(code=exc.code, reason=str(exc.reason or "")[:120], by="peer")
    except asyncio.CancelledError:  # server shutdown / client task torn down
        if info.get("code") is None:
            info.update(reason="cancelled", by="server")
        raise
    except Exception as exc:
        info["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:200])
    finally:
        remote_assist.hub().unregister_agent(agent_id, conn)
        obs.log(_ws_log, "ws_agent_close",
                level="info" if not (info.get("error") or info.get("send_error")) else "warning",
                agent_id=agent_id, host=host, ip=ip,
                duration_s=round(time.time() - conn.opened, 1), **info, **conn.stats)
        _ra_bg(remote_assist.publish_agent_status, agent_id, _agent_status_reason(info))


class _AgentMsgError(Exception):
    def __init__(self, msg: str, sid: str = ""):
        super().__init__(msg)
        self.sid = sid


def _agent_handle_raw(agent_id: str, raw: str, outdated: str = "") -> str | None:
    """Parse + handle one large agent message in the RA pool (W28).
    Returns the session id to ack, or None when the message is ignored."""
    try:
        msg = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(msg, dict):
        return None
    typ = str(msg.get("type") or "")
    if typ not in ("consent", "result"):
        return None
    sid = str(msg.get("session_id") or "")
    try:
        _agent_handle(agent_id, typ, sid, msg, outdated)
    except _AgentMsgError as exc:
        raise _AgentMsgError(str(exc), sid)
    return sid


def _agent_handle(agent_id: str, typ: str, sid: str, msg: dict, outdated: str = "") -> None:
    """Blocking DB/crypto work for one agent message (runs in a thread)."""
    session = remote_assist.get_session(sid)
    if not session or session.get("agent_id") != agent_id:
        raise _AgentMsgError("session tidak valid")
    decision = str(msg.get("decision") or "")
    if outdated and (typ == "result" or (typ == "consent" and decision.lower() != "deny")):
        if typ == "consent":  # CAKRA-36
            remote_assist.refuse_outdated(sid, agent_id, outdated)
        raise _AgentMsgError(remote_assist.OUTDATED_ERROR % outdated)
    try:
        if typ == "consent":
            remote_assist.consent(sid, decision, str(msg.get("user") or "endpoint-user"),
                                  str(msg.get("mode") or ""), msg.get("indicator") is True,
                                  msg.get("recording_notice") is True)
        elif typ == "end":
            remote_assist.end_by_endpoint(sid, str(msg.get("user") or ""),
                                          str(msg.get("reason") or ""))
        else:
            remote_assist.agent_result(
                sid, str(msg.get("cmd_id") or ""), str(msg.get("cmd") or ""),
                data_b64=str(msg.get("data_b64") or ""),
                data=msg.get("data"), error=str(msg.get("error") or ""))
    except Exception as exc:
        raise _AgentMsgError(str(exc))


async def _ws_first_message_auth(ws: WebSocket) -> str:
    """C3: socket already accepted; wait for {"type":"auth"}. The token is in the
    session cookie, or in the message (pages before CAKRA-13, API clients).
    Returns the token."""
    try:
        raw = await asyncio.wait_for(ws.receive_text(), WS_DASH_AUTH_TIMEOUT_S)
    except asyncio.TimeoutError:
        return ""
    try:
        m = json.loads(raw)
    except ValueError:
        return ""
    if not isinstance(m, dict) or m.get("type") != "auth":
        return ""
    return str(m.get("token") or "").strip() or web_session.ws_token(ws)


@app.websocket("/ws/dlp/remote/{sid}")
async def ws_remote_dashboard(ws: WebSocket, sid: str):
    ip = _ws_ip(ws)
    if not remote_assist.enabled():
        await _ws_reject(ws, 4403, "remote_disabled", "Remote assist dinonaktifkan")
        return
    await ws.accept()
    try:
        token = await _ws_first_message_auth(ws)
    except WebSocketDisconnect as exc:
        obs.log(_ws_log, "ws_dash_close", session_id=sid, ip=ip, code=exc.code,
                reason="closed_before_auth", by="peer")
        return
    actor = await _ra(auth.get_token_actor, token)
    session_ref = await _ra(auth.session_ref, token) if actor else ""
    if not actor:
        obs.log(_ws_log, "ws_dash_rejected", level="warning", session_id=sid, ip=ip,
                code=4401, reason="invalid_token")
        await _ws_reject(ws, 4401, "invalid_token", "Token tidak valid atau kedaluwarsa",
                         accepted=True, close_reason="invalid_token")
        return
    session = await _ra(remote_assist.get_session, sid)
    if not await _ra(_remote_can_view, actor, session):
        obs.log(_ws_log, "ws_dash_rejected", level="warning", session_id=sid, ip=ip,
                actor=actor, code=4403, reason="forbidden")
        await _ws_reject(ws, 4403, "forbidden", "Akses ke sesi ditolak", accepted=True)
        return
    conn = remote_assist.hub().register_dashboard(sid, ws, asyncio.get_running_loop())
    conn.ip = ip
    obs.log(_ws_log, "ws_dash_open", session_id=sid, actor=actor, ip=ip)
    info: dict = {"code": None, "reason": "", "by": ""}
    try:
        try:
            await ws.send_json(await _ra(remote_assist.session_view, sid))
        except WebSocketDisconnect:
            raise
        except Exception as exc:
            obs.log(_ws_log, "ws_dash_view_failed", level="warning", session_id=sid,
                    error="%s: %s" % (type(exc).__name__, str(exc)[:200]))

        async def receiver():
            while True:
                raw = await ws.receive_text()
                conn.stats["msgs_in"] += 1
                conn.stats["bytes_in"] += len(raw)

        await _ws_pump(ws, conn, receiver, info, lambda: auth.session_alive(session_ref))
    except WebSocketDisconnect as exc:
        if info.get("code") is None:
            info.update(code=exc.code, reason=str(exc.reason or "")[:120], by="peer")
    except asyncio.CancelledError:  # server shutdown / client task torn down
        if info.get("code") is None:
            info.update(reason="cancelled", by="server")
        raise
    except Exception as exc:
        info["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:200])
    finally:
        remote_assist.hub().unregister_dashboard(sid, conn)
        obs.log(_ws_log, "ws_dash_close",
                level="info" if not (info.get("error") or info.get("send_error")) else "warning",
                session_id=sid, actor=actor, ip=ip,
                duration_s=round(time.time() - conn.opened, 1),
                dropped_frames=conn.queue.dropped_frames, **info, **conn.stats)


@app.get("/api/dlp/tokens")
def api_dlp_tokens(tenant: str = Depends(access.tenant), _actor: str = Depends(access.read)):
    return {"ok": True, "tokens": dlp.list_ingest_tokens(
        tenant)}


@app.post("/api/dlp/tokens")
def api_dlp_token_add(body: DlpTokenBody, tenant: str = Depends(access.tenant),
                      actor: str = Depends(access.ops)):
    try:
        return dlp.create_ingest_token(
            body.channel, body.name, body.note, actor,
            tenant, body.expires_days, host=body.host, unit_id=body.unit_id)
    except ValueError as e:
        raise HTTPException(400, str(e))


class DlpTokenBulkBody(BaseModel):
    hosts: str | list[str] = ""   # one PC per line, or a CSV with the PC name first
    note: str = ""
    expires_days: int = dlp.TOKEN_TTL_DAYS


@app.post("/api/dlp/tokens/bulk")
def api_dlp_token_bulk(body: DlpTokenBulkBody, tenant: str = Depends(access.tenant),
                       actor: str = Depends(access.ops)):
    """CAKRA-53: one endpoint token per PC name in one go."""
    try:
        return dlp.create_ingest_tokens_bulk(body.hosts, body.note, actor, tenant,
                                             body.expires_days)
    except ValueError as e:
        raise HTTPException(400, str(e))


class DlpSharedPolicyBody(BaseModel):
    refuse_shared: bool


@app.get("/api/dlp/tokens/shared-policy")
def api_dlp_token_shared_policy(tenant: str = Depends(access.tenant),
                                _actor: str = Depends(access.read)):
    return {"ok": True, "refuse_shared": dlp_token_bind.refuse_shared(tenant)}


@app.put("/api/dlp/tokens/shared-policy")
def api_dlp_token_shared_policy_set(body: DlpSharedPolicyBody,
                                    tenant: str = Depends(access.tenant),
                                    actor: str = Depends(access.admin)):
    """CAKRA-53: refuse the old endpoint tokens shared by many PCs."""
    return dlp_token_bind.set_refuse_shared(tenant, body.refuse_shared, actor)


@app.get("/api/dlp/departments")
def api_dlp_token_departments(tenant: str = Depends(access.tenant),
                              _actor: str = Depends(access.read)):
    """CAKRA-54: the departments a web token can belong to (the tenant's units)."""
    return {"ok": True, "departments": dlp_token_bind.units(tenant)}


@app.delete("/api/dlp/tokens/{tid}")
def api_dlp_token_delete(tid: int, reason: str = Query("", max_length=200),
                         tenant: str = Depends(access.tenant),
                         actor: str = Depends(access.ops)):
    return dlp.revoke_ingest_token(tid, actor, tenant, reason)


@app.post("/api/dlp/ingest")
def api_dlp_ingest(body: DlpIngestBody, request: Request,
                   ctx: dict = Depends(_dlp_ingest_auth)):
    token_channel = str(ctx.get("channel") or "")
    req_channel = str(body.channel or "").strip().lower()
    if ctx.get("token_id"):
        # Token terscope ke channel-nya; body tidak boleh override.
        if req_channel and req_channel != token_channel:
            raise HTTPException(403, "channel %s tidak sesuai scope token %s"
                                % (req_channel, token_channel))
        channel = token_channel or "email"
    else:
        channel = str(req_channel or body.source or "email")[:32]
        if channel not in dlp.CHANNELS:
            raise HTTPException(400, "channel tidak valid: %s" % channel)
    tenant = ctx.get("tenant") or "default"
    count = len(body.events) if body.events else len(
        [ln for ln in str(body.text or "").splitlines() if ln.strip()])
    if ctx.get("token_id"):
        try:
            dlp.check_ingest_rate(int(ctx["token_id"]), count)
        except dlp.RateLimitError as e:
            raise HTTPException(429, e.detail,
                                headers={"Retry-After": str(e.retry_after)})
    host = request.headers.get("x-cakra-host", "")
    tok = ctx.get("token")  # CAKRA-53: a per-PC token decides the PC
    try:
        if body.events or (body.decision_stats is not None and not str(body.text or "").strip()):
            return dlp.ingest(channel, body.events, actor=ctx["actor"], tenant=tenant,
                              decision_stats=body.decision_stats, host=host, token=tok)
        lines = [ln for ln in str(body.text or "").splitlines() if ln.strip()]
        if not lines:
            raise HTTPException(400, "events atau text wajib diisi")
        return dlp.ingest_lines(channel, lines, actor=ctx["actor"], tenant=tenant,
                                decision_stats=body.decision_stats, host=host, token=tok)
    except dlp_token_bind.HostMismatch as e:
        raise HTTPException(403, str(e))


@app.post("/api/dlp/poll")
def api_dlp_poll(actor: str = Depends(access.ops_platform)):
    return dlp.poll_spool(actor=actor)


@app.get("/api/dlp/connectors")
def api_dlp_connectors(tenant: str = Depends(access.tenant), _actor: str = Depends(access.read)):
    return {"ok": True, "connectors": dlp_connectors.list_connectors(
        tenant)}


@app.post("/api/dlp/connectors")
def api_dlp_connector_add(body: DlpConnectorBody, tenant: str = Depends(access.tenant),
                          actor: str = Depends(access.ops)):
    try:
        return dlp_connectors.add_connector(
            body.name, body.kind, body.config, actor,
            tenant)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/dlp/connectors/{cid}")
def api_dlp_connector_delete(cid: int, tenant: str = Depends(access.tenant),
                             actor: str = Depends(access.ops)):
    return dlp_connectors.delete_connector(
        cid, actor, tenant)


@app.post("/api/dlp/connectors/{cid}/test")
def api_dlp_connector_test(cid: int, tenant: str = Depends(access.tenant),
                           _actor: str = Depends(access.ops)):
    try:
        return dlp_connectors.test_connector(
            cid, tenant)
    except (ValueError, dlp_connectors.ConnectorError) as e:
        raise HTTPException(400, str(e))


@app.post("/api/dlp/connectors/{cid}/poll")
def api_dlp_connector_poll(cid: int, tenant: str = Depends(access.tenant),
                           _actor: str = Depends(access.ops)):
    try:
        return dlp_connectors.poll_connector(
            cid, tenant)
    except (ValueError, dlp_connectors.ConnectorError) as e:
        raise HTTPException(400, str(e))


@app.post("/api/dlp/connectors/{cid}/webhook")
async def api_dlp_connector_webhook(cid: int, request: Request,
                                    x_cakra_signature: str = Header(default=""),
                                    x_cakra_timestamp: str = Header(default="")):
    raw = bytearray()
    async for chunk in request.stream():  # content-length may be absent or wrong
        raw += chunk
        if len(raw) > dlp_connectors.WEBHOOK_MAX_BODY:
            raise HTTPException(413, "body webhook lebih dari %d byte"
                                % dlp_connectors.WEBHOOK_MAX_BODY)
    try:
        return await asyncio.to_thread(
            dlp_connectors.webhook_ingest, cid, bytes(raw), x_cakra_signature,
            None, x_cakra_timestamp)
    except dlp_connectors.WebhookRefused as e:
        raise HTTPException(401, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/dlp/suppressions")
def api_dlp_suppression_add(body: DlpSuppressionBody, tenant: str = Depends(access.tenant),
                            actor: str = Depends(access.ops)):
    try:
        return dlp.add_suppression(
            body.kind, body.value, body.policy, body.note, actor,
            tenant)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/dlp/suppressions")
def api_dlp_suppressions(tenant: str = Depends(access.tenant),
                         _actor: str = Depends(access.read)):
    return {"ok": True, "suppressions": dlp.list_suppressions(
        tenant)}


@app.delete("/api/dlp/suppressions/{sid}")
def api_dlp_suppression_delete(sid: int, tenant: str = Depends(access.tenant),
                               actor: str = Depends(access.ops)):
    return dlp.delete_suppression(
        sid, actor, tenant)


@app.post("/api/dlp/detections/{det_id}/suppress")
def api_dlp_detection_suppress(det_id: int, tenant: str = Depends(access.tenant),
                               actor: str = Depends(access.ops),
                               scope: str = "auto"):
    try:
        return dlp.suppress_detection(
            det_id, actor, tenant, scope)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/dspm/state")
def api_dspm_state(tenant: str = Depends(access.tenant), _actor: str = Depends(access.read)):
    return dspm.state(tenant)


@app.post("/api/dspm/repos")
def api_dspm_repo_add(body: DspmRepoBody, tenant: str = Depends(access.tenant),
                      actor: str = Depends(access.ops)):
    try:
        return dspm.add_repo(
            body.name, body.path, body.note, actor,
            tenant, body.kind, body.config,
            body.scan_interval)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/dspm/repos/{repo_id}")
def api_dspm_repo_delete(repo_id: int, tenant: str = Depends(access.tenant),
                         actor: str = Depends(access.ops)):
    return dspm.delete_repo(
        repo_id, actor, tenant)


@app.put("/api/dspm/repos/{repo_id}/schedule")
def api_dspm_schedule(repo_id: int, body: DspmScheduleBody, tenant: str = Depends(access.tenant),
                      actor: str = Depends(access.ops)):
    return dspm.set_schedule(
        repo_id, body.scan_interval, actor,
        tenant)


@app.post("/api/dspm/scan")
def api_dspm_scan(body: DspmScanBody, tenant: str = Depends(access.tenant),
                  actor: str = Depends(access.ops)):
    try:
        return dspm.start_scan(
            body.repo_id, actor, tenant)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/dspm/findings/{finding_id}/suppress")
def api_dspm_finding_suppress(finding_id: int, tenant: str = Depends(access.tenant),
                              actor: str = Depends(access.ops)):
    try:
        return dspm.suppress_finding(
            finding_id, actor, tenant)
    except ValueError as e:
        raise HTTPException(400, str(e))


# ── agent & source ingress ──────────────────────────────────────────────────
@app.post("/api/edr/register")
def api_edr_register(payload: dict, x_agent_key: str = Header(default="")):
    try:
        out = edr.register(x_agent_key, payload.get("info") or {})
    except edr.RateLimited:
        raise HTTPException(429, "terlalu banyak kiriman", headers={"Retry-After": "60"})
    if not out:
        raise HTTPException(403, "agent key tidak valid")
    return out


@app.post("/api/edr/telemetry")
def api_edr_telemetry(payload: dict, x_agent_key: str = Header(default="")):
    try:
        out = edr.telemetry(x_agent_key, payload)
    except edr.RateLimited:
        raise HTTPException(429, "terlalu banyak kiriman", headers={"Retry-After": "60"})
    if out is None:
        raise HTTPException(403, "agent key tidak valid")
    return out


@app.post("/api/edr/action-result")
def api_edr_action_result(body: EdrActionResultBody,
                          x_agent_key: str = Header(default="")):
    if not edr.build_by_key(x_agent_key):
        raise HTTPException(403, "agent key tidak valid")
    out = edr.action_result(x_agent_key, body.action_id, body.result)
    if out is None:
        raise HTTPException(404, "aksi tidak ditemukan")
    return out


def _siem_limit(key: str, count: int) -> None:
    try:
        siem.check_ingest_limit(key, count)
    except siem.IngestLimitError as e:
        raise HTTPException(e.status, e.detail, headers=(
            {"Retry-After": str(e.retry_after)} if e.retry_after else None))


@app.post("/api/siem/ingest")
def api_siem_ingest(payload: dict, x_source_token: str = Header(default="")):
    src = siem.source_by_token(x_source_token)
    if not src or not int(src.get("enabled") or 0):
        raise HTTPException(403, "source token tidak valid / nonaktif")
    events_in = payload.get("events") or []
    if not isinstance(events_in, list):
        raise HTTPException(400, "events harus list")
    _siem_limit("source:%d" % int(src["id"]), len(events_in))
    return siem.ingest(src["name"], events_in, actor="source:%s" % src["name"],
                       tenant=str(src.get("tenant_id") or "default"))


@app.get("/api/siem/mitre")
def api_siem_mitre(_actor: str = Depends(access.read)):
    from .core import detect
    return {"ok": True, **detect.mitre_matrix()}


@app.post("/api/siem/ingest/net")
def api_siem_ingest_net(body: NetIngestBody, request: Request,
                        x_source_token: str = Header(default=""),
                        authorization: str = Header(default="")):
    # Sensor eksternal memakai source token (sama seperti /api/siem/ingest);
    # operator panel tetap bisa memakai Bearer. Source token menang agar nama
    # source/tenant tidak bisa dipalsukan lewat body.
    src = siem.source_by_token(x_source_token) if x_source_token else None
    if src:
        actor = "source:%s" % src["name"]
        source_name = src["name"]
        tenant = str(src.get("tenant_id") or "default")
    else:
        who = access.current(authorization)
        actor = access.check(who, access.OPS)
        source_name = body.source[:64] or "network"
        tenant = access.tenant(request, who)
    # Over its size limits the parser only reads the first part. A sensor must know
    # that (413, send less per request); the panel gets the first part + `truncated`.
    lines = body.text.count("\n")
    too_big = lines > netparse.MAX_LINES + 100 or len(body.text) > netparse.MAX_BYTES
    if src and too_big:
        raise HTTPException(413, "data terlalu besar: maksimal %d baris / %d MB per request"
                            % (netparse.MAX_LINES, netparse.MAX_BYTES // 1048576))
    _siem_limit("source:%d" % int(src["id"]) if src else "user:%s" % actor,
                min(lines + 1, netparse.MAX_LINES))
    parsed = netparse.parse(body.text, body.format, filename=source_name)
    parsed["truncated"] = bool(parsed.get("truncated")) or too_big
    if parsed.get("error") and not parsed.get("events"):
        raise HTTPException(400, parsed["error"])
    if not parsed.get("events"):
        return {"ok": True, "accepted": 0, "detections": [], "format": parsed.get("format"),
                "skipped": parsed.get("skipped", 0), "truncated": parsed.get("truncated", False)}
    out = siem.ingest(source_name, parsed["events"], actor=actor, tenant=tenant)
    return {"ok": True, **out, "format": parsed.get("format"),
            "skipped": parsed.get("skipped", 0), "truncated": parsed.get("truncated", False)}


@app.get("/api/sigma/state")
def api_sigma_state(_actor: str = Depends(access.read_platform)):
    return {"ok": True, **sigma.state()}


@app.post("/api/sigma/reload")
def api_sigma_reload(actor: str = Depends(access.ops_platform)):
    return {"ok": True, **sigma.reload_rules()}


@app.post("/api/sigma/toggle")
def api_sigma_toggle(body: SigmaToggleBody, actor: str = Depends(access.ops_platform)):
    try:
        return sigma.set_enabled(body.name, body.enabled, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/identity/state")
def api_identity_state(_actor: str = Depends(access.read_platform)):
    return {"ok": True, **identity.status(), "history": identity.history(50)}


@app.post("/api/identity/lookup")
def api_identity_lookup(body: IdentityUserBody, actor: str = Depends(access.case_platform)):
    try:
        return identity.lookup(body.username, actor)
    except (ValueError, RuntimeError) as e:
        raise HTTPException(400, str(e))


@app.post("/api/identity/disable")
def api_identity_disable(body: IdentityUserBody, actor: str = Depends(access.ops_platform)):
    try:
        return identity.set_disabled(body.username, True, actor)
    except (ValueError, RuntimeError) as e:
        raise HTTPException(400, str(e))


@app.post("/api/identity/enable")
def api_identity_enable(body: IdentityUserBody, actor: str = Depends(access.ops_platform)):
    try:
        return identity.set_disabled(body.username, False, actor)
    except (ValueError, RuntimeError) as e:
        raise HTTPException(400, str(e))


@app.get("/api/misp/state")
def api_misp_state(_actor: str = Depends(access.read_platform)):
    return {"ok": True, **misp.state(), "iocs": misp.list_iocs(100)}


@app.post("/api/misp/push")
def api_misp_push(body: MispPushBody, actor: str = Depends(access.ops_platform)):
    try:
        return misp.push(body.items, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/misp/pull")
def api_misp_pull(body: MispPullBody, actor: str = Depends(access.ops_platform)):
    try:
        return misp.pull(body.limit, actor)
    except (ValueError, OSError) as e:
        raise HTTPException(400, str(e))


@app.get("/api/misp/stix")
def api_misp_stix(_actor: str = Depends(access.read_platform)):
    return misp.export_stix()


@app.post("/api/misp/stix/import")
def api_misp_stix_import(body: StixImportBody, actor: str = Depends(access.ops_platform)):
    try:
        return misp.import_stix(body.bundle, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/vuln/state")
def api_vuln_state(_actor: str = Depends(access.read_platform)):
    return {"ok": True, **vulnmgmt.state()}


@app.post("/api/vuln/sync")
def api_vuln_sync(body: VulnSyncBody, actor: str = Depends(access.ops_platform)):
    source = str(body.source or "kev").lower()
    if source == "kev":
        return vulnmgmt.sync_kev(actor)
    if source == "epss":
        return vulnmgmt.sync_epss(actor)
    if source == "nvd":
        return vulnmgmt.sync_nvd(actor)
    raise HTTPException(400, "sumber sync tidak didukung: " + body.source)


@app.post("/api/vuln/scan")
def api_vuln_scan(actor: str = Depends(access.ops_platform)):
    return vulnmgmt.scan(actor)


# ── saved hunts ────────────────────────────────────────────────────────────
@app.get("/api/hunts")
def api_hunts(tenant: str | None = Depends(access.tenant_or_all),
              _actor: str = Depends(access.read_platform)):
    return {"ok": True, "hunts": hunts.list_saved(tenant)}


@app.post("/api/hunts")
def api_hunt_save(body: HuntBody, tenant: str = Depends(access.tenant),
                  actor: str = Depends(access.case_platform)):
    try:
        return hunts.save(body.name, body.query, body.source, body.type,
                          body.schedule_sec, body.threshold, actor, tenant)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/hunts/{hunt_id}/run",
          dependencies=[access.own_row("hunt", "hunt_id")])
def api_hunt_run(hunt_id: int, actor: str = Depends(access.case_platform)):
    try:
        return hunts.run(hunt_id, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/hunts/{hunt_id}/enabled",
          dependencies=[access.own_row("hunt", "hunt_id")])
def api_hunt_toggle(hunt_id: int, body: HuntToggleBody,
                    actor: str = Depends(access.case_platform)):
    try:
        return hunts.set_enabled(hunt_id, body.enabled, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/hunts/{hunt_id}",
            dependencies=[access.own_row("hunt", "hunt_id")])
def api_hunt_delete(hunt_id: int, actor: str = Depends(access.case_platform)):
    return hunts.delete(hunt_id, actor)


# ── case management ────────────────────────────────────────────────────────
@app.get("/api/siem/incidents/{incident_id}/observables",
         dependencies=[access.own_row("incident", "incident_id")])
def api_case_observables(incident_id: int, _actor: str = Depends(access.read)):
    return {"ok": True, "observables": casemgmt.list_observables(incident_id)}


@app.post("/api/siem/incidents/{incident_id}/observables",
          dependencies=[access.own_row("incident", "incident_id")])
def api_case_observable_add(incident_id: int, body: ObservableBody,
                            actor: str = Depends(access.case)):
    try:
        return casemgmt.add_observable(incident_id, body.otype, body.value, body.note, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/siem/observables/{obs_id}",
            dependencies=[access.own_row("observable", "obs_id")])
def api_case_observable_del(obs_id: int, actor: str = Depends(access.case)):
    return casemgmt.delete_observable(obs_id, actor)


@app.get("/api/siem/incidents/{incident_id}/evidence",
         dependencies=[access.own_row("incident", "incident_id")])
def api_case_evidence(incident_id: int, _actor: str = Depends(access.read)):
    return {"ok": True, "evidence": casemgmt.list_evidence(incident_id)}


@app.post("/api/siem/incidents/{incident_id}/evidence",
          dependencies=[access.own_row("incident", "incident_id")])
def api_case_evidence_add(incident_id: int, body: EvidenceBody,
                          actor: str = Depends(access.case)):
    try:
        return casemgmt.add_evidence(incident_id, body.name, body.content_b64,
                                     body.content, body.note, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


# CAKRA-72: file evidence. The body is the raw file (no multipart, so no plaintext
# temp file on disk); name and note come in the query. Streamed into
# casemgmt.FileUpload, which checks type and size and writes sealed chunks only.
@app.post("/api/siem/evidence/upload/{incident_id}",
          dependencies=[access.own_row("incident", "incident_id")])
async def api_case_evidence_upload(incident_id: int, request: Request,
                                   name: str = Query("", max_length=300),
                                   note: str = Query("", max_length=300),
                                   actor: str = Depends(access.case)):
    size = request.headers.get("content-length", "")
    if size.isdigit() and int(size) > casemgmt.MAX_FILE:
        raise HTTPException(413, "file melebihi %d MB" % (casemgmt.MAX_FILE // _MB))
    ip = request.client.host if request.client else ""
    try:
        up = await asyncio.to_thread(casemgmt.FileUpload, incident_id, name, actor, note, ip)
    except casemgmt.EvidenceError as e:
        raise HTTPException(e.status, str(e))
    try:
        async for chunk in request.stream():
            await asyncio.to_thread(up.feed, chunk)
        return await asyncio.to_thread(up.finish)
    except casemgmt.EvidenceError as e:
        await asyncio.to_thread(up.abort)
        raise HTTPException(e.status, str(e))
    except BaseException:
        await asyncio.to_thread(up.abort)
        raise


def _evidence_disposition(name: str) -> str:
    plain = "".join(ch if 32 <= ord(ch) < 127 and ch not in '"\\;' else "_" for ch in name)
    return "attachment; filename=\"%s\"; filename*=UTF-8''%s" % (plain or "bukti", quote(name))


@app.get("/api/siem/evidence/{evidence_id}/download",
         dependencies=[access.own_row("evidence", "evidence_id")])
def api_case_evidence_download(evidence_id: int, request: Request,
                               purpose: str = Query("download", pattern="^(download|preview)$"),
                               actor: str = Depends(access.read)):
    ev = casemgmt.get_evidence(evidence_id)
    if not ev or ev.get("deleted_at"):
        raise HTTPException(404, "evidence tidak ditemukan")
    name = str(ev.get("name") or "evidence")
    headers = {"Content-Disposition": _evidence_disposition(name),
               "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
               "Content-Security-Policy": "default-src 'none'; sandbox"}
    if ev["kind"] != "file":
        casemgmt.audit_view(ev, actor, purpose, request.client.host if request.client else "")
        return Response(ev["bytes"], media_type="application/octet-stream", headers=headers)
    chunks = casemgmt.iter_file(ev)
    try:  # the first chunk is checked before any header goes out
        first = next(chunks)
    except casemgmt.EvidenceError as e:
        raise HTTPException(e.status, str(e))
    casemgmt.audit_view(ev, actor, purpose, request.client.host if request.client else "")

    def body():
        yield first
        yield from chunks

    return StreamingResponse(body(), media_type=ev.get("mime") or "application/octet-stream",
                             headers={**headers, "Content-Length": str(int(ev["size"]))})


@app.delete("/api/siem/evidence/{evidence_id}",
            dependencies=[access.own_row("evidence", "evidence_id")])
def api_case_evidence_delete(evidence_id: int, request: Request,
                             actor: str = Depends(access.ops)):
    try:
        return casemgmt.delete_evidence(evidence_id, actor,
                                        request.client.host if request.client else "")
    except casemgmt.EvidenceError as e:
        raise HTTPException(e.status, str(e))


@app.get("/api/siem/incidents/{incident_id}/timeline",
         dependencies=[access.own_row("incident", "incident_id")])
def api_case_timeline(incident_id: int, _actor: str = Depends(access.read)):
    try:
        return {"ok": True, "timeline": casemgmt.timeline(incident_id)}
    except ValueError as e:
        raise HTTPException(404, str(e))


# ── source health, UEBA, deception, OT ─────────────────────────────────────
@app.get("/api/siem/sources/health")
def api_source_health(tenant: str | None = Depends(access.tenant_or_all), _actor: str = Depends(access.read)):
    out = sourcehealth.state()
    if tenant is not None:
        mine = [s for s in out["sources"] if (s.get("tenant_id") or "default") == tenant]
        out.update(sources=mine, counts={k: sum(1 for s in mine if s["status"] == k)
                                         for k in out["counts"]})
    return {"ok": True, **out, "background": lifecycle.state()}


@app.post("/api/siem/sources/health/check")
def api_source_health_check(actor: str = Depends(access.ops_platform)):
    return {"ok": True, "created": sourcehealth.check(actor)}


@app.get("/api/ueba/users")
def api_ueba_users(limit: int = Query(100, ge=1, le=1000),
                   tenant: str | None = Depends(access.tenant_or_all),
                   _actor: str = Depends(access.read)):
    return {"ok": True, **ueba.state(tenant), "users": ueba.users(limit, tenant)}


@app.post("/api/ueba/recompute")
def api_ueba_recompute(actor: str = Depends(access.ops_platform)):
    return ueba.recompute(actor)


@app.get("/api/deception/state")
def api_deception_state(_actor: str = Depends(access.read_platform)):
    return {"ok": True, **deception.state()}


@app.post("/api/deception/tokens")
def api_deception_add(body: DeceptionBody, actor: str = Depends(access.ops_platform)):
    try:
        return deception.add_token(body.kind, body.value, body.note, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/deception/tokens/{token_id}")
def api_deception_del(token_id: int, actor: str = Depends(access.ops_platform)):
    return deception.delete_token(token_id, actor)


@app.post("/api/ot/ingest")
def api_ot_ingest(body: OtIngestBody, actor: str = Depends(access.ops_platform)):
    try:
        if str(body.format).lower() == "pcap":
            return otparse.ingest_pcap(body.data_b64, body.source, actor)
        items = otparse.parse_json(body.events)
        out = otparse.ingest(items, source=body.source, actor=actor)
        out["ok"] = True
        out["parsed"] = len(items)
        return out
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/ot/devices")
def api_ot_devices(limit: int = Query(200, ge=1, le=1000), _actor: str = Depends(access.read_platform)):
    return {"ok": True, "devices": otparse.devices(limit)}


@app.get("/api/ot/state")
def api_ot_state(_actor: str = Depends(access.read_platform)):
    return {"ok": True, **otparse.state()}


@app.post("/api/edr/artifacts")
def api_edr_artifact_upload(body: ArtifactBody, x_agent_key: str = Header(default="")):
    try:
        out = edr.store_artifact(x_agent_key, body.model_dump())
    except edr.RateLimited:
        raise HTTPException(429, "terlalu banyak kiriman", headers={"Retry-After": "60"})
    if out is None:
        raise HTTPException(403, "agent key tidak valid")
    return out


@app.get("/api/edr/artifacts")
def api_edr_artifacts(limit: int = Query(100, ge=1, le=1000), _actor: str = Depends(access.read_platform)):
    return {"ok": True, "artifacts": edr.list_artifacts(limit)}


@app.get("/api/edr/artifacts/{artifact_id}")
def api_edr_artifact(artifact_id: int, _actor: str = Depends(access.read_platform)):
    out = edr.get_artifact(artifact_id)
    if not out:
        raise HTTPException(404, "artefak tidak ditemukan")
    return {"ok": True, "artifact": out}


@app.get("/api/edr/artifacts/{artifact_id}/download")
def api_edr_artifact_download(artifact_id: int, _actor: str = Depends(access.read_platform)):
    out = edr.get_artifact(artifact_id)
    if not out:
        raise HTTPException(404, "artefak tidak ditemukan")
    import base64
    if str(out.get("encoding") or "utf8") == "b64":
        raw = base64.b64decode(out.get("content") or "")
    else:
        raw = str(out.get("content") or "").encode("utf-8", "replace")
    return Response(raw, media_type="application/octet-stream",
                    headers={"Content-Disposition": 'attachment; filename="%s"'
                             % str(out.get("name") or "artifact").replace('"', "")})


# ══ CAKRA-28/29: IAM (units, positions) and PAM (access to servers) ═══════════
# Separate from pam.py above (alerts and the "my" portal). Requests and approvals are
# open to every logged-in role, including `user`; who may approve is decided by the
# unit and position (iam), not by the login role. See core/pam_access.py.
from .core import iam, pam_terminal  # noqa: E402
from .core import pam_rotation  # noqa: E402  CAKRA-62; also used by _start_ops_loop

_PAM_ALL = (*access.READ, "user")
_PAM_STAFF = pam_access.STAFF_VIEW


def _pam_who(*roles: str):
    def dependency(who: dict = Depends(access.current)) -> dict:
        access.check(who, roles)
        return who

    dependency.cakra_access = {"roles": roles, "platform": False}
    return dependency


_pam_any, _pam_admin, _pam_staff = _pam_who(*_PAM_ALL), _pam_who(*access.ADMIN), _pam_who(*_PAM_STAFF)


def _ip(request: Request) -> str:
    return request.client.host if request.client else ""


class IamUnitBody(BaseModel):
    code: str = ""
    name: str | None = None
    parent_id: int | None = None


class IamPositionBody(BaseModel):
    code: str = ""
    name: str | None = None
    can_request: bool | None = None
    approve_layer: int | None = None


class IamAssignBody(BaseModel):
    unit_id: int | None = None
    position_id: int | None = None


class PamRequestBody(BaseModel):
    target_id: int
    reason: str = ""
    start_at: float | None = None
    end_at: float | None = None
    hours: float | None = None


class PamDecisionBody(BaseModel):
    approve: bool
    note: str = ""


class PamNoteBody(BaseModel):
    note: str = ""


@app.on_event("startup")
def _pam_startup() -> None:
    pam_access.init_db()  # expiry runs in the ops scheduler (_start_ops_loop)


# ── IAM ───────────────────────────────────────────────────────────────────
@app.get("/api/iam/me")
def api_iam_me(tenant: str = Depends(access.tenant), who: dict = Depends(_pam_any)):
    return {"ok": True, "user": {k: who[k] for k in ("id", "username", "role", "tenant_id")},
            "profile": iam.profile(int(who["id"])), "tenant": tenant,
            "is_admin": who["role"] in access.ADMIN, "is_staff": who["role"] in _PAM_STAFF,
            "settings": pam_access.settings(tenant),
            "reattach_seconds": pam_terminal.REATTACH_SECONDS}  # CAKRA-51


@app.get("/api/iam/units")
def api_iam_units(tenant: str = Depends(access.tenant), _who: dict = Depends(_pam_any)):
    return {"ok": True, "units": iam.list_units(tenant)}


@app.post("/api/iam/units")
def api_iam_unit_create(body: IamUnitBody, tenant: str = Depends(access.tenant),
                        who: dict = Depends(_pam_admin)):
    return {"ok": True, "unit": iam.create_unit(tenant, body.code, body.name or "", body.parent_id,
                                                who["username"])}


@app.put("/api/iam/units/{unit_id}")
def api_iam_unit_update(unit_id: int, body: IamUnitBody, tenant: str = Depends(access.tenant),
                        who: dict = Depends(_pam_admin)):
    parent = body.parent_id if "parent_id" in body.model_fields_set else False
    return {"ok": True, "unit": iam.update_unit(tenant, unit_id, body.name, parent, who["username"])}


@app.delete("/api/iam/units/{unit_id}")
def api_iam_unit_delete(unit_id: int, tenant: str = Depends(access.tenant),
                        who: dict = Depends(_pam_admin)):
    iam.delete_unit(tenant, unit_id, who["username"])
    return {"ok": True}


@app.get("/api/iam/positions")
def api_iam_positions(tenant: str = Depends(access.tenant), _who: dict = Depends(_pam_any)):
    return {"ok": True, "positions": iam.list_positions(tenant)}


@app.post("/api/iam/positions")
def api_iam_position_create(body: IamPositionBody, tenant: str = Depends(access.tenant),
                            who: dict = Depends(_pam_admin)):
    return {"ok": True, "position": iam.create_position(
        tenant, body.code, body.name or "", bool(body.can_request), body.approve_layer or 0,
        who["username"])}


@app.put("/api/iam/positions/{position_id}")
def api_iam_position_update(position_id: int, body: IamPositionBody,
                            tenant: str = Depends(access.tenant), who: dict = Depends(_pam_admin)):
    return {"ok": True, "position": iam.update_position(
        tenant, position_id, body.name, body.can_request, body.approve_layer, who["username"])}


@app.delete("/api/iam/positions/{position_id}")
def api_iam_position_delete(position_id: int, tenant: str = Depends(access.tenant),
                            who: dict = Depends(_pam_admin)):
    iam.delete_position(tenant, position_id, who["username"])
    return {"ok": True}


@app.get("/api/iam/members")
def api_iam_members(tenant: str = Depends(access.tenant), _who: dict = Depends(_pam_staff)):
    """Users of the tenant with unit and position (also for users.html; auditors read)."""
    return {"ok": True, "members": iam.list_members(tenant)}


@app.put("/api/iam/members/{user_id}")
def api_iam_assign(user_id: int, body: IamAssignBody, tenant: str = Depends(access.tenant),
                   who: dict = Depends(_pam_admin)):
    return {"ok": True, "profile": iam.assign(tenant, user_id, body.unit_id, body.position_id,
                                              who["username"])}


@app.get("/api/iam/approver-changes")
def api_iam_approver_changes(days: int = 30, tenant: str = Depends(access.tenant),
                             _who: dict = Depends(_pam_staff)):
    """CAKRA-50 (M1): who made whom an approver, or moved one, in the last `days`.
    Superadmin, admin and auditor (pam_access.STAFF_VIEW)."""
    return {"ok": True, "days": max(1, min(int(days or 30), 365)),
            "changes": iam.approver_changes(tenant, days)}


# ── PAM: targets and settings (admin) ─────────────────────────────────────
@app.get("/api/pam/targets")
def api_pam_targets(tenant: str = Depends(access.tenant), _who: dict = Depends(_pam_any)):
    return {"ok": True, "targets": pam_access.list_targets(tenant)}


@app.post("/api/pam/targets")
def api_pam_target_create(body: dict, tenant: str = Depends(access.tenant),
                          who: dict = Depends(_pam_admin)):
    return {"ok": True, "target": pam_access.create_target(tenant, body or {}, who["username"])}


@app.put("/api/pam/targets/{target_id}")
def api_pam_target_update(target_id: int, body: dict, tenant: str = Depends(access.tenant),
                          who: dict = Depends(_pam_admin)):
    return {"ok": True, "target": pam_access.update_target(tenant, target_id, body or {},
                                                           who["username"])}


@app.delete("/api/pam/targets/{target_id}")
def api_pam_target_delete(target_id: int, tenant: str = Depends(access.tenant),
                          who: dict = Depends(_pam_admin)):
    pam_access.delete_target(tenant, target_id, who["username"])
    return {"ok": True}


@app.post("/api/pam/targets/{target_id}/test")
async def api_pam_target_test(target_id: int, tenant: str = Depends(access.tenant),
                              who: dict = Depends(_pam_admin)):
    return await asyncio.to_thread(pam_access.test_target, tenant, target_id, who["username"])


@app.post("/api/pam/targets/{target_id}/detect-os")
async def api_pam_target_detect_os(target_id: int, tenant: str = Depends(access.tenant),
                                   who: dict = Depends(_pam_admin)):
    """CAKRA-61: read the operating system of an SSH target with its stored login."""
    return await asyncio.to_thread(pam_access.detect_os, tenant, target_id, who["username"])


@app.post("/api/pam/targets/{target_id}/rotate")
async def api_pam_target_rotate(target_id: int, tenant: str = Depends(access.tenant),
                                who: dict = Depends(_pam_admin)):
    """CAKRA-62: rotate the password of an SSH target now. Never returns the password."""
    return await asyncio.to_thread(pam_rotation.rotate, tenant, target_id, who["username"], "manual")


@app.get("/api/pam/settings")
def api_pam_settings(tenant: str = Depends(access.tenant), _who: dict = Depends(_pam_any)):
    return {"ok": True, "settings": pam_access.settings(tenant)}


@app.put("/api/pam/settings")
def api_pam_settings_set(body: dict, tenant: str = Depends(access.tenant),
                         who: dict = Depends(_pam_admin)):
    return {"ok": True, "settings": pam_access.set_settings(tenant, body or {}, who["username"])}


# ── PAM: requests and approvals ───────────────────────────────────────────
@app.get("/api/pam/requests")
def api_pam_requests(scope: str = "mine", tenant: str = Depends(access.tenant),
                     who: dict = Depends(_pam_any)):
    rows = pam_access.list_requests(tenant, who, scope)
    if scope != "approve":
        for r in rows:
            if r["status"] in pam_access.OPEN:
                r["waiting_for"] = pam_access.approvers_for(tenant, r)
    return {"ok": True, "requests": rows}


@app.post("/api/pam/requests")
def api_pam_request_create(body: PamRequestBody, request: Request,
                           tenant: str = Depends(access.tenant), who: dict = Depends(_pam_any)):
    out = pam_access.create_request(tenant, who, body.target_id, body.reason, body.start_at,
                                    body.end_at, body.hours, ip=_ip(request))
    out["waiting_for"] = pam_access.approvers_for(tenant, out)
    return {"ok": True, "request": out}


@app.post("/api/pam/targets/{target_id}/direct")
def api_pam_direct(target_id: int, body: PamNoteBody, request: Request,
                   tenant: str = Depends(access.tenant), who: dict = Depends(_pam_any)):
    """CAKRA-73: an admin opens the terminal of a tested SSH server without a request.
    Body {note: reason}. Returns the approved request; the browser then opens
    /ws/pam/{id} like any approved request. Anyone else is refused and audited."""
    return {"ok": True, "request": pam_access.open_direct(tenant, who, target_id, body.note,
                                                          ip=_ip(request))}


@app.post("/api/pam/requests/{request_id}/decision")
def api_pam_decide(request_id: int, body: PamDecisionBody, request: Request,
                   tenant: str = Depends(access.tenant), who: dict = Depends(_pam_any)):
    return {"ok": True, "request": pam_access.decide(tenant, who, request_id, body.approve,
                                                     body.note, ip=_ip(request))}


@app.post("/api/pam/requests/{request_id}/cancel")
def api_pam_cancel(request_id: int, tenant: str = Depends(access.tenant),
                   who: dict = Depends(_pam_any)):
    return {"ok": True, "request": pam_access.cancel(tenant, who, request_id)}


@app.post("/api/pam/requests/{request_id}/revoke")
def api_pam_revoke(request_id: int, body: PamNoteBody | None = None,
                   tenant: str = Depends(access.tenant), who: dict = Depends(_pam_admin)):
    return {"ok": True, "request": pam_access.revoke(tenant, who["username"], request_id,
                                                     body.note if body else "")}


# ── PAM: sessions, recordings and the per-user log ────────────────────────
@app.get("/api/pam/sessions")
def api_pam_sessions(user: str = "", tenant: str = Depends(access.tenant),
                     who: dict = Depends(_pam_any)):
    return {"ok": True, "sessions": pam_access.list_sessions(tenant, who, user)}


@app.post("/api/pam/sessions/{session_id}/stop")
def api_pam_session_stop(session_id: int, tenant: str = Depends(access.tenant),
                         who: dict = Depends(_pam_admin)):
    return pam_access.stop_session(tenant, session_id, who["username"])


@app.get("/api/pam/sessions/{session_id}/recording")
def api_pam_recording(session_id: int, tenant: str = Depends(access.tenant),
                      who: dict = Depends(_pam_staff)):
    text = pam_access.read_recording(tenant, session_id, who["username"])
    return Response(text, media_type="text/plain; charset=utf-8",
                    headers={"Cache-Control": "no-store",
                             "Content-Disposition": 'inline; filename="pam-%d.cast"' % session_id})


@app.get("/api/pam/audit")
def api_pam_audit(user: str = "", limit: int = Query(200, ge=1, le=1000),
                  tenant: str = Depends(access.tenant), who: dict = Depends(_pam_any)):
    """Staff see everybody (or one user); anyone else only their own rows."""
    if who["role"] not in _PAM_STAFF:
        user = who["username"]
    return {"ok": True, "audit": pam_access.audit_log(tenant, user, limit)}


@app.websocket("/ws/pam/{request_id}")
async def ws_pam(ws: WebSocket, request_id: int, cols: int = 120, rows: int = 32):
    session = asyncio.ensure_future(pam_terminal.pam_ws(ws, request_id, cols, rows))
    ref = await asyncio.to_thread(auth.session_ref, web_session.ws_token(ws))
    tasks = [session]
    if ref:  # otherwise pam_ws itself rejects the socket
        tasks.append(asyncio.ensure_future(
            web_session.wait_revoked(lambda: auth.session_alive(ref))))
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        if session.done():
            session.result()
        else:  # login revoked or expired: pam_ws ends its SSH session in its finally
            session.cancel()
            await asyncio.gather(session, return_exceptions=True)
            await ws.close(code=4401, reason="sesi login berakhir")
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@app.get("/akses")
def akses_page(request: Request, token: str = ""):
    return _html_page(request, "akses", token)
