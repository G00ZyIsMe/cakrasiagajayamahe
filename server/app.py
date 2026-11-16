"""CAKRA SIAGA Orchestrator — API + pipeline + HITL + terminal ter-scope.

Urutan pipeline: scout → analyst → soc → infra(report). Deterministik; LLM tidak
pernah jadi ketergantungan utama demo. Demo TIDAK BOLEH mati — error dicatat audit.

PERBAIKAN vs GarudaSecOps:
  - SEMUA /api/* dilindungi token (Depends(require_auth)) kecuali /api/login & /api/health.
  - Terminal SSH ter-scope via WebSocket /ws/terminal/{id} (auth via ?token=).
  - Audit AUTH_DISABLED saat startup bila password admin kosong (mode dev/playback).
"""
from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from urllib.parse import quote

from fastapi import Depends, FastAPI, Header, HTTPException, Request, WebSocket
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .agents import analyst, infra, scout, soc
from .core import agent_loop, agent_progress, auth, c2, events, fleet, gateway, intel, radar, radar_v2, terminal, tools
from .core import (casemgmt, deception, edr, hunts, identity, misp, netparse,
                   tenancy,
                   otparse, siem, sigma, soar, sourcehealth, ueba, vulnmgmt)

app = FastAPI(title="CAKRA SIAGA", version="0.4.0-hardened")

BASE_DIR = Path(__file__).resolve().parent
TPL_PATH = BASE_DIR / "web" / "templates"
app.mount("/static", StaticFiles(directory=BASE_DIR / "web" / "static"), name="static")


@app.middleware("http")
async def _no_store_html(request: Request, call_next):
    resp = await call_next(request)
    if "text/html" in resp.headers.get("content-type", ""):
        resp.headers["Cache-Control"] = "no-store, max-age=0"
    return resp
REPORTS_DIR = os.environ.get("REPORTS_DIR", "/app/reports")
PATROL_INTERVAL = int(os.environ.get("PATROL_INTERVAL", "30"))
DEMO_MODE = os.environ.get("DEMO_MODE", "playback")


class EnrollBody(BaseModel):
    name: str
    host: str
    ssh_port: int = 22
    user: str


class LoginBody(BaseModel):
    username: str = "admin"
    password: str


class CreateUserBody(BaseModel):
    username: str
    password: str
    role: str = "operator"
    full_name: str = ""
    email: str = ""
    is_active: bool = True


class UpdateUserBody(BaseModel):
    password: str | None = None
    role: str | None = None
    full_name: str | None = None
    email: str | None = None
    is_active: bool | None = None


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


@app.on_event("startup")
def _startup() -> None:
    events.init_db()
    auth.ensure_superadmin()
    auth.audit_startup()
    fleet.ensure_keypair()
    c2.init_db()
    siem.init_db()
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
    siem.register_hook(soar.on_detection)
    _start_patrol_loop()
    _start_ops_loop()


def _start_patrol_loop() -> None:
    def loop() -> None:
        while True:
            time.sleep(PATROL_INTERVAL)
            for s in events.rows("servers", order="id ASC", limit=100):
                try:
                    fleet.patrol(s["id"])
                except Exception as e:  # satu server bermasalah tidak merusak siklus
                    events.audit("panel", "PATROL_LOOP_ERROR", f"{s['name']}: {type(e).__name__}: {e}")
    threading.Thread(target=loop, daemon=True).start()


def _start_ops_loop() -> None:
    """Jadwal hunt, kesehatan sumber, dan skor UEBA — satu thread, interval tetap."""
    def loop() -> None:
        tick = 0
        while True:
            time.sleep(30)
            tick += 1
            try:
                hunts.scheduler_tick()
            except Exception as e:
                events.audit("scheduler", "HUNT_LOOP_ERROR", str(e)[:240])
            try:
                sourcehealth.check()
            except Exception as e:
                events.audit("scheduler", "SOURCE_HEALTH_ERROR", str(e)[:240])
            if tick % 10 == 0:
                try:
                    ueba.recompute("scheduler")
                except Exception as e:
                    events.audit("scheduler", "UEBA_ERROR", str(e)[:240])
    threading.Thread(target=loop, daemon=True, name="ops-scheduler").start()


# ── auth, user management & health ───────────────────────────
@app.post("/api/login")
def login(body: LoginBody, request: Request):
    client_ip = request.client.host if request.client else "panel"
    return auth.login(username=body.username, password=body.password, client=client_ip)


@app.get("/api/me")
def api_me(actor: str = Depends(auth.require_auth)):
    user = auth.get_user_by_username(actor)
    if not user:
        return {"username": actor, "role": "superadmin" if actor in ("admin", "superadmin") else "operator"}
    return {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "full_name": user.get("full_name") or user["username"],
        "email": user.get("email") or "",
    }


@app.get("/api/users")
def api_list_users(_actor: str = Depends(auth.require_superadmin)):
    return {"ok": True, "users": auth.list_users()}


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
    )
    return {"ok": True, "user": user}


@app.put("/api/users/{user_id}")
def api_update_user(user_id: int, body: UpdateUserBody, actor: str = Depends(auth.require_superadmin)):
    user = auth.update_user(
        user_id=user_id,
        password=body.password,
        role=body.role,
        full_name=body.full_name,
        email=body.email,
        is_active=body.is_active,
        actor=actor,
    )
    return {"ok": True, "user": user}


@app.delete("/api/users/{user_id}")
def api_delete_user(user_id: int, actor: str = Depends(auth.require_superadmin)):
    auth.delete_user(user_id=user_id, actor=actor)
    return {"ok": True, "deleted_id": user_id}


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "garuda-opsec", "mode": DEMO_MODE,
            "auth_enabled": auth.AUTH_ENABLED, "ts": time.time()}


# ── halaman ───────────────────────────────────────────────────
def _page_guard(request: Request, token: str = ""):
    """Server-side page guard: redirect ke dashboard bila tak ada sesi valid.

    App memakai Bearer-token (localStorage) untuk /api/*; navigasi browser tak
    mengirim header itu, jadi halaman dilindungi via cookie `garuda_token` (yang
    diset JS saat login) atau query `?token=`. Tanpa token valid → Redirect '/'.
    Auth OFF (dev/demo) → lolos. Menutup celah direct-GET ke HTML + API calls.
    """
    if not auth.AUTH_ENABLED:
        return None
    tok = token or request.cookies.get("garuda_token", "")
    if tok and auth.validate_token(tok):
        return None
    # landing page stays reachable so the client-side login overlay can show;
    # guarding "/" would loop (no-token → redirect "/" → guarded → redirect "/").
    if request.url.path in ("/", "/dashboard"):
        return None
    # simpan tujuan awal supaya setelah login operator dikembalikan ke halaman itu
    nxt = request.url.path
    if request.url.query:
        nxt += "?" + request.url.query
    return RedirectResponse(url="/?next=" + quote(nxt, safe="/?=&"), status_code=303)


@app.get("/")
@app.get("/dashboard")
def dashboard(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    return HTMLResponse((TPL_PATH / "dashboard.html").read_text())


@app.get("/unified")
def unified_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    return HTMLResponse((TPL_PATH / "unified.html").read_text())


@app.get("/fleet")
def fleet_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    return HTMLResponse((TPL_PATH / "fleet.html").read_text())


@app.get("/terminal")
def terminal_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    return HTMLResponse((TPL_PATH / "terminal.html").read_text())


@app.get("/agents")
def agents_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    return HTMLResponse((TPL_PATH / "agents.html").read_text())


@app.get("/hunting")
def hunting_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    return HTMLResponse((TPL_PATH / "hunting.html").read_text())


@app.get("/secops")
def secops_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    return HTMLResponse((TPL_PATH / "secops.html").read_text())


@app.get("/ops")
def ops_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    return HTMLResponse((TPL_PATH / "ops.html").read_text())


@app.get("/radar")
def radar_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    return HTMLResponse((TPL_PATH / "radar.html").read_text())


@app.get("/users")
def users_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    return HTMLResponse((TPL_PATH / "users.html").read_text())


@app.get("/c2")
def c2_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    return HTMLResponse((TPL_PATH / "c2.html").read_text())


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
def api_radar_cve(body: RadarCveBody, _actor: str = Depends(auth.require_auth)):
    return radar.cve_feed(body.cvss_min, body.only_exploit, body.only_unpatched, body.limit)


@app.post("/api/radar/threat-ip")
def api_radar_ip(body: RadarIpBody, _actor: str = Depends(auth.require_auth)):
    return radar.threat_ip_feed(body.threat_type, body.limit)


@app.post("/api/radar/leaks")
def api_radar_leaks(body: RadarLeakBody, _actor: str = Depends(auth.require_auth)):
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
def api_radar2_feed(body: RadarFeedBody, _actor: str = Depends(auth.require_auth)):
    return radar_v2.feed(body.days, body.category, body.vendor, body.limit)


@app.post("/api/radar/v2/cve")
def api_radar2_cve(body: RadarCveDetailBody, _actor: str = Depends(auth.require_auth)):
    return radar_v2.cve_detail(body.cve)


@app.post("/api/radar/v2/poc-fresh")
def api_radar2_poc(body: RadarPocBody, _actor: str = Depends(auth.require_auth)):
    return radar_v2.poc_fresh(body.per_page)


class RadarVendorBody(BaseModel):
    vendor: str = ""
    limit: int = 40


@app.post("/api/radar/v2/vendors")
def api_radar2_vendors(_actor: str = Depends(auth.require_auth)):
    return radar_v2.vit_vendors()


@app.post("/api/radar/v2/vendor-cves")
def api_radar2_vendor_cves(body: RadarVendorBody, _actor: str = Depends(auth.require_auth)):
    return radar_v2.vit_vendor_cves(body.vendor, body.limit)


class RadarAgentBody(BaseModel):
    task: str
    model: str = ""


@app.post("/api/radar/v2/agent")
def api_radar2_agent(body: RadarAgentBody, actor: str = Depends(auth.require_auth)):
    from .agents import radar_agent
    return radar_agent.ask(body.task, actor=actor, model=body.model or None)


class RadarChatBody(BaseModel):
    message: str
    session_id: str = ""
    model: str = ""


@app.post("/api/radar/chat")
def api_radar_chat(body: RadarChatBody, actor: str = Depends(auth.require_auth)):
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
def api_radar_chat_sessions(_actor: str = Depends(auth.require_auth)):
    """Daftar sesi chat radar (untuk sidebar UI — riwayat topik per sesi)."""
    return {"ok": True, "sessions": events.chat_sessions("radar-agent", limit=30)}


@app.get("/api/radar/chat/{session_id}")
def api_radar_chat_get(session_id: str, _actor: str = Depends(auth.require_auth)):
    """Muat ulang riwayat satu sesi (balik ke topik lama tanpa kehilangan konteks)."""
    return {"ok": True, "session_id": session_id,
            "messages": events.chat_history(session_id, limit=200)}


@app.post("/api/radar/v2/agent/models")
def api_radar2_agent_models(_actor: str = Depends(auth.require_auth)):
    from .agents import radar_agent
    return {"ok": True, "models": radar_agent.available_models()}


# ── pipeline (proteksi) ──────────────────────────────────────
def run_pipeline() -> dict:
    t0 = time.time()
    events.audit("orchestrator", "PIPELINE_START", f"mode={DEMO_MODE}")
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
def run(actor: str = Depends(auth.require_auth)):
    return _start_pipeline(actor)


@app.get("/api/run/status/{run_id}")
def run_status(run_id: str, _actor: str = Depends(auth.require_auth)):
    with _RUN_LOCK:
        st = _RUNS.get(run_id)
        if not st:
            raise HTTPException(404, f"run {run_id} tidak ditemukan")
        return {"ok": True, **st}


@app.get("/api/state")
def state(_actor: str = Depends(auth.require_auth)):
    # Live feed dashboard: gabungkan deteksi SIEM (siem_detections) dengan
    # tabel alerts legacy. Tanpa ini dashboard tidak pernah menampilkan
    # deteksi karena pipeline SIEM tidak menulis ke tabel alerts.
    feed = []
    for d in siem.list_detections(limit=30):
        entity = str(d.get("entity") or "")
        tenant = str(d.get("tenant_id") or "default")
        feed.append({
            "id": "det-%s" % d.get("id"),
            "ts": d.get("ts"),
            "severity": d.get("severity"),
            "event": " · ".join(x for x in (
                str(d.get("rule_id") or "DET"), str(d.get("title") or "")) if x),
            "detail": " · ".join(x for x in (
                entity, "tenant=%s" % tenant, str(d.get("status") or "open")) if x),
        })
    alerts = feed + events.rows("alerts", order="id DESC", limit=30)
    alerts.sort(key=lambda a: float(a.get("ts") or 0), reverse=True)
    return {
        "mode": DEMO_MODE,
        "ts": time.time(),
        "findings": events.rows("findings", order="id DESC", limit=50),
        "alerts": alerts[:30],
        "actions": events.rows("actions", order="id DESC", limit=30),
        "assets": events.rows("assets", order="id ASC", limit=25),
        "audit": list(reversed(events.rows("audit", order="id DESC", limit=40))),
    }


@app.post("/api/approve/{action_id}")
def approve(action_id: int, _actor: str = Depends(auth.require_auth)):
    acts = {a["id"]: a for a in events.rows("actions", order="id DESC", limit=300)}
    a = acts.get(action_id)
    if a is None:
        raise HTTPException(404, "action tidak dikenal")
    if a["status"] != "proposed":
        raise HTTPException(400, f"aksi #{action_id} tidak dalam status proposed")
    with events.db() as c:
        c.execute("UPDATE actions SET status='executed', "
                  "detail=detail || ' [HITL: approved by operator]' WHERE id=?", (action_id,))
    events.audit("operator", "HITL_APPROVED",
                 f"action#{action_id} {a.get('kind','')} {a.get('target','')} diizinkan manusia")
    return {"ok": True, "action_id": action_id}


# ── fleet (proteksi) ─────────────────────────────────────────
@app.post("/api/fleet/enroll")
def fleet_enroll(body: EnrollBody, _actor: str = Depends(auth.require_auth)):
    return fleet.enroll(body.name, body.host, body.ssh_port, body.user)


@app.post("/api/fleet/test")
def fleet_test(body: TestConnBody, _actor: str = Depends(auth.require_auth)):
    return fleet.test_connection(body.host, body.ssh_port, body.user)


@app.put("/api/fleet/server/{server_id}")
def fleet_update(server_id: int, body: UpdateServerBody,
                 _actor: str = Depends(auth.require_auth)):
    return fleet.update_server(server_id, name=body.name, host=body.host,
                               ssh_port=body.ssh_port, user=body.user)


@app.delete("/api/fleet/server/{server_id}")
def fleet_delete(server_id: int, _actor: str = Depends(auth.require_auth)):
    return fleet.delete_server(server_id)


@app.get("/api/fleet/state")
def fleet_state(_actor: str = Depends(auth.require_auth)):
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
                 _actor: str = Depends(auth.require_auth)):
    sid = server_id if server_id is not None else int((body or {}).get("server_id", 0))
    return fleet.patrol(sid)


@app.post("/api/fleet/recon/{server_id}")
async def fleet_recon_one(server_id: int, _actor: str = Depends(auth.require_auth)):
    """Recon menyeluruh SATU node via SSH (webroot/stack/kernel/webshell/log/LeakIX) —
    simpan asset ter-index, kembalikan {ok, asset} untuk panel detail Fleet."""
    import asyncio
    return await asyncio.to_thread(fleet.recon, server_id)


@app.post("/api/fleet/analyze")
@app.post("/api/fleet/capture/{capture_id}/analyze")
def fleet_analyze(capture_id: int | None = None, body: dict | None = None,
                  _actor: str = Depends(auth.require_auth)):
    cid = capture_id if capture_id is not None else int((body or {}).get("capture_id", 0))
    return fleet.analyze_capture(cid)


@app.post("/api/fleet/patch/propose")
def patch_propose(body: PatchProposeBody, _actor: str = Depends(auth.require_auth)):
    return fleet.propose_patch(body.server_id, body.path, body.bug, body.severity)


@app.post("/api/fleet/patch/{patch_id}/verify")
def patch_verify(patch_id: int, _actor: str = Depends(auth.require_auth)):
    return fleet.verify_patch(patch_id)


@app.post("/api/fleet/patch/{patch_id}/apply")
def patch_apply(patch_id: int, _actor: str = Depends(auth.require_auth)):
    return fleet.apply_patch(patch_id, actor=_actor)


# ── terminal SSH ter-scope (auth via ?token= di handler) ─────
@app.websocket("/ws/terminal/{server_id}")
async def ws_terminal(ws: WebSocket, server_id: int, cols: int = 120, rows: int = 32):
    await terminal.terminal_ws(ws, server_id, cols, rows)


# ── AI Agents (multi-agent + multi-model, gaya Cerberus) ─────
# Roster agent pipeline: tiap agent punya peran + route LLM + model.
AGENT_ROSTER = [
    {"id": "scout",   "name": "Scout",   "role": "Recon — petakan aset & permukaan serangan", "route": "classify"},
    {"id": "analyst", "name": "Analyst", "role": "Analisis temuan → severity & vuln_id",      "route": "analyze"},
    {"id": "soc",     "name": "SOC",     "role": "Triage alert → respons AUTO / HITL",        "route": "classify"},
    {"id": "infra",   "name": "Infra",   "role": "Susun laporan eksekutif & remediasi",       "route": "prose"},
]


@app.get("/api/agents")
def api_agents(_actor: str = Depends(auth.require_auth)):
    st = gateway.status()
    models_by_route = {m["route"]: m for m in st["models"]}
    agents = []
    for a in AGENT_ROSTER:
        m = models_by_route.get(a["route"], {})
        agents.append({**a, "model": m.get("model", "—"), "calls": m.get("calls", 0),
                       "last_ok": m.get("last_ok"), "last_ts": m.get("last_ts")})
    return {"gateway": st, "agents": agents, "demo_mode": DEMO_MODE}


class AgentTestBody(BaseModel):
    route: str = "prose"
    prompt: str = "Jelaskan 1 kalimat: apa itu scope-lock?"


@app.post("/api/agents/test")
async def api_agents_test(body: AgentTestBody, _actor: str = Depends(auth.require_auth)):
    import asyncio
    # gateway.ask sinkron & bisa lambat (kimi/glm) → lepas ke threadpool agar event loop tak tersumbat
    out = await asyncio.to_thread(
        gateway.ask, body.route,
        "Kamu analis keamanan CAKRA SIAGA. Ringkas & tegas.", body.prompt)
    model = gateway.MODELS.get(body.route, gateway.MODELS["prose"])
    events.audit("panel", "AGENT_TEST", f"route={body.route} model={model} ok={out is not None}")
    if out is None:
        return {"ok": False, "route": body.route, "model": model,
                "error": "LLM tak tersedia (rules-only). Cek asisten AI_API_KEY / provider."}
    return {"ok": True, "route": body.route, "model": model, "output": out}


# ── Agent yang BEKERJA (tool-use loop) + Threat Intel ──────────────────────

class AgentRunBody(BaseModel):
    task: str
    route: str | None = None


@app.get("/api/agent/tools")
def api_agent_tools(_actor: str = Depends(auth.require_auth)):
    return {"tools": tools.schemas(), "intel_providers": intel.enabled_providers(),
            "agent_model": gateway.MODELS.get(agent_loop.AGENT_ROUTE)}


@app.post("/api/agent/run")
async def api_agent_run(body: AgentRunBody, actor: str = Depends(auth.require_auth)):
    """Jalankan agent otonom (tool-calling loop). Sinkron di threadpool — bisa belasan detik."""
    import asyncio
    return await asyncio.to_thread(agent_loop.run, body.task, actor, body.route)


class SecOpsBody(BaseModel):
    target: str
    model: str = ""


@app.post("/api/agents/secops")
async def api_secops(body: SecOpsBody, actor: str = Depends(auth.require_auth)):
    """SecOps Agent: investigasi node fleet (reasoning + auto-response). NON-BLOCKING —
    langsung return run_id; agent jalan di thread background. UI poll progres live via
    GET /api/agents/progress/{run_id} (langkah per-SSH + jawaban akhir saat done)."""
    import threading
    from .agents import secops_agent
    from .core import gateway as _gw
    model = body.model or _gw.MODELS.get(agent_loop.AGENT_ROUTE)
    task_desc = f"SecOps investigasi: {body.target}"
    run_id = agent_progress.new_run(task_desc, actor, model)

    def _bg():
        try:
            secops_agent.investigate(body.target, actor, body.model or None,
                                     run_id=run_id)
        except Exception as e:  # jangan biarkan thread mati tanpa jejak
            agent_progress.emit("final", "done", run_id=run_id, ok=False,
                                summary=f"agent error: {type(e).__name__}: {e}")
            agent_progress.finish(run_id, ok=False)

    threading.Thread(target=_bg, daemon=True).start()
    return {"ok": True, "run_id": run_id, "status": "running",
            "poll": f"/api/agents/progress/{run_id}"}


@app.get("/api/agents/progress/{run_id}")
def api_agent_progress(run_id: str, _actor: str = Depends(auth.require_auth)):
    """Poll progres live satu run agent — tiap langkah/tool-call/SSH yang sudah di-emit.
    UI memanggil ini berulang (polling ~1s) sampai status != 'running'."""
    run = agent_progress.get(run_id)
    if not run:
        return {"ok": False, "error": f"run_id {run_id} tidak ditemukan / kedaluwarsa"}
    return {"ok": True, **run}


@app.get("/api/agents/progress")
def api_agent_progress_list(_actor: str = Depends(auth.require_auth)):
    """Daftar run agent terbaru (ringkas, tanpa steps) untuk riwayat/dropdown UI."""
    return {"ok": True, "runs": agent_progress.list_runs()}


class IntelBody(BaseModel):
    indicator: str


@app.post("/api/agent/intel")
def api_intel(body: IntelBody, _actor: str = Depends(auth.require_auth)):
    return intel.lookup(body.indicator)


class HuntingBody(BaseModel):
    query: str
    scope: str = "leak"
    page: int = 0
    pages: int = 1
    limit: int = 200


@app.post("/api/hunting/search")
def api_hunting(body: HuntingBody, actor: str = Depends(auth.require_auth)):
    # Threat hunting proaktif via LeakIX premium — YQL. Ter-audit; tidak mengubah state.
    events.audit(actor, "HUNTING", f"q={body.query!r} scope={body.scope} p{body.page}+{body.pages}")
    try:
        return intel.leakix_search(body.query, scope=body.scope, page=body.page,
                                   pages=min(body.pages, 10), limit=min(body.limit, 500))
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}",
                "hint": "provider lambat/down — coba lagi atau perkecil pages/limit"}


@app.get("/api/hunting/providers")
def api_hunting_providers(_actor: str = Depends(auth.require_auth)):
    return {"providers": intel.enabled_providers(), "leakix": bool(intel._PROVIDERS.get("leakix"))}


@app.get("/api/hunting/plugins")
def api_hunting_plugins(_actor: str = Depends(auth.require_auth)):
    return intel.leakix_plugins()


# ── report ────────────────────────────────────────────────────
@app.get("/api/report")
@app.get("/report")
def report():
    path = os.path.join(REPORTS_DIR, "latest.html")
    if not os.path.exists(path):
        raise HTTPException(404, "laporan belum ada — jalankan POST /api/run dulu")
    return FileResponse(path, media_type="text/html")


# ── Malware Analysis Sandbox (static-only, isolated) ──────────────────────────
from fastapi import File, UploadFile
from .core import sandbox_service as _sandbox


# CATATAN KEAMANAN: semua page route kini dilindungi `_page_guard` (lihat atas
# file) — server-side guard via cookie `garuda_token` (diset JS saat login) atau
# query `?token=`, redirect 303 ke '/' bila invalid. '/' dan '/dashboard' sengaja
# dikecualikan agar overlay login klien tetap bisa tampil (menghindari redirect
# loop). Semua /api/* tetap wajib Bearer via Depends(auth.require_auth).
@app.get("/sandbox")
def sandbox_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    tpl = os.path.join(os.path.dirname(__file__), "web", "templates", "sandbox.html")
    return HTMLResponse(open(tpl, encoding="utf-8").read())


@app.get("/api/sandbox/health")
def api_sandbox_health(_actor: str = Depends(auth.require_auth)):
    import shutil
    return {"ok": True, "docker": bool(shutil.which("docker")),
            "worker_image": _sandbox.WORKER_IMAGE, "profile": "static-v1",
            "isolation": "disposable container: net=none, ro, cap_drop=ALL, non-root"}


@app.get("/api/sandbox/jobs")
def api_sandbox_jobs(_actor: str = Depends(auth.require_auth)):
    return _sandbox.list_jobs(30)


@app.post("/api/sandbox/submit")
async def api_sandbox_submit(file: UploadFile = File(...),
                             _actor: str = Depends(auth.require_auth)):
    data = await file.read()
    return _sandbox.submit_sample(data, file.filename or "sample",
                                  source="ui", submitted_by=_actor)


@app.post("/api/sandbox/analyze/{job_id}")
def api_sandbox_analyze(job_id: str, _actor: str = Depends(auth.require_auth)):
    return _sandbox.run_analysis(job_id)


@app.get("/api/sandbox/result/{job_id}")
def api_sandbox_result(job_id: str, _actor: str = Depends(auth.require_auth)):
    return _sandbox.get_result(job_id)


@app.get("/api/sandbox/verify/{job_id}")
def api_sandbox_verify(job_id: str, _actor: str = Depends(auth.require_auth)):
    return _sandbox.verify_custody(job_id)


# ── C2 CONSOLE (Sliver-style) ────────────────────────────────────────────────
# Operator surface: listeners, implant builds, sessions/beacons, tasking, loot.
# All operator routes require the panel bearer token (Depends(auth.require_auth)).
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
def api_c2_state(_actor: str = Depends(auth.require_auth)):
    return c2.state()


@app.post("/api/c2/listeners")
def api_c2_listener_create(body: C2ListenerBody, actor: str = Depends(auth.require_auth)):
    try:
        return c2.create_listener(body.name, body.proto, body.host, body.port,
                                  body.note, actor=actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/c2/listeners/{listener_id}")
def api_c2_listener_delete(listener_id: int, actor: str = Depends(auth.require_auth)):
    try:
        return c2.delete_listener(listener_id, actor=actor)
    except ValueError as e:
        raise HTTPException(404, str(e))


@app.post("/api/c2/implants")
def api_c2_implant_create(body: C2ImplantBody, request: Request,
                          actor: str = Depends(auth.require_auth)):
    c2_url = body.c2_url.strip() or str(request.base_url).rstrip("/")
    try:
        return c2.generate_implant(body.name, body.os, body.arch, body.mode,
                                   body.proto, body.listener_id, c2_url,
                                   body.note, actor=actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/c2/implants/{implant_id}/download")
def api_c2_implant_download(implant_id: int, _actor: str = Depends(auth.require_auth)):
    path = c2.implant_path(implant_id)
    if not path:
        raise HTTPException(404, "implant tidak ditemukan")
    return FileResponse(path, media_type="text/x-python",
                        filename=os.path.basename(path))


@app.get("/api/c2/loot/{loot_id}/download")
def api_c2_loot_download(loot_id: int, _actor: str = Depends(auth.require_auth)):
    path = c2.loot_path(loot_id)
    if not path:
        raise HTTPException(404, "loot tidak ditemukan")
    return FileResponse(path, media_type="application/octet-stream",
                        filename=os.path.basename(path))


@app.get("/api/c2/sessions/{sid}/tasks")
def api_c2_tasks(sid: str, _actor: str = Depends(auth.require_auth)):
    return {"ok": True, "sid": sid, "tasks": c2.list_tasks(sid)}


@app.post("/api/c2/sessions/{sid}/task")
def api_c2_task(sid: str, body: C2TaskBody, actor: str = Depends(auth.require_auth)):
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
def api_c2_kill(sid: str, actor: str = Depends(auth.require_auth)):
    try:
        return c2.kill_session(sid, actor=actor)
    except ValueError as e:
        raise HTTPException(404, str(e))


@app.delete("/api/c2/sessions/{sid}")
def api_c2_session_delete(sid: str, actor: str = Depends(auth.require_auth)):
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


class PlaybookBody(BaseModel):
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


class NetIngestBody(BaseModel):
    format: str = "auto"
    text: str = ""
    source: str = "network"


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


@app.get("/edr")
def edr_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    return HTMLResponse((TPL_PATH / "secops.html").read_text())


@app.get("/siem")
def siem_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    return HTMLResponse((TPL_PATH / "secops.html").read_text())


@app.get("/soar")
def soar_page(request: Request, token: str = ""):
    g = _page_guard(request, token)
    if g is not None:
        return g
    return HTMLResponse((TPL_PATH / "secops.html").read_text())


@app.get("/api/edr/state")
def api_edr_state(_actor: str = Depends(auth.require_auth)):
    return edr.state()


@app.post("/api/edr/agents")
def api_edr_build(body: EdrBuildBody, request: Request,
                  actor: str = Depends(auth.require_auth)):
    url = body.server_url.strip() or str(request.base_url).rstrip("/")
    try:
        return edr.create_build(body.name, body.os, body.arch, url, body.interval,
                                enable_response=body.enable_response,
                                note=body.note, actor=actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/edr/agents/{build_id}/download")
def api_edr_download(build_id: int, _actor: str = Depends(auth.require_auth)):
    path = edr.build_path(build_id)
    if not path:
        raise HTTPException(404, "agent tidak ditemukan")
    return FileResponse(path, media_type="text/x-python",
                        filename=os.path.basename(path))


@app.post("/api/edr/actions")
def api_edr_action(body: EdrActionBody, actor: str = Depends(auth.require_auth)):
    try:
        return edr.queue_action(body.endpoint_id, body.kind, body.target, actor=actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/edr/actions/{action_id}/approve")
def api_edr_approve(action_id: int, actor: str = Depends(auth.require_auth)):
    return edr.approve_action(action_id, actor)


@app.post("/api/edr/actions/{action_id}/cancel")
def api_edr_cancel(action_id: int, actor: str = Depends(auth.require_auth)):
    return edr.cancel_action(action_id, actor)


@app.delete("/api/edr/endpoints/{endpoint_id}")
def api_edr_endpoint_delete(endpoint_id: int, actor: str = Depends(auth.require_auth)):
    return edr.delete_endpoint(endpoint_id, actor)


@app.get("/api/tenants")
def api_tenants(_actor: str = Depends(auth.require_auth)):
    return {"ok": True, "tenants": siem.list_tenants()}


@app.get("/api/metrics/summary")
def api_metrics_summary(tenant: str = "", days: float = 7,
                        _actor: str = Depends(auth.require_auth)):
    from .core import metrics
    return {"ok": True, **metrics.summary(tenant=tenant or None, days=days)}


@app.get("/api/xdr/graph")
def api_xdr_graph(tenant: str = "", hours: float = 24, detection_id: int = 0,
                  _actor: str = Depends(auth.require_auth)):
    from .core import xdr
    return {"ok": True, **xdr.graph(tenant=tenant or None, hours=hours,
                                    detection_id=detection_id)}


@app.get("/api/hyperautomation/assess")
def api_hyper_assess(tenant: str = "", days: float = 7,
                     _actor: str = Depends(auth.require_auth)):
    from .core import hyper
    return {"ok": True, **hyper.assess(tenant=tenant or None, days=days)}


@app.get("/api/siem/state")
def api_siem_state(tenant: str = "", _actor: str = Depends(auth.require_auth)):
    return siem.state(tenant=tenant or None)


@app.post("/api/siem/allow")
def api_siem_allow(body: AllowBody, actor: str = Depends(auth.require_auth)):
    try:
        return siem.add_allow(body.kind, body.value, body.note, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/siem/allow/{allow_id}")
def api_siem_allow_delete(allow_id: int, actor: str = Depends(auth.require_auth)):
    return siem.del_allow(allow_id, actor)


@app.post("/api/siem/detections/{det_id}/status")
def api_siem_detection_status(det_id: int, body: DetectionStatusBody,
                              actor: str = Depends(auth.require_auth)):
    try:
        return siem.set_detection_status(det_id, body.status, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/siem/incidents")
def api_siem_incident_create(body: IncidentBody, actor: str = Depends(auth.require_auth)):
    return siem.create_incident(body.title, body.severity, body.detection_ids,
                                body.summary, actor)


@app.get("/api/siem/incidents/{incident_id}")
def api_siem_incident(incident_id: int, _actor: str = Depends(auth.require_auth)):
    out = siem.get_incident(incident_id)
    if not out:
        raise HTTPException(404, "insiden tidak ditemukan")
    return out


@app.post("/api/siem/incidents/{incident_id}/note")
def api_siem_incident_note(incident_id: int, body: IncidentNoteBody,
                           actor: str = Depends(auth.require_auth)):
    return siem.add_note(incident_id, body.note, actor, body.kind)


@app.post("/api/siem/incidents/{incident_id}/status")
def api_siem_incident_status(incident_id: int, body: IncidentStatusBody,
                             actor: str = Depends(auth.require_auth)):
    try:
        return siem.set_incident_status(incident_id, body.status, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/siem/incidents/{incident_id}/assign")
def api_siem_incident_assign(incident_id: int, body: IncidentAssignBody,
                             actor: str = Depends(auth.require_auth)):
    return siem.assign_incident(incident_id, body.assignee, actor)


@app.post("/api/siem/sources")
def api_siem_source_create(body: SourceBody, tenant: str = "",
                           actor: str = Depends(auth.require_auth)):
    try:
        return siem.create_source(body.name, body.kind, body.note, actor,
                                  tenant=tenant or "default")
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/siem/sources/{source_id}")
def api_siem_source_delete(source_id: int, actor: str = Depends(auth.require_auth)):
    return siem.delete_source(source_id, actor)


@app.post("/api/siem/sources/{source_id}/enabled")
def api_siem_source_enabled(source_id: int, body: SourceEnabledBody,
                            actor: str = Depends(auth.require_auth)):
    return siem.set_source_enabled(source_id, body.enabled, actor)


@app.get("/api/siem/search")
def api_siem_search(q: str = "", source: str = "", type: str = "",
                    limit: int = 200, tenant: str = "",
                    _actor: str = Depends(auth.require_auth)):
    return {"ok": True, "events": siem.search_events(q, source, type, limit,
                                                     tenant=tenant or None)}


@app.get("/api/soar/state")
def api_soar_state(_actor: str = Depends(auth.require_auth)):
    return soar.state()


@app.post("/api/soar/playbooks")
def api_soar_playbook_create(body: PlaybookBody, actor: str = Depends(auth.require_auth)):
    try:
        return soar.create_playbook(body.name, body.description, body.steps,
                                    actor, body.enabled)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.patch("/api/soar/playbooks/{playbook_id}")
def api_soar_playbook_update(playbook_id: int, body: PlaybookUpdateBody,
                             actor: str = Depends(auth.require_auth)):
    try:
        return soar.update_playbook(playbook_id, name=body.name,
                                    description=body.description, steps=body.steps,
                                    enabled=body.enabled, actor=actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/soar/playbooks/{playbook_id}")
def api_soar_playbook_delete(playbook_id: int, actor: str = Depends(auth.require_auth)):
    return soar.delete_playbook(playbook_id, actor)


@app.post("/api/soar/triggers")
def api_soar_trigger_create(body: TriggerBody, actor: str = Depends(auth.require_auth)):
    try:
        return soar.create_trigger(body.playbook_id, body.rule_id, body.category,
                                   body.min_severity, body.name, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/soar/triggers/{trigger_id}")
def api_soar_trigger_delete(trigger_id: int, actor: str = Depends(auth.require_auth)):
    return soar.delete_trigger(trigger_id, actor)


@app.post("/api/soar/simulate")
def api_soar_simulate(body: SimBody, _actor: str = Depends(auth.require_auth)):
    det = body.detection or {}
    return soar.simulate_playbook(body.steps, det=det)


@app.post("/api/soar/runs")
def api_soar_run(body: SoarRunBody, actor: str = Depends(auth.require_auth)):
    det = None
    if body.detection_id:
        for d in siem.list_detections(limit=500):
            if int(d.get("id") or 0) == body.detection_id:
                det = d
                break
        if not det:
            raise HTTPException(404, "detection tidak ditemukan")
    try:
        return soar.run_playbook(body.playbook_id, det, actor=actor, async_run=False)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/soar/hubs")
def api_soar_hub_create(body: HubBody, actor: str = Depends(auth.require_auth)):
    try:
        return soar.create_hub(body.name, body.kind, body.config, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/soar/hubs/{hub_id}")
def api_soar_hub_delete(hub_id: int, actor: str = Depends(auth.require_auth)):
    return soar.delete_hub(hub_id, actor)


@app.post("/api/soar/hubs/{hub_id}/test")
def api_soar_hub_test(hub_id: int, actor: str = Depends(auth.require_auth)):
    try:
        return soar.test_hub(hub_id, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/soar/generate")
def api_soar_generate(body: GenerateBody, actor: str = Depends(auth.require_auth)):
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
                     _actor: str = Depends(auth.require_auth)):
    return {"ok": True, "result": soar.indexer_search(q, kind, limit)}


# ── agent & source ingress ──────────────────────────────────────────────────
@app.post("/api/edr/register")
def api_edr_register(payload: dict, x_agent_key: str = Header(default="")):
    out = edr.register(x_agent_key, payload.get("info") or {})
    if not out:
        raise HTTPException(403, "agent key tidak valid")
    return out


@app.post("/api/edr/telemetry")
def api_edr_telemetry(payload: dict, x_agent_key: str = Header(default="")):
    out = edr.telemetry(x_agent_key, payload)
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


@app.post("/api/siem/ingest")
def api_siem_ingest(payload: dict, x_source_token: str = Header(default="")):
    src = siem.source_by_token(x_source_token)
    if not src or not int(src.get("enabled") or 0):
        raise HTTPException(403, "source token tidak valid / nonaktif")
    events_in = payload.get("events") or []
    if not isinstance(events_in, list):
        raise HTTPException(400, "events harus list")
    return siem.ingest(src["name"], events_in, actor="source:%s" % src["name"],
                       tenant=str(src.get("tenant_id") or "default"))


@app.get("/api/siem/mitre")
def api_siem_mitre(_actor: str = Depends(auth.require_auth)):
    from .core import detect
    return {"ok": True, **detect.mitre_matrix()}


@app.post("/api/siem/ingest/net")
def api_siem_ingest_net(body: NetIngestBody, request: Request,
                        actor: str = Depends(auth.require_auth)):
    parsed = netparse.parse(body.text, body.format, filename=body.source)
    if parsed.get("error") and not parsed.get("events"):
        raise HTTPException(400, parsed["error"])
    if not parsed.get("events"):
        return {"ok": True, "accepted": 0, "detections": [], "format": parsed.get("format"),
                "skipped": parsed.get("skipped", 0), "truncated": parsed.get("truncated", False)}
    out = siem.ingest(body.source[:64] or "network", parsed["events"], actor=actor,
                      tenant=tenancy.from_headers(request.headers))
    return {"ok": True, **out, "format": parsed.get("format"),
            "skipped": parsed.get("skipped", 0), "truncated": parsed.get("truncated", False)}


@app.get("/api/sigma/state")
def api_sigma_state(_actor: str = Depends(auth.require_auth)):
    return {"ok": True, **sigma.state()}


@app.post("/api/sigma/reload")
def api_sigma_reload(actor: str = Depends(auth.require_auth)):
    return {"ok": True, **sigma.reload_rules()}


@app.post("/api/sigma/toggle")
def api_sigma_toggle(body: SigmaToggleBody, actor: str = Depends(auth.require_auth)):
    try:
        return sigma.set_enabled(body.name, body.enabled, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/identity/state")
def api_identity_state(_actor: str = Depends(auth.require_auth)):
    return {"ok": True, **identity.status(), "history": identity.history(50)}


@app.post("/api/identity/lookup")
def api_identity_lookup(body: IdentityUserBody, actor: str = Depends(auth.require_auth)):
    try:
        return identity.lookup(body.username, actor)
    except (ValueError, RuntimeError) as e:
        raise HTTPException(400, str(e))


@app.post("/api/identity/disable")
def api_identity_disable(body: IdentityUserBody, actor: str = Depends(auth.require_auth)):
    try:
        return identity.set_disabled(body.username, True, actor)
    except (ValueError, RuntimeError) as e:
        raise HTTPException(400, str(e))


@app.post("/api/identity/enable")
def api_identity_enable(body: IdentityUserBody, actor: str = Depends(auth.require_auth)):
    try:
        return identity.set_disabled(body.username, False, actor)
    except (ValueError, RuntimeError) as e:
        raise HTTPException(400, str(e))


@app.get("/api/misp/state")
def api_misp_state(_actor: str = Depends(auth.require_auth)):
    return {"ok": True, **misp.state(), "iocs": misp.list_iocs(100)}


@app.post("/api/misp/push")
def api_misp_push(body: MispPushBody, actor: str = Depends(auth.require_auth)):
    try:
        return misp.push(body.items, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/misp/pull")
def api_misp_pull(body: MispPullBody, actor: str = Depends(auth.require_auth)):
    try:
        return misp.pull(body.limit, actor)
    except (ValueError, OSError) as e:
        raise HTTPException(400, str(e))


@app.get("/api/misp/stix")
def api_misp_stix(_actor: str = Depends(auth.require_auth)):
    return misp.export_stix()


@app.post("/api/misp/stix/import")
def api_misp_stix_import(body: StixImportBody, actor: str = Depends(auth.require_auth)):
    try:
        return misp.import_stix(body.bundle, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/vuln/state")
def api_vuln_state(_actor: str = Depends(auth.require_auth)):
    return {"ok": True, **vulnmgmt.state()}


@app.post("/api/vuln/sync")
def api_vuln_sync(body: VulnSyncBody, actor: str = Depends(auth.require_auth)):
    source = str(body.source or "kev").lower()
    if source == "kev":
        return vulnmgmt.sync_kev(actor)
    if source == "epss":
        return vulnmgmt.sync_epss(actor)
    if source == "nvd":
        return vulnmgmt.sync_nvd(actor)
    raise HTTPException(400, "sumber sync tidak didukung: " + body.source)


@app.post("/api/vuln/scan")
def api_vuln_scan(actor: str = Depends(auth.require_auth)):
    return vulnmgmt.scan(actor)


# ── saved hunts ────────────────────────────────────────────────────────────
@app.get("/api/hunts")
def api_hunts(_actor: str = Depends(auth.require_auth)):
    return {"ok": True, "hunts": hunts.list_saved()}


@app.post("/api/hunts")
def api_hunt_save(body: HuntBody, actor: str = Depends(auth.require_auth)):
    try:
        return hunts.save(body.name, body.query, body.source, body.type,
                          body.schedule_sec, body.threshold, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/hunts/{hunt_id}/run")
def api_hunt_run(hunt_id: int, actor: str = Depends(auth.require_auth)):
    try:
        return hunts.run(hunt_id, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/hunts/{hunt_id}/enabled")
def api_hunt_toggle(hunt_id: int, body: HuntToggleBody,
                    actor: str = Depends(auth.require_auth)):
    try:
        return hunts.set_enabled(hunt_id, body.enabled, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/hunts/{hunt_id}")
def api_hunt_delete(hunt_id: int, actor: str = Depends(auth.require_auth)):
    return hunts.delete(hunt_id, actor)


# ── case management ────────────────────────────────────────────────────────
@app.get("/api/siem/incidents/{incident_id}/observables")
def api_case_observables(incident_id: int, _actor: str = Depends(auth.require_auth)):
    return {"ok": True, "observables": casemgmt.list_observables(incident_id)}


@app.post("/api/siem/incidents/{incident_id}/observables")
def api_case_observable_add(incident_id: int, body: ObservableBody,
                            actor: str = Depends(auth.require_auth)):
    try:
        return casemgmt.add_observable(incident_id, body.otype, body.value, body.note, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/siem/observables/{obs_id}")
def api_case_observable_del(obs_id: int, actor: str = Depends(auth.require_auth)):
    return casemgmt.delete_observable(obs_id, actor)


@app.get("/api/siem/incidents/{incident_id}/evidence")
def api_case_evidence(incident_id: int, _actor: str = Depends(auth.require_auth)):
    return {"ok": True, "evidence": casemgmt.list_evidence(incident_id)}


@app.post("/api/siem/incidents/{incident_id}/evidence")
def api_case_evidence_add(incident_id: int, body: EvidenceBody,
                          actor: str = Depends(auth.require_auth)):
    try:
        return casemgmt.add_evidence(incident_id, body.name, body.content_b64,
                                     body.content, body.note, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/siem/evidence/{evidence_id}/download")
def api_case_evidence_download(evidence_id: int, _actor: str = Depends(auth.require_auth)):
    ev = casemgmt.get_evidence(evidence_id)
    if not ev:
        raise HTTPException(404, "evidence tidak ditemukan")
    return Response(ev["bytes"], media_type="application/octet-stream",
                    headers={"Content-Disposition": 'attachment; filename="%s"'
                             % str(ev.get("name") or "evidence").replace('"', "")})


@app.get("/api/siem/incidents/{incident_id}/timeline")
def api_case_timeline(incident_id: int, _actor: str = Depends(auth.require_auth)):
    try:
        return {"ok": True, "timeline": casemgmt.timeline(incident_id)}
    except ValueError as e:
        raise HTTPException(404, str(e))


# ── source health, UEBA, deception, OT ─────────────────────────────────────
@app.get("/api/siem/sources/health")
def api_source_health(_actor: str = Depends(auth.require_auth)):
    return {"ok": True, **sourcehealth.state()}


@app.post("/api/siem/sources/health/check")
def api_source_health_check(actor: str = Depends(auth.require_auth)):
    return {"ok": True, "created": sourcehealth.check(actor)}


@app.get("/api/ueba/users")
def api_ueba_users(limit: int = 100, _actor: str = Depends(auth.require_auth)):
    return {"ok": True, **ueba.state(), "users": ueba.users(limit)}


@app.post("/api/ueba/recompute")
def api_ueba_recompute(actor: str = Depends(auth.require_auth)):
    return ueba.recompute(actor)


@app.get("/api/deception/state")
def api_deception_state(_actor: str = Depends(auth.require_auth)):
    return {"ok": True, **deception.state()}


@app.post("/api/deception/tokens")
def api_deception_add(body: DeceptionBody, actor: str = Depends(auth.require_auth)):
    try:
        return deception.add_token(body.kind, body.value, body.note, actor)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/deception/tokens/{token_id}")
def api_deception_del(token_id: int, actor: str = Depends(auth.require_auth)):
    return deception.delete_token(token_id, actor)


@app.post("/api/ot/ingest")
def api_ot_ingest(body: OtIngestBody, actor: str = Depends(auth.require_auth)):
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
def api_ot_devices(limit: int = 200, _actor: str = Depends(auth.require_auth)):
    return {"ok": True, "devices": otparse.devices(limit)}


@app.get("/api/ot/state")
def api_ot_state(_actor: str = Depends(auth.require_auth)):
    return {"ok": True, **otparse.state()}


@app.post("/api/edr/artifacts")
def api_edr_artifact_upload(body: ArtifactBody, x_agent_key: str = Header(default="")):
    out = edr.store_artifact(x_agent_key, body.model_dump())
    if out is None:
        raise HTTPException(403, "agent key tidak valid")
    return out


@app.get("/api/edr/artifacts")
def api_edr_artifacts(limit: int = 100, _actor: str = Depends(auth.require_auth)):
    return {"ok": True, "artifacts": edr.list_artifacts(limit)}


@app.get("/api/edr/artifacts/{artifact_id}")
def api_edr_artifact(artifact_id: int, _actor: str = Depends(auth.require_auth)):
    out = edr.get_artifact(artifact_id)
    if not out:
        raise HTTPException(404, "artefak tidak ditemukan")
    return {"ok": True, "artifact": out}


@app.get("/api/edr/artifacts/{artifact_id}/download")
def api_edr_artifact_download(artifact_id: int, _actor: str = Depends(auth.require_auth)):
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
