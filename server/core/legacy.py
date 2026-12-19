"""Switch for the APIs of the modules CAKRA-26 took out of the UI (CAKRA-43).

Cakra Siaga is a DLP product now. The C2, fleet, EDR, radar, hunting, sandbox
and most SIEM/SOAR routes are still in app.py, but no page, agent or extension
calls them any more. They stay in the code and answer 404, as if they did not
exist, unless the installation sets

    CAKRA_LEGACY_MODULES=1        (also true / yes / on)

Off is the default, so a fresh client install has them off. The same switch
keeps the background jobs that only serve those modules from starting
(fleet patrol, saved hunts, SIEM source health); see app._startup.

Endpoint map (who still calls what, checked on 2026-12-14 against
server/web/templates/ui/*.html, garuda.js, cakra-auth.js, agent/python,
agent/windows, agent/browser-extension, the agent zips in static/downloads,
deploy/ and the PAM and Remote Assist code):

  KEPT (always on)
    /api/dlp/*, /ws/dlp/remote/*      DLP pages, Python/Windows agent, extension,
                                      Remote Assist and recordings
    /api/ueba/*                       DLP page (UEBA recompute)
    /api/dspm/*                       no page since CAKRA-44; kept for stored repos/findings
    /api/pam/*, /api/iam/*, /ws/pam/* Akses Server page
    /api/siem/state                   DLP page (alerts and incidents tab)
    /api/siem/detections/{id}/status  DLP page: mark an alert checked
    /api/siem/incidents (POST), /api/siem/incidents/{id} (GET),
    /api/siem/incidents/{id}/note|status|assign
                                      DLP page: incident cases on DLP alerts
    GET /api/siem/incidents/{id}/evidence, POST /api/siem/evidence/upload/{id},
    GET /api/siem/evidence/{id}/download, DELETE /api/siem/evidence/{id}
                                      DLP page: evidence files (CAKRA-72)
    /api/soar/state, /api/soar/hubs*, PATCH /api/soar/playbooks/{id}
                                      DLP and Pengaturan pages: notification
                                      hubs and the DLP response playbooks
    /api/state, /api/stream           deploy/fresh-install.sh smoke check (state)
    /api/summary, /api/settings/overview, /api/tenants, /api/users, /api/mode,
    /admin/*, /my/*, /auth/*, /pam/*, /api/health, /api/login, /api/me, /api/mfa/*

  GATED (404 unless CAKRA_LEGACY_MODULES=1); nothing current calls them
    /api/c2/*                         C2 listeners, implants, loot (G5)
    /api/fleet/*, /ws/terminal/*      fleet nodes, patrol, patches, SSH terminal
    /api/edr/*                        EDR agent builds, actions, telemetry, artifacts
    /api/radar/*                      threat radar, radar chat and agent
    /api/hunting/*, /api/hunts*       hunting search and saved hunts
    /api/sandbox/*                    malware sandbox
    /api/agents*, /api/agent/*        LLM agents and tool runner
    /api/run*, /api/approve/*, /api/report, /report
                                      old scout/analyst pipeline and its report
    /api/sigma/*, /api/identity/*, /api/misp/*, /api/vuln/*, /api/deception/*,
    /api/ot/*, /api/xdr/*, /api/hyperautomation/*, /api/metrics/*
    the rest of /api/siem/* (ingest, ingest/net, sources, allow, search, mitre,
                             observables, the old base64 evidence POST, timeline)
    the rest of /api/soar/* (playbook create/delete, triggers, simulate, runs,
                             generate, indexer)
"""
from __future__ import annotations

import os
import re

from starlette.responses import JSONResponse
from starlette.websockets import WebSocketClose

ENV = "CAKRA_LEGACY_MODULES"

_GATED_PREFIXES = (
    "/api/c2", "/api/fleet", "/ws/terminal", "/api/edr", "/api/radar",
    "/api/hunting", "/api/hunts", "/api/sandbox", "/api/agents", "/api/agent",
    "/api/run", "/api/approve", "/api/report", "/report",
    "/api/sigma", "/api/identity", "/api/misp", "/api/vuln", "/api/deception",
    "/api/ot", "/api/xdr", "/api/hyperautomation", "/api/metrics",
)

# Inside the two shared groups only these (method, path) pairs stay on.
_ID = r"[^/]+"
_KEPT = {
    "/api/siem": (
        ("GET", r"/api/siem/state"),
        ("POST", r"/api/siem/detections/%s/status" % _ID),
        ("POST", r"/api/siem/incidents"),
        ("GET", r"/api/siem/incidents/%s" % _ID),
        ("POST", r"/api/siem/incidents/%s/(?:note|status|assign)" % _ID),
        # CAKRA-72: evidence files in the DLP incident detail
        ("GET", r"/api/siem/incidents/%s/evidence" % _ID),
        ("POST", r"/api/siem/evidence/upload/%s" % _ID),
        ("GET", r"/api/siem/evidence/%s/download" % _ID),
        ("DELETE", r"/api/siem/evidence/%s" % _ID),
    ),
    "/api/soar": (
        ("GET", r"/api/soar/state"),
        ("POST", r"/api/soar/hubs"),
        ("DELETE", r"/api/soar/hubs/%s" % _ID),
        ("POST", r"/api/soar/hubs/%s/(?:default|test)" % _ID),
        ("PATCH", r"/api/soar/playbooks/%s" % _ID),
    ),
}
_KEPT_RE = {group: tuple((m, re.compile(p + "/?")) for m, p in pairs)
            for group, pairs in _KEPT.items()}


def enabled() -> bool:
    """Read on every call, so a test can flip it without reloading the app."""
    return os.environ.get(ENV, "").strip().lower() in ("1", "true", "yes", "on")


def _under(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix + "/")


def is_legacy(method: str, path: str) -> bool:
    """True when (method, path) belongs to a legacy module API."""
    if any(_under(path, p) for p in _GATED_PREFIXES):
        return True
    method = "GET" if method.upper() == "HEAD" else method.upper()
    for group, kept in _KEPT_RE.items():
        if _under(path, group):
            return not any(m == method and rx.fullmatch(path) for m, rx in kept)
    return False


def gated(method: str, path: str) -> bool:
    return not enabled() and is_legacy(method, path)


class LegacyGateMiddleware:
    """Answers 404 (or closes the WebSocket) before auth, routing or audit run,
    so every role, superadmin included, sees the route as missing."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        kind = scope["type"]
        if kind == "http" and gated(scope["method"], scope["path"]):
            return await JSONResponse({"detail": "Not Found"}, 404)(scope, receive, send)
        if kind == "websocket" and gated("GET", scope["path"]):
            return await WebSocketClose()(scope, receive, send)
        await self.app(scope, receive, send)
