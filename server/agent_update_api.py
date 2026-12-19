"""CAKRA-90: routes for the automatic agent update.

Panel (session, Pengaturan > Update agen), superadmin and admin only, every change audited:
  GET  /api/dlp/agent-update                      packages, PCs per version, rollouts, log
  PUT  /api/dlp/agent-update/window               maintenance window of the tenant
  POST /api/dlp/agent-update/rollouts             new rollout (update or rollback)
  PUT  /api/dlp/agent-update/rollouts/{rid}       pause / resume / stop / widen the ring

Agent (header X-DLP-Token of the PC, endpoint channel only):
  GET  /api/dlp/agent/update/package/{name}       the package file; Range for resume
The signed update entry itself rides on GET /api/dlp/agent/config (dlp_agent_update).
"""
from __future__ import annotations

import os
import re

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field

from .core import access, dlp_agent_update
from .uninstall_api import _agent_token, _rate

router = APIRouter()
_RANGE = re.compile(r"^bytes=(\d{1,12})-(\d{0,12})$")
CHUNK = 256 * 1024


class WindowBody(BaseModel):
    window: dict


class RolloutBody(BaseModel):
    version: str = Field(..., max_length=20)
    action: str = "update"
    stage: str = "pilot"
    pilot_hosts: list[str] = Field(default_factory=list, max_length=dlp_agent_update.MAX_PILOT)
    unit_ids: list[int] = Field(default_factory=list, max_length=dlp_agent_update.MAX_UNITS)
    note: str = Field("", max_length=200)


class RolloutChange(BaseModel):
    status: str | None = None
    stage: str | None = None
    pilot_hosts: list[str] | None = Field(None, max_length=dlp_agent_update.MAX_PILOT)
    unit_ids: list[int] | None = Field(None, max_length=dlp_agent_update.MAX_UNITS)


@router.get("/api/dlp/agent-update")
def api_update_overview(tenant: str = Depends(access.tenant),
                        _actor: str = Depends(access.admin)):
    return dlp_agent_update.overview(tenant)


@router.put("/api/dlp/agent-update/window")
def api_update_window(body: WindowBody, tenant: str = Depends(access.tenant),
                      actor: str = Depends(access.admin)):
    try:
        return dlp_agent_update.set_window(tenant, body.window, actor)
    except dlp_agent_update.UpdateError as e:
        raise HTTPException(400, str(e))


@router.post("/api/dlp/agent-update/rollouts")
def api_update_create(body: RolloutBody, tenant: str = Depends(access.tenant),
                      actor: str = Depends(access.admin)):
    try:
        return dlp_agent_update.create(tenant, actor, body.version, body.action, body.stage,
                                       body.pilot_hosts, body.unit_ids, body.note)
    except dlp_agent_update.UpdateError as e:
        raise HTTPException(400, str(e))


@router.put("/api/dlp/agent-update/rollouts/{rid}")
def api_update_change(rid: int, body: RolloutChange, tenant: str = Depends(access.tenant),
                      actor: str = Depends(access.admin)):
    try:
        return dlp_agent_update.change(tenant, rid, actor, body.status, body.stage,
                                       body.pilot_hosts, body.unit_ids)
    except dlp_agent_update.NotFound as e:
        raise HTTPException(404, str(e))
    except dlp_agent_update.UpdateError as e:
        raise HTTPException(400, str(e))


@router.get("/api/dlp/agent/update/package/{name}")
def api_update_package(name: str, request: Request, tok: dict = Depends(_agent_token)):
    _rate(tok, 1)
    path = dlp_agent_update.package_path(name)
    if path is None:
        raise HTTPException(404, "paket tidak ada")
    size = os.path.getsize(path)
    start, end, status = 0, size - 1, 200
    rng = request.headers.get("range", "").strip()
    if rng:
        m = _RANGE.match(rng)
        if not m or int(m.group(1)) >= size:
            return Response(status_code=416, headers={"Content-Range": "bytes */%d" % size})
        start = int(m.group(1))
        if m.group(2):
            end = min(size - 1, int(m.group(2)))
        if end < start:
            return Response(status_code=416, headers={"Content-Range": "bytes */%d" % size})
        status = 206

    def body():
        with open(path, "rb") as f:
            f.seek(start)
            left = end - start + 1
            while left > 0:
                chunk = f.read(min(CHUNK, left))
                if not chunk:
                    break
                left -= len(chunk)
                yield chunk

    headers = {"Accept-Ranges": "bytes", "Content-Length": str(end - start + 1),
               "Cache-Control": "no-store"}
    if status == 206:
        headers["Content-Range"] = "bytes %d-%d/%d" % (start, end, size)
    return StreamingResponse(body(), status_code=status, headers=headers,
                             media_type="application/octet-stream")
