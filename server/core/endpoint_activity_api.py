"""CAKRA-64: routes of endpoint activity (see endpoint_activity.py).

  POST /api/dlp/activity/ingest    agent, X-DLP-Token (endpoint token, bound to the PC)
  GET  /api/dlp/activity           panel, staff roles: filtered page of events
  GET  /api/dlp/activity/facets    panel: filter choices and 24-hour counts
  GET  /api/dlp/activity/export    panel, CASE roles: CSV, audited
  GET  /api/dlp/activity/settings  panel: retention
  PUT  /api/dlp/activity/settings  admin: retention, audited
"""
from __future__ import annotations

import asyncio
import json
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel

from . import access, dlp, dlp_token_bind, endpoint_activity as act, events

router = APIRouter()


def _filters(host: str = "", user: str = "", type: str = "", since: str = "",
             until: str = "", q: str = "") -> dict:
    return {"host": host, "user": user, "type": type, "since": since, "until": until, "q": q}


@router.post("/api/dlp/activity/ingest")
async def activity_ingest(request: Request):
    raw = request.headers.get("x-dlp-token", "").strip()
    if not raw:
        raise HTTPException(401, "X-DLP-Token wajib")
    tok = await asyncio.to_thread(dlp.verify_ingest_token, raw)
    if not tok:
        raise HTTPException(401, "DLP token tidak valid atau sudah dicabut")
    if str(tok.get("channel") or "") != "endpoint":
        raise HTTPException(403, "aktivitas endpoint hanya untuk token agent PC (endpoint)")
    size = request.headers.get("content-length", "")
    if size.isdigit() and int(size) > act.MAX_BODY:
        raise HTTPException(413, "kiriman maksimal %d byte" % act.MAX_BODY)
    body = bytearray()
    async for chunk in request.stream():  # chunked bodies have no content-length
        body += chunk
        if len(body) > act.MAX_BODY:
            raise HTTPException(413, "kiriman maksimal %d byte" % act.MAX_BODY)
    try:
        payload = json.loads(bytes(body) or b"null")
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(400, "body harus JSON") from None
    if not isinstance(payload, dict):
        raise HTTPException(400, 'body harus objek {"events": [...]}')
    evs = payload.get("events")
    n = len(evs) if isinstance(evs, list) else 0
    try:
        act.check_rate(int(tok["id"]), n)
    except act.RateLimited as e:
        raise HTTPException(429, e.detail, headers={"Retry-After": str(e.retry_after)}) from None
    try:
        return await asyncio.to_thread(act.ingest, evs, tok, request.headers.get("x-cakra-host", ""))
    except act.IngestError as e:
        raise HTTPException(400, str(e)) from None
    except (dlp_token_bind.HostMismatch, dlp_token_bind.SharedRefused) as e:
        raise HTTPException(403, str(e)) from None


@router.get("/api/dlp/activity")
def activity_list(f: dict = Depends(_filters), limit: int = 50, offset: int = 0,
                  tenant: str | None = Depends(access.tenant_or_all),
                  _actor: str = Depends(access.read)):
    try:
        return act.search(tenant, f, limit, offset)
    except ValueError as e:
        raise HTTPException(400, str(e)) from None


@router.get("/api/dlp/activity/facets")
def activity_facets(tenant: str | None = Depends(access.tenant_or_all),
                    _actor: str = Depends(access.read)):
    return act.facets(tenant)


@router.get("/api/dlp/activity/export")
def activity_export(f: dict = Depends(_filters),
                    tenant: str | None = Depends(access.tenant_or_all),
                    actor: str = Depends(access.case)):
    try:
        text, n = act.export_csv(tenant, f)
    except ValueError as e:
        raise HTTPException(400, str(e)) from None
    events.audit(actor, "ENDPOINT_ACTIVITY_EXPORT", "%s: %d baris, %s" % (
        tenant or "semua tenant", n, act.describe_filters(f)))
    name = "aktivitas-endpoint-%s.csv" % time.strftime("%Y%m%d-%H%M%S")
    return Response(text, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="%s"' % name,
                             "Cache-Control": "no-store"})


class RetentionBody(BaseModel):
    retention_days: int


@router.get("/api/dlp/activity/settings")
def activity_settings(tenant: str = Depends(access.tenant), _actor: str = Depends(access.read)):
    return act.settings(tenant)


@router.put("/api/dlp/activity/settings")
def activity_settings_set(body: RetentionBody, tenant: str = Depends(access.tenant),
                          actor: str = Depends(access.admin)):
    try:
        return act.set_retention(tenant, body.retention_days, actor)
    except ValueError as e:
        raise HTTPException(400, str(e)) from None
