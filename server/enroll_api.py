"""CAKRA-91: routes for enrollment codes (mass install).

Panel (session, Pengaturan > Koneksi, Super Admin and admin):
  GET    /api/dlp/enroll-codes                      codes of the tenant + recent enrollments
  POST   /api/dlp/enroll-codes                      new code (shown once)
  DELETE /api/dlp/enroll-codes/{cid}                revoke a code
  POST   /api/dlp/tokens/{tid}/allow-reenroll       the PC of this token may enroll again

Installer (no session; the enrollment code in the body is the credential):
  POST   /api/dlp/agent/enroll                      per-PC DLP token (+ remote token)
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .core import access, dlp_enroll

router = APIRouter()
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


class CodeBody(BaseModel):
    name: str = Field("", max_length=120)
    max_pcs: int = 50
    expires_days: int = dlp_enroll.DEFAULT_DAYS
    unit_id: int | None = None
    issue_remote: bool = False
    ring: str = Field("", max_length=64)


class EnrollBody(BaseModel):
    code: str = Field("", max_length=64)
    host: str = Field("", max_length=128)
    os: str = Field("", max_length=128)
    install_key: str = Field("", max_length=160)


@router.get("/api/dlp/enroll-codes")
def api_enroll_codes(tenant: str = Depends(access.tenant), _actor: str = Depends(access.admin)):
    return dlp_enroll.list_codes(tenant)


@router.post("/api/dlp/enroll-codes")
def api_enroll_code_add(body: CodeBody, tenant: str = Depends(access.tenant),
                        actor: str = Depends(access.admin)):
    try:
        out = dlp_enroll.create(tenant, actor, body.name, body.max_pcs, body.expires_days,
                                body.unit_id, body.issue_remote, body.ring)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return JSONResponse(out, headers=NO_STORE)


@router.delete("/api/dlp/enroll-codes/{cid}")
def api_enroll_code_del(cid: int, reason: str = Query("", max_length=200),
                        tenant: str = Depends(access.tenant), actor: str = Depends(access.admin)):
    try:
        return dlp_enroll.revoke(tenant, cid, actor, reason)
    except LookupError:
        raise HTTPException(404, "kode tidak ditemukan")


@router.post("/api/dlp/tokens/{tid}/allow-reenroll")
def api_token_allow_reenroll(tid: int, tenant: str = Depends(access.tenant),
                             actor: str = Depends(access.admin)):
    try:
        return dlp_enroll.allow_reenroll(tenant, tid, actor)
    except LookupError:
        raise HTTPException(404, "token tidak ditemukan")
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.post("/api/dlp/agent/enroll")
def api_agent_enroll(body: EnrollBody, request: Request):
    ip = request.client.host if request.client else ""
    try:
        out = dlp_enroll.enroll(body.code, body.host, body.os, body.install_key, ip,
                                request.headers.get("x-cakra-host", ""))
    except dlp_enroll.EnrollError as e:
        headers = dict(NO_STORE)
        if e.retry_after:
            headers["Retry-After"] = str(e.retry_after)
        return JSONResponse({"ok": False, "detail": e.reason, "reason": e.kind},
                            status_code=e.status, headers=headers)
    return JSONResponse(out, headers=NO_STORE)
