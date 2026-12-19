"""CAKRA-66: routes for the agent uninstall code.

Panel (session, Pengaturan > Koneksi):
  GET  /api/dlp/uninstall                       admin   codes made + recent tries
  POST /api/dlp/tokens/{tid}/uninstall-code      admin   new code for the PC of a token

Agent (header X-DLP-Token of the PC, endpoint channel only):
  POST /api/dlp/agent/uninstall                  check a code online (used up when OK)
  POST /api/dlp/agent/uninstall/report           results of offline checks
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .core import access, dlp, dlp_token_bind, dlp_uninstall

router = APIRouter()


def _rate(tok: dict, n: int = 0) -> None:
    """N5: the same per-token limit as normal ingest."""
    try:
        dlp.check_ingest_rate(int(tok["id"]), n)
    except dlp.RateLimitError as e:
        raise HTTPException(429, e.detail, headers={"Retry-After": str(e.retry_after)})


def _agent_token(request: Request) -> dict:
    raw = request.headers.get("x-dlp-token", "").strip()
    tok = dlp.verify_ingest_token(raw) if raw else None
    if not tok:
        raise HTTPException(401, "DLP token tidak valid atau sudah dicabut")
    if str(tok.get("channel") or "") != "endpoint":
        raise HTTPException(403, "token ini untuk channel %s, bukan endpoint" % tok.get("channel"))
    try:
        dlp_token_bind.check_shared(tok)
    except dlp_token_bind.SharedRefused as e:
        raise HTTPException(403, str(e))
    return tok


class IssueBody(BaseModel):
    reason: str = Field("", max_length=200)
    hours: int = dlp_uninstall.CODE_HOURS


class CheckBody(BaseModel):
    code: str = Field("", max_length=64)
    user: str = Field("", max_length=128)


class ReportBody(BaseModel):
    items: list[dict] = Field(default_factory=list, max_length=50)


@router.get("/api/dlp/uninstall")
def api_uninstall_overview(tenant: str = Depends(access.tenant),
                           _actor: str = Depends(access.admin)):
    return dlp_uninstall.overview(tenant)


@router.post("/api/dlp/tokens/{tid}/uninstall-code")
def api_uninstall_issue(tid: int, body: IssueBody, tenant: str = Depends(access.tenant),
                        actor: str = Depends(access.admin)):
    try:
        return dlp_uninstall.issue(tenant, tid, actor, body.reason, body.hours)
    except dlp_uninstall.UninstallError as e:
        raise HTTPException(400, str(e))


@router.post("/api/dlp/agent/uninstall")
def api_uninstall_check(body: CheckBody, request: Request, tok: dict = Depends(_agent_token)):
    _rate(tok, 1)
    try:
        return dlp_uninstall.verify(tok, request.headers.get("x-cakra-host", ""), body.code,
                                    body.user)
    except dlp_token_bind.HostMismatch as e:
        raise HTTPException(403, str(e))
    except dlp_uninstall.CodeRefused as e:
        # `refused`: the agent tells "wrong code" (stop) apart from "panel away" (offline check)
        return JSONResponse({"ok": False, "refused": True, "detail": e.reason}, e.status)


@router.post("/api/dlp/agent/uninstall/report")
def api_uninstall_report(body: ReportBody, request: Request, tok: dict = Depends(_agent_token)):
    _rate(tok, len(body.items))
    try:
        return dlp_uninstall.report(tok, request.headers.get("x-cakra-host", ""), body.items)
    except dlp_token_bind.HostMismatch as e:
        raise HTTPException(403, str(e))
    except dlp_uninstall.CodeRefused as e:
        raise HTTPException(e.status, e.reason)
