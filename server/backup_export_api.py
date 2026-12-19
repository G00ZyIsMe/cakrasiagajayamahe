"""CAKRA-31: routes for the backup export (Pengaturan > Cadangan).

  GET    /api/backup/exports                  list, last backup, limits
  GET    /api/backup/exports/estimate         counts and size of a period
  POST   /api/backup/exports                  start: {from, to, scope, password} or
                                               {from, to, scope, generate: true}
  GET    /api/backup/exports/{eid}            status / progress
  GET    /api/backup/exports/{eid}/download   the encrypted zip (no-store, audited)
  DELETE /api/backup/exports/{eid}            remove the archive from the server

Roles: BACKUP_EXPORT_ROLES (default superadmin only; may be widened to admin). A tenant admin exports only
its own tenant; a superadmin may export one tenant or all ("scope": "all").
The password is read from the JSON body by hand (no pydantic model), so a
validation error can never echo it back, and it is never logged or stored.
CAKRA-84 (N13): with "generate": true the server makes a 6-word passphrase and
returns it once in this response (no-store); a typed one must pass
passphrase.check (no common password, no product/tenant/user name, >= 70 bits).
"""
from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse

from fastapi.responses import JSONResponse

from .core import access, backup_export, passphrase, remote_assist, tenancy

router = APIRouter()
NO_STORE = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}


def _who(who: dict) -> dict:
    if who.get("role") not in backup_export.allowed_roles():
        raise HTTPException(403, "Akses ditolak: ekspor cadangan hanya untuk peran %s"
                            % ", ".join(backup_export.allowed_roles()))
    return who


def _scope(who: dict, scope: str, tenant: str | None) -> str | None:
    """Tenant of a new export: None = all tenants (superadmin only)."""
    if access.is_super(who):
        if str(scope or "") == "all":
            return None
        return tenant or tenancy.DEFAULT_TENANT
    return who["tenant_id"]


def _row(who: dict, eid: str) -> dict:
    try:
        row = backup_export.get(eid) if eid else None
        backup_export._file(eid)
    except ValueError:
        row = None
    if not row or (not access.is_super(who) and row["tenant_id"] != who["tenant_id"]):
        raise HTTPException(404, "ekspor tidak ditemukan")
    return row


def _range(start: str, end: str) -> tuple[float, float]:
    try:
        return backup_export.parse_range(start, end)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.get("/api/backup/exports")
def api_backup_list(tenant: str | None = Depends(access.tenant_or_all),
                    _actor: str = Depends(access.admin), who: dict = Depends(access.current)):
    allowed = who.get("role") in backup_export.allowed_roles()
    scope = None if access.is_super(who) else who["tenant_id"]
    return {"ok": True, "can_export": allowed, "roles": list(backup_export.allowed_roles()),
            "exports": backup_export.listing(scope) if allowed else [],
            "last_backup": backup_export.last_backup(scope),
            "busy": backup_export.busy(), "is_super": access.is_super(who),
            "tenant": tenant or tenancy.DEFAULT_TENANT,
            "max_gb": backup_export.max_bytes() // 1024 ** 3,
            "keep_hours": backup_export.keep_hours(),
            "retention_days": remote_assist.artifact_retention_days(),
            "password_min": backup_export.PW_MIN, "max_days": backup_export.MAX_RANGE_DAYS,
            "password_min_bits": passphrase.MIN_BITS, "generated_words": passphrase.WORDS}


def _names(who: dict, tenant: str | None) -> tuple:
    """Names a typed password must not contain."""
    out = [who.get("username") or "", who.get("tenant_id") or "", tenant or ""]
    t = tenancy.get_tenant(tenant) if tenant else None
    if t:
        out.append(t.get("display_name") or "")
    return tuple(x for x in out if x and x != tenancy.DEFAULT_TENANT)


@router.get("/api/backup/exports/estimate")
def api_backup_estimate(request: Request, tenant: str | None = Depends(access.tenant_or_all),
                        _actor: str = Depends(access.admin), who: dict = Depends(access.current)):
    _who(who)
    q = request.query_params
    t0, t1 = _range(q.get("from", ""), q.get("to", ""))
    return {"ok": True, **backup_export.estimate(t0, t1, _scope(who, q.get("scope", ""), tenant))}


@router.post("/api/backup/exports")
async def api_backup_start(request: Request, tenant: str | None = Depends(access.tenant_or_all),
                           actor: str = Depends(access.admin),
                           who: dict = Depends(access.current)):
    _who(who)
    try:
        body = await request.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        raise HTTPException(400, "Isian tidak valid.")
    generated = body.get("generate") is True
    password = passphrase.generate() if generated else body.get("password")
    t0, t1 = _range(body.get("from", ""), body.get("to", ""))
    scope = _scope(who, body.get("scope", ""), tenant)
    names = _names(who, scope)
    problem = backup_export.password_problem(password, names)
    if problem:
        raise HTTPException(400, problem)
    try:
        out = await asyncio.to_thread(backup_export.start, actor, scope, t0, t1, password,
                                      names=names, generated=generated)
        res = {"ok": True, "export": out}
        if generated:   # shown once; the server keeps no copy
            res["password"] = password
            res["password_bits"] = int(passphrase.generated_bits())
        return JSONResponse(res, headers=NO_STORE)
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    finally:
        password = body = res = None  # noqa: F841


@router.get("/api/backup/exports/{eid}")
def api_backup_get(eid: str, tenant: str | None = Depends(access.tenant_or_all),
                   _actor: str = Depends(access.admin), who: dict = Depends(access.current)):
    _who(who)
    return {"ok": True, "export": backup_export.public(_row(who, eid))}


@router.get("/api/backup/exports/{eid}/download")
def api_backup_download(eid: str, request: Request,
                        tenant: str | None = Depends(access.tenant_or_all),
                        actor: str = Depends(access.admin), who: dict = Depends(access.current)):
    _who(who)
    row = _row(who, eid)
    path = backup_export._file(eid)
    if row["status"] != "ready" or not path.is_file():
        raise HTTPException(410 if row["status"] in ("expired", "deleted") else 409,
                            "Arsip tidak tersedia (%s)." % row["status"])
    backup_export.record_download(eid, actor, request.client.host if request.client else "")
    name = "cakra-cadangan_%s_%s_%s.zip" % (
        row["tenant_id"] or "semua", backup_export._day(row["range_from"]),
        backup_export._day(float(row["range_to"]) - 1))
    return FileResponse(path, media_type="application/zip", filename=name, headers=NO_STORE)


@router.delete("/api/backup/exports/{eid}")
def api_backup_delete(eid: str, tenant: str | None = Depends(access.tenant_or_all),
                      actor: str = Depends(access.admin), who: dict = Depends(access.current)):
    _who(who)
    _row(who, eid)
    try:
        return {"ok": True, "export": backup_export.delete(eid, actor)}
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))
