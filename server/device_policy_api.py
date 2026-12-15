"""CAKRA-63: routes for USB device control.

Panel (session, Pengaturan > Kontrol USB):
  GET    /api/dlp/device-policies                      read
  POST   /api/dlp/device-policies                      admin
  PUT    /api/dlp/device-policies/{policy_id}/state    admin
  DELETE /api/dlp/device-policies/{policy_id}          admin
  PUT    /api/dlp/device-policies/hosts/{host}/unit    admin
  GET    /api/dlp/api-keys                             admin
  POST   /api/dlp/api-keys                             admin
  DELETE /api/dlp/api-keys/{key_id}                    admin

External REST API (header X-Cakra-Api-Key, docs/API-KEBIJAKAN-USB.md):
  GET  /api/v1/policies                    policy:read
  GET  /api/v1/policies/{policy_id}        policy:read
  POST /api/v1/policies/{policy_id}/enable  policy:write
  POST /api/v1/policies/{policy_id}/disable policy:write
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from .core import access, auth, dlp_device_policy as ddp, secure_audit

router = APIRouter()


def _err(e: Exception):
    if isinstance(e, ddp.NotFound):
        raise HTTPException(404, str(e))
    raise HTTPException(400, str(e))


# ── panel ─────────────────────────────────────────────────────────────────
class DevicePolicyBody(BaseModel):
    name: str
    action: str = "block"
    scope: str = "tenant"
    unit_id: int | None = None
    host: str = ""
    enabled: bool = False
    policy_id: str = ""
    reason: str = ""


class StateBody(BaseModel):
    enabled: bool
    reason: str = ""


class HostUnitBody(BaseModel):
    unit_id: int | None = None


class ApiKeyBody(BaseModel):
    name: str
    scopes: list[str]
    rate_per_min: int = ddp.RATE_DEFAULT


@router.get("/api/dlp/device-policies")
def panel_list(tenant: str = Depends(access.tenant), _actor: str = Depends(access.read)):
    from .core import dlp_token_bind
    return {**ddp.listing(tenant), "hosts": ddp.hosts(tenant),
            "units": dlp_token_bind.units(tenant), "history": ddp.history(tenant, limit=30)}


@router.post("/api/dlp/device-policies")
def panel_create(body: DevicePolicyBody, tenant: str = Depends(access.tenant),
                 actor: str = Depends(access.admin)):
    try:
        return ddp.create(tenant, actor, body.name, body.action, body.scope, body.unit_id,
                          body.host, body.enabled, body.policy_id, body.reason)
    except ddp.DevicePolicyError as e:
        _err(e)


@router.put("/api/dlp/device-policies/{policy_id}/state")
def panel_state(policy_id: str, body: StateBody, tenant: str = Depends(access.tenant),
                actor: str = Depends(access.admin)):
    try:
        return ddp.set_enabled(tenant, policy_id, body.enabled, actor, body.reason)
    except ddp.DevicePolicyError as e:
        _err(e)


@router.delete("/api/dlp/device-policies/{policy_id}")
def panel_delete(policy_id: str, reason: str = "", tenant: str = Depends(access.tenant),
                 actor: str = Depends(access.admin)):
    try:
        return ddp.delete(tenant, policy_id, actor, reason)
    except ddp.DevicePolicyError as e:
        _err(e)


@router.put("/api/dlp/device-policies/hosts/{host}/unit")
def panel_host_unit(host: str, body: HostUnitBody, tenant: str = Depends(access.tenant),
                    actor: str = Depends(access.admin)):
    try:
        return ddp.set_host_unit(tenant, host, body.unit_id, actor)
    except ddp.DevicePolicyError as e:
        _err(e)


@router.get("/api/dlp/api-keys")
def panel_keys(tenant: str = Depends(access.tenant), _actor: str = Depends(access.admin)):
    return {"ok": True, "keys": ddp.list_keys(tenant), "scopes": list(ddp.API_SCOPES),
            "rate_bounds": list(ddp.RATE_BOUNDS), "rate_default": ddp.RATE_DEFAULT}


@router.post("/api/dlp/api-keys")
def panel_key_create(body: ApiKeyBody, tenant: str = Depends(access.tenant),
                     actor: str = Depends(access.admin)):
    try:
        return ddp.create_key(tenant, actor, body.name, body.scopes, body.rate_per_min)
    except ddp.DevicePolicyError as e:
        _err(e)


@router.delete("/api/dlp/api-keys/{key_id}")
def panel_key_revoke(key_id: int, tenant: str = Depends(access.tenant),
                     actor: str = Depends(access.admin)):
    try:
        return ddp.revoke_key(tenant, key_id, actor)
    except ddp.DevicePolicyError as e:
        _err(e)


# ── external REST API ─────────────────────────────────────────────────────
# Wrong keys per client IP: progressive lockout, like the login.
_bad_keys = auth._Limiter(base=2, cap=300, free=10)


def _ip(request: Request) -> str:
    return request.client.host if request.client else ""


def _api_key(scope: str):
    def dependency(request: Request) -> dict:
        ip = _ip(request)
        if _bad_keys.blocked(ip):
            raise HTTPException(429, "terlalu banyak kunci API salah; coba lagi nanti",
                                headers={"Retry-After": "60"})
        try:
            key = ddp.authenticate(request.headers.get("x-cakra-api-key", ""), scope, ip)
        except ddp.ApiKeyError as e:
            if e.status == 401:
                _bad_keys.fail(ip)
            headers = {"Retry-After": str(e.retry_after)} if e.retry_after else None
            raise HTTPException(e.status, str(e), headers=headers)
        _bad_keys.reset(ip)
        key["ip"] = ip
        return key
    dependency.cakra_api_scope = scope
    return dependency


_read, _write = _api_key("policy:read"), _api_key("policy:write")


class ApiStateBody(BaseModel):
    reason: str = ""


def _read_audit(key: dict, request: Request, status: int = 200) -> None:
    secure_audit.record_access(key["actor"], request.method, request.url.path, status,
                               str(request.url.query)[:300], ip=key.get("ip", ""),
                               user_agent=request.headers.get("user-agent", "")[:300])


@router.get("/api/v1/policies")
def api_list(request: Request, key: dict = Depends(_read)):
    out = ddp.listing(key["tenant"])
    _read_audit(key, request)
    return out


@router.get("/api/v1/policies/{policy_id}")
def api_get(policy_id: str, request: Request, key: dict = Depends(_read)):
    try:
        out = ddp.get_policy(key["tenant"], policy_id)
    except ddp.DevicePolicyError as e:
        _read_audit(key, request, 404)
        _err(e)
    _read_audit(key, request)
    return out


def _toggle(policy_id: str, on: bool, body: ApiStateBody | None, key: dict):
    try:
        return ddp.set_enabled(key["tenant"], policy_id, on, key["actor"],
                               (body.reason if body else "") or "", via="api", key_id=key["id"])
    except ddp.DevicePolicyError as e:
        secure_audit.append(key["actor"], "DLP_DEVICE_POLICY_TOGGLE_REFUSED",
                            {"tenant": key["tenant"], "policy_id": str(policy_id)[:64],
                             "enabled": on, "via": "api", "key_id": key["id"],
                             "error": str(e)[:200]},
                            target="dlp_device_policy:%s/%s" % (key["tenant"], str(policy_id)[:64]),
                            ip=key.get("ip", ""))
        _err(e)


@router.post("/api/v1/policies/{policy_id}/enable")
def api_enable(policy_id: str, body: ApiStateBody | None = None, key: dict = Depends(_write)):
    return _toggle(policy_id, True, body, key)


@router.post("/api/v1/policies/{policy_id}/disable")
def api_disable(policy_id: str, body: ApiStateBody | None = None, key: dict = Depends(_write)):
    return _toggle(policy_id, False, body, key)

