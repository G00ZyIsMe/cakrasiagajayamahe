"""Who may call what (T16) and for which tenant (T15): dependencies for app.py.

Roles
  READ   every staff role; role `user` only has its own pages (/my, /auth, /api/me)
  CASE   incident and investigation work: everyone in READ except the auditor
  FLOW   SOAR and DLP playbooks (operator and up, plus supervisor)
  OPS    everything that changes the platform, an endpoint or a server
  ADMIN  users and platform settings

Tenants
  A user belongs to one tenant (users.tenant_id); only a superadmin may pick
  another one, with X-Garuda-Tenant or ?tenant=. Anybody else asking for a
  foreign tenant gets 403, never silently their own data.
  Fleet, EDR, C2, SOAR definitions, the audit trail and so on have no tenant
  column. They belong to the installation itself: `*_platform` dependencies
  require the default tenant (or superadmin).

Every dependency here carries `cakra_access`; test_access fails for a new route
that has none and is not on its allowlist.
"""
from __future__ import annotations

from fastapi import Depends, Header, HTTPException
from starlette.requests import HTTPConnection

from . import auth, events, tenancy

ADMIN = ("superadmin", "admin")
OPS = (*ADMIN, "operator")
FLOW = (*OPS, "supervisor")
CASE = (*FLOW, "investigator")
READ = (*CASE, "auditor")

FORBIDDEN = "Akses ditolak: role tidak berwenang"
FOREIGN = "Akses ditolak: tenant tidak diizinkan"


def current(authorization: str = Header(default="")) -> dict:
    """{id, username, role, tenant_id} of the caller, or 401."""
    return auth.identity(authorization)


def is_super(who: dict) -> bool:
    return who.get("role") == "superadmin"


def on_platform(who: dict) -> bool:
    return is_super(who) or who.get("tenant_id") == tenancy.DEFAULT_TENANT


def check(who: dict, roles: tuple, platform: bool = False) -> str:
    if who.get("role") not in roles:
        raise HTTPException(403, FORBIDDEN)
    if platform and not on_platform(who):
        raise HTTPException(403, FOREIGN)
    return who["username"]


def require(*roles: str, platform: bool = False):
    def dependency(who: dict = Depends(current)) -> str:
        return check(who, roles, platform)

    dependency.cakra_access = {"roles": roles, "platform": platform}
    return dependency


read, read_platform = require(*READ), require(*READ, platform=True)
case, case_platform = require(*CASE), require(*CASE, platform=True)
ops, ops_platform = require(*OPS), require(*OPS, platform=True)
flow, flow_platform = require(*FLOW), require(*FLOW, platform=True)
admin, admin_platform = require(*ADMIN), require(*ADMIN, platform=True)
superadmin = require("superadmin")


# ── tenant of a request ───────────────────────────────────────────────────
def pick_tenant(who: dict, conn: HTTPConnection, default: str | None) -> str | None:
    asked = [tenancy.normalize(v) for v in (conn.query_params.get("tenant"),
                                            conn.headers.get("x-garuda-tenant"))
             if str(v or "").strip()]
    if is_super(who):
        return asked[0] if asked else default
    own = who["tenant_id"]
    if any(a != own for a in asked):
        raise HTTPException(403, FOREIGN)
    return own


def tenant(conn: HTTPConnection, who: dict = Depends(current)) -> str:
    """Tenant to work in. A superadmin who names none works in `default`."""
    return pick_tenant(who, conn, tenancy.DEFAULT_TENANT)


def tenant_or_all(conn: HTTPConnection, who: dict = Depends(current)) -> str | None:
    """Like tenant(), but None (no filter) for a superadmin who names none."""
    return pick_tenant(who, conn, None)


tenant.cakra_tenant = tenant_or_all.cakra_tenant = True

# Where the tenant of a row addressed by id is found.
_ROW_TENANT = {
    "detection": "SELECT tenant_id FROM siem_detections WHERE id=?",
    "dlp_event": "SELECT tenant_id FROM siem_events WHERE id=?",
    "incident": "SELECT tenant_id FROM siem_incidents WHERE id=?",
    "source": "SELECT tenant_id FROM siem_sources WHERE id=?",
    "hunt": "SELECT tenant_id FROM hunt_saved WHERE id=?",
    "observable": "SELECT i.tenant_id FROM case_observables x "
                  "JOIN siem_incidents i ON i.id=x.incident_id WHERE x.id=?",
    "evidence": "SELECT i.tenant_id FROM case_evidence x "
                "JOIN siem_incidents i ON i.id=x.incident_id WHERE x.id=?",
    "remote_agent": "SELECT tenant_id FROM remote_agents WHERE agent_id=?",
    "remote_session": "SELECT tenant_id FROM remote_sessions WHERE id=?",
}


def owns(who: dict, kind: str, row_id) -> bool:
    """False only when the row exists and belongs to another tenant."""
    if is_super(who):
        return True
    with events.db() as c:
        row = c.execute(_ROW_TENANT[kind], (row_id,)).fetchone()
    return row is None or (row["tenant_id"] or tenancy.DEFAULT_TENANT) == who["tenant_id"]


def own_row(kind: str, param: str):
    """404 for a row of another tenant: do not tell that it exists."""
    def dependency(conn: HTTPConnection, who: dict = Depends(current)) -> None:
        if not owns(who, kind, conn.path_params[param]):
            raise HTTPException(404, "data tidak ditemukan")

    dependency.cakra_tenant = True
    return Depends(dependency)


# ── pages ─────────────────────────────────────────────────────────────────
PAGE_ROLES = {"admin": ADMIN, "users": ADMIN, "akses": (*READ, "user"),  # akses: CAKRA-29
              "pengaturan": ADMIN,  # CAKRA-35
              "panduan": (*READ, "user")}  # CAKRA-42: the user guide, every role


def page_allowed(who: dict, path: str) -> bool:
    name = path.strip("/").removesuffix(".html")
    return who.get("role") in PAGE_ROLES.get(name, READ)
