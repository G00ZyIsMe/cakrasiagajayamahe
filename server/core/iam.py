"""Organisation units and positions on top of the login roles (CAKRA-28).

A login role (auth.VALID_ROLES) says what a person may do in the dashboard. A unit
and a position say where the person sits in the organisation, which is what the
privileged access approvals (pam_access) need:

  unit      e.g. "Unit Siber 1", optionally under a parent unit, per tenant
  position  e.g. Paunit, PNS, Danunit, Dantim, per tenant. Nothing in the code knows
            these names: a position has two flags that the approval chain reads,
              can_request    holder may ask for access to a server
              approve_layer  0 none, 1 first approval layer, 2 second approval layer

Each user has at most one unit and one position (iam_assignments). A new tenant
gets the four positions the client named (DEFAULT_POSITIONS); admins can rename,
add and delete them.

Every change is in the secure audit log (IAM_*).

CAKRA-50 (security review M1, option c): an admin can give approver positions to
accounts they control and approve their own requests through them. That is not
blocked; instead every change that makes someone an approver, stops it, moves an
approver to another unit or another layer is kept in iam_approver_changes and shown
on the Admin page and in Akses Server > Sesi & Log ("Perubahan penyetuju"). A change
to one's own position or unit, and an approver role given to an account the same
actor created in the last 24 hours, are flagged.
"""
from __future__ import annotations

import re
import time

from fastapi import HTTPException

from . import auth, events, secure_audit, tenancy

DEFAULT_POSITIONS = (
    # code, name, can_request, approve_layer
    ("PAUNIT", "Paunit", 1, 0),
    ("PNS", "PNS", 1, 0),
    ("DANUNIT", "Danunit", 0, 1),
    ("DANTIM", "Dantim", 0, 2),
)
_CODE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
NOT_FOUND = "data tidak ditemukan"


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS iam_units(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              tenant_id TEXT NOT NULL DEFAULT 'default',
              code TEXT NOT NULL,
              name TEXT NOT NULL,
              parent_id INTEGER,
              created_at REAL NOT NULL,
              UNIQUE(tenant_id, code));
            CREATE TABLE IF NOT EXISTS iam_positions(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              tenant_id TEXT NOT NULL DEFAULT 'default',
              code TEXT NOT NULL,
              name TEXT NOT NULL,
              can_request INTEGER NOT NULL DEFAULT 0,
              approve_layer INTEGER NOT NULL DEFAULT 0,
              created_at REAL NOT NULL,
              UNIQUE(tenant_id, code));
            CREATE TABLE IF NOT EXISTS iam_assignments(
              user_id INTEGER PRIMARY KEY,
              unit_id INTEGER,
              position_id INTEGER,
              updated_at REAL NOT NULL,
              updated_by TEXT NOT NULL DEFAULT '');
            CREATE TABLE IF NOT EXISTS iam_seeded(tenant_id TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS iam_approver_changes(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              tenant_id TEXT NOT NULL DEFAULT 'default',
              ts REAL NOT NULL,
              actor TEXT NOT NULL DEFAULT '',
              username TEXT NOT NULL DEFAULT '',
              old_unit TEXT NOT NULL DEFAULT '',
              new_unit TEXT NOT NULL DEFAULT '',
              old_position TEXT NOT NULL DEFAULT '',
              new_position TEXT NOT NULL DEFAULT '',
              old_layer INTEGER NOT NULL DEFAULT 0,
              new_layer INTEGER NOT NULL DEFAULT 0,
              cause TEXT NOT NULL DEFAULT 'assign',
              self_change INTEGER NOT NULL DEFAULT 0,
              new_account INTEGER NOT NULL DEFAULT 0);
            CREATE INDEX IF NOT EXISTS idx_iam_approver_changes
              ON iam_approver_changes(tenant_id, ts);
            """
        )


def _audit(actor: str, action: str, tenant: str, **detail) -> None:
    secure_audit.append(actor, action, {"tenant": tenant, **detail},
                        target=str(detail.get("user") or detail.get("code") or ""))


def ensure_defaults(tenant: str) -> None:
    """The four positions the client named, once per tenant (deleting them sticks)."""
    with events.db(write=True) as c:
        if c.execute("SELECT 1 FROM iam_seeded WHERE tenant_id=?", (tenant,)).fetchone():
            return
        c.execute("INSERT INTO iam_seeded(tenant_id) VALUES(?)", (tenant,))
        now = time.time()
        for code, name, req, layer in DEFAULT_POSITIONS:
            c.execute("INSERT OR IGNORE INTO iam_positions(tenant_id,code,name,can_request,"
                      "approve_layer,created_at) VALUES(?,?,?,?,?,?)",
                      (tenant, code, name, req, layer, now))


def _clean_code(code: str) -> str:
    code = str(code or "").strip()
    if not _CODE.fullmatch(code):
        raise HTTPException(400, "kode hanya huruf, angka, titik, garis bawah atau minus (maks 40)")
    return code.upper()


def _clean_name(name: str) -> str:
    name = " ".join(str(name or "").split())
    if not name or len(name) > 120:
        raise HTTPException(400, "nama wajib diisi (maks 120 karakter)")
    return name


# ── units ─────────────────────────────────────────────────────────────────
def list_units(tenant: str) -> list[dict]:
    with events.db() as c:
        rows = c.execute(
            "SELECT u.*, (SELECT COUNT(*) FROM iam_assignments a WHERE a.unit_id=u.id) AS members "
            "FROM iam_units u WHERE tenant_id=? ORDER BY name", (tenant,)).fetchall()
    return [dict(r) for r in rows]


def get_unit(tenant: str, unit_id) -> dict:
    with events.db() as c:
        row = c.execute("SELECT * FROM iam_units WHERE id=? AND tenant_id=?",
                        (unit_id, tenant)).fetchone()
    if not row:
        raise HTTPException(404, NOT_FOUND)
    return dict(row)


def _check_parent(tenant: str, unit_id: int | None, parent_id) -> int | None:
    if parent_id in (None, "", 0):
        return None
    parent = get_unit(tenant, int(parent_id))
    if unit_id is not None and (parent["id"] == unit_id or unit_id in ancestors(parent["id"])):
        raise HTTPException(400, "unit induk tidak boleh unit itu sendiri atau sub-unitnya")
    return parent["id"]


def create_unit(tenant: str, code: str, name: str, parent_id=None, actor: str = "") -> dict:
    code, name = _clean_code(code), _clean_name(name)
    parent = _check_parent(tenant, None, parent_id)
    try:
        with events.db() as c:
            cur = c.execute("INSERT INTO iam_units(tenant_id,code,name,parent_id,created_at) "
                            "VALUES(?,?,?,?,?)", (tenant, code, name, parent, time.time()))
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(409, "kode unit sudah dipakai")
        raise
    _audit(actor, "IAM_UNIT_CREATE", tenant, code=code, name=name, parent_id=parent)
    return get_unit(tenant, cur.lastrowid)


def update_unit(tenant: str, unit_id: int, name: str | None = None, parent_id=False,
                actor: str = "") -> dict:
    unit = get_unit(tenant, unit_id)
    name = _clean_name(name) if name is not None else unit["name"]
    parent = unit["parent_id"] if parent_id is False else _check_parent(tenant, unit_id, parent_id)
    with events.db() as c:
        c.execute("UPDATE iam_units SET name=?, parent_id=? WHERE id=?", (name, parent, unit_id))
    _audit(actor, "IAM_UNIT_UPDATE", tenant, code=unit["code"], name=name, parent_id=parent)
    return get_unit(tenant, unit_id)


def delete_unit(tenant: str, unit_id: int, actor: str = "") -> None:
    unit = get_unit(tenant, unit_id)
    with events.db(write=True) as c:
        used = c.execute("SELECT (SELECT COUNT(*) FROM iam_assignments WHERE unit_id=?)"
                         " + (SELECT COUNT(*) FROM iam_units WHERE parent_id=?)",
                         (unit_id, unit_id)).fetchone()[0]
        try:
            used += c.execute("SELECT COUNT(*) FROM pam_targets WHERE unit_id=?",
                              (unit_id,)).fetchone()[0]
        except Exception:  # pam_access not initialised
            pass
        try:  # CAKRA-54: web DLP tokens of this department
            used += c.execute("SELECT COUNT(*) FROM dlp_ingest_tokens WHERE dept_unit_id=?",
                              (unit_id,)).fetchone()[0]
        except Exception:  # dlp not initialised
            pass
        if used:
            raise HTTPException(409, "unit masih dipakai anggota, sub-unit, server atau token web DLP")
        c.execute("DELETE FROM iam_units WHERE id=?", (unit_id,))
    _audit(actor, "IAM_UNIT_DELETE", tenant, code=unit["code"])


def ancestors(unit_id: int | None) -> list[int]:
    """Parent, grandparent, ... of a unit (cycle safe)."""
    out: list[int] = []
    with events.db() as c:
        while unit_id is not None and unit_id not in out and len(out) < 50:
            row = c.execute("SELECT parent_id FROM iam_units WHERE id=?", (unit_id,)).fetchone()
            unit_id = row["parent_id"] if row else None
            if unit_id is not None:
                out.append(unit_id)
    return out


def covers(upper: int | None, unit_id: int | None) -> bool:
    """True when `upper` is `unit_id` itself or one of its parents."""
    return upper is not None and unit_id is not None and (
        upper == unit_id or upper in ancestors(unit_id))


# ── positions ─────────────────────────────────────────────────────────────
def list_positions(tenant: str) -> list[dict]:
    ensure_defaults(tenant)
    with events.db() as c:
        rows = c.execute(
            "SELECT p.*, (SELECT COUNT(*) FROM iam_assignments a WHERE a.position_id=p.id) AS members "
            "FROM iam_positions p WHERE tenant_id=? ORDER BY approve_layer, name", (tenant,)).fetchall()
    return [dict(r) for r in rows]


def get_position(tenant: str, position_id) -> dict:
    with events.db() as c:
        row = c.execute("SELECT * FROM iam_positions WHERE id=? AND tenant_id=?",
                        (position_id, tenant)).fetchone()
    if not row:
        raise HTTPException(404, NOT_FOUND)
    return dict(row)


def _flags(can_request, approve_layer) -> tuple[int, int]:
    layer = int(approve_layer or 0)
    if layer not in (0, 1, 2):
        raise HTTPException(400, "lapisan persetujuan harus 0, 1 atau 2")
    return int(bool(can_request)), layer


def create_position(tenant: str, code: str, name: str, can_request=False, approve_layer=0,
                    actor: str = "") -> dict:
    ensure_defaults(tenant)
    code, name = _clean_code(code), _clean_name(name)
    req, layer = _flags(can_request, approve_layer)
    try:
        with events.db() as c:
            cur = c.execute("INSERT INTO iam_positions(tenant_id,code,name,can_request,approve_layer,"
                            "created_at) VALUES(?,?,?,?,?,?)",
                            (tenant, code, name, req, layer, time.time()))
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(409, "kode jabatan sudah dipakai")
        raise
    _audit(actor, "IAM_POSITION_CREATE", tenant, code=code, name=name, can_request=req,
           approve_layer=layer)
    return get_position(tenant, cur.lastrowid)


def update_position(tenant: str, position_id: int, name: str | None = None, can_request=None,
                    approve_layer=None, actor: str = "") -> dict:
    pos = get_position(tenant, position_id)
    name = _clean_name(name) if name is not None else pos["name"]
    req, layer = _flags(pos["can_request"] if can_request is None else can_request,
                        pos["approve_layer"] if approve_layer is None else approve_layer)
    holders = _holders(position_id) if layer != pos["approve_layer"] else []
    before = {uid: profile(uid) for uid in holders}
    with events.db() as c:
        c.execute("UPDATE iam_positions SET name=?, can_request=?, approve_layer=? WHERE id=?",
                  (name, req, layer, position_id))
    for uid in holders:
        user = auth.get_user_by_id(uid)
        if user:
            _note_approver_change(tenant, actor, user, before[uid], profile(uid), "position")
    _audit(actor, "IAM_POSITION_UPDATE", tenant, code=pos["code"], name=name, can_request=req,
           approve_layer=layer)
    return get_position(tenant, position_id)


def delete_position(tenant: str, position_id: int, actor: str = "") -> None:
    pos = get_position(tenant, position_id)
    with events.db(write=True) as c:
        if c.execute("SELECT 1 FROM iam_assignments WHERE position_id=?", (position_id,)).fetchone():
            raise HTTPException(409, "jabatan masih dipakai anggota")
        c.execute("DELETE FROM iam_positions WHERE id=?", (position_id,))
    _audit(actor, "IAM_POSITION_DELETE", tenant, code=pos["code"])


# ── assignments ───────────────────────────────────────────────────────────
def _tenant_user(tenant: str, user_id: int) -> dict:
    user = auth.get_user_by_id(user_id)
    if not user or (user.get("tenant_id") or tenancy.DEFAULT_TENANT) != tenant:
        raise HTTPException(404, NOT_FOUND)
    return user


def assign(tenant: str, user_id: int, unit_id=None, position_id=None, actor: str = "") -> dict:
    user = _tenant_user(tenant, user_id)
    unit = get_unit(tenant, int(unit_id)) if unit_id not in (None, "", 0) else None
    pos = get_position(tenant, int(position_id)) if position_id not in (None, "", 0) else None
    before = profile(user_id)
    with events.db() as c:
        c.execute("INSERT INTO iam_assignments(user_id,unit_id,position_id,updated_at,updated_by) "
                  "VALUES(?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET unit_id=excluded.unit_id, "
                  "position_id=excluded.position_id, updated_at=excluded.updated_at, "
                  "updated_by=excluded.updated_by",
                  (user_id, unit and unit["id"], pos and pos["id"], time.time(), actor))
    after = profile(user_id)
    _audit(actor, "IAM_ASSIGN", tenant, user=user["username"],
           unit=unit and unit["code"], position=pos and pos["code"],
           old_unit=before["unit_code"] or None, old_position=before["position_code"] or None)
    change = _note_approver_change(tenant, actor, user, before, after, "assign")
    return {**after, "approver_change": change}


# ── approver changes (CAKRA-50) ───────────────────────────────────────────
NEW_ACCOUNT_S = 24 * 3600


def _holders(position_id: int) -> list[int]:
    with events.db() as c:
        return [r["user_id"] for r in c.execute(
            "SELECT user_id FROM iam_assignments WHERE position_id=?", (position_id,)).fetchall()]


def is_approver_change(before: dict, after: dict) -> bool:
    """Someone becomes an approver, stops being one, or stays one in another unit or
    on another layer. Moving a non-approver, or renaming, is not."""
    was, now = int(before.get("approve_layer") or 0), int(after.get("approve_layer") or 0)
    if not was and not now:
        return False
    return was != now or before.get("unit_id") != after.get("unit_id")


def _created_by(actor: str, username: str, since: float) -> bool:
    """True when `actor` created the account `username` after `since` (audit log)."""
    if not actor:
        return False
    try:
        with events.db() as c:
            row = c.execute(
                "SELECT 1 FROM audit_log WHERE action='user_created' AND LOWER(actor)=? "
                "AND LOWER(COALESCE(target,''))=? AND ts>=? LIMIT 1",
                (actor.lower(), username.lower(), since)).fetchone()
    except Exception:  # audit table not there (bare unit tests)
        return False
    return bool(row)


def _note_approver_change(tenant: str, actor: str, user: dict, before: dict, after: dict,
                          cause: str) -> dict | None:
    if not is_approver_change(before, after):
        return None
    now = time.time()
    username = user["username"]
    self_change = int(bool(actor) and actor.lower() == username.lower())
    new_account = int(bool(after.get("approve_layer")) and not self_change
                      and _created_by(actor, username, now - NEW_ACCOUNT_S))
    row = {"tenant_id": tenant, "ts": now, "actor": actor or "", "username": username,
           "old_unit": before.get("unit_name") or "", "new_unit": after.get("unit_name") or "",
           "old_position": before.get("position_name") or "",
           "new_position": after.get("position_name") or "",
           "old_layer": int(before.get("approve_layer") or 0),
           "new_layer": int(after.get("approve_layer") or 0),
           "cause": cause, "self_change": self_change, "new_account": new_account}
    with events.db() as c:
        cur = c.execute("INSERT INTO iam_approver_changes(%s) VALUES(%s)" % (
            ",".join(row), ",".join("?" * len(row))), tuple(row.values()))
    return {"id": cur.lastrowid, **row}


def approver_changes(tenant: str, days: int = 30, limit: int = 200) -> list[dict]:
    """Approver changes of a tenant, newest first (Admin page, Akses > Sesi & Log)."""
    days = max(1, min(int(days or 30), 365))
    limit = max(1, min(int(limit or 200), 1000))
    with events.db() as c:
        rows = c.execute("SELECT * FROM iam_approver_changes WHERE tenant_id=? AND ts>=? "
                         "ORDER BY ts DESC, id DESC LIMIT ?",
                         (tenant, time.time() - days * 86400, limit)).fetchall()
    return [dict(r) for r in rows]


def profile(user_id: int) -> dict:
    """Unit and position of a user, with the flags the approval chain uses."""
    with events.db() as c:
        row = c.execute(
            "SELECT a.unit_id, a.position_id, u.name AS unit_name, u.code AS unit_code, "
            "p.name AS position_name, p.code AS position_code, "
            "COALESCE(p.can_request,0) AS can_request, COALESCE(p.approve_layer,0) AS approve_layer "
            "FROM iam_assignments a LEFT JOIN iam_units u ON u.id=a.unit_id "
            "LEFT JOIN iam_positions p ON p.id=a.position_id WHERE a.user_id=?",
            (user_id,)).fetchone()
    base = {"user_id": user_id, "unit_id": None, "position_id": None, "unit_name": "",
            "unit_code": "", "position_name": "", "position_code": "", "can_request": 0,
            "approve_layer": 0}
    return {**base, **({k: row[k] for k in row.keys()} if row else {})}


def list_members(tenant: str) -> list[dict]:
    """Users of a tenant with unit and position (for the admin screen and users.html)."""
    out = []
    for u in auth.list_users(tenant):
        p = profile(int(u["id"]))
        out.append({"id": u["id"], "username": u["username"], "full_name": u.get("full_name") or "",
                    "role": u["role"], "is_active": u["is_active"],
                    **{k: p[k] for k in ("unit_id", "position_id", "unit_name", "position_name",
                                         "can_request", "approve_layer")}})
    return out


def approvers(tenant: str, unit_id: int | None, layer: int) -> list[dict]:
    """Active users who may approve `layer` for someone in `unit_id`: position with
    that layer, sitting in the same unit or a parent unit."""
    if unit_id is None:
        return []
    units = [unit_id, *ancestors(unit_id)]
    with events.db() as c:
        rows = c.execute(
            "SELECT us.id, us.username, us.full_name, a.unit_id FROM iam_assignments a "
            "JOIN iam_positions p ON p.id=a.position_id JOIN users us ON us.id=a.user_id "
            "WHERE p.approve_layer=? AND p.tenant_id=? AND us.is_active=1 AND us.tenant_id=? "
            "AND a.unit_id IN (%s) ORDER BY us.username" % ",".join("?" * len(units)),
            (layer, tenant, tenant, *units)).fetchall()
    return [dict(r) for r in rows]
