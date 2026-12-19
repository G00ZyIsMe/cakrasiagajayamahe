"""CAKRA-63: USB device control from the web, and a REST API for other systems.

The client's own web is the management point. An admin (in Pengaturan > Kontrol
USB) or another system (through the REST API with its own key) turns a USB policy
on or off; the agents pull it with the config and apply it.

A policy is one rule: `block` (no file may be written to removable USB) or `allow`
(an exception), for one scope:

- `tenant`: every PC of the tenant;
- `unit`: the PCs of one department (iam unit). Which PC is in which department is
  set here (an endpoint token has no department);
- `host`: one PC.

On one PC the most specific enabled policy wins (PC before department before
tenant), so "turn USB on for PC-07 only" is an `allow` policy for that PC while
the tenant-wide `block` stays on.

Delivery: the policies that apply to the PC asking are sent as a signed policy set
in the format of the agent policy engine (Rangga, agent 2.7.0, policy_engine.py
verify_policy_set): ``{"policies": [...], "version": n, "signature": b64}``, where
the signature is RS256 (PKCS#1 v1.5, SHA-256) over the canonical JSON of
``{"policies", "version"}``, made with the same server key as the CAKRA-35 policy
and the playbooks (so the installer's -PolicyKeyPin covers it). The set goes in a
new key, ``policy_set``, of GET /api/dlp/agent/config; agents up to 2.6.x ignore it.
The version is one number per tenant that goes up on every change, so an agent can
refuse an older set (replay). A tenant that never made a USB policy sends no set.

API keys (``cks_…``): made and revoked by a tenant admin, shown once, stored as a
SHA-256 hash, scoped (policy:read, policy:write) and rate limited per key. Every
call that changes something is written to the audit chain with the key, the
policy, and the value before and after.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
import time
from collections import OrderedDict, deque

from . import dlp_playbooks, dlp_token_bind, events, secure_audit, tenancy

SCHEMA = 1
ACTIONS = ("block", "allow")
SCOPES = ("tenant", "unit", "host")
# Rangga's engine: lowest priority number first. The most specific scope wins.
PRIORITY = {"host": 10, "unit": 20, "tenant": 30}
MAX_POLICIES = 500              # per tenant
POLICY_VERSION_SLACK = 1000     # a reported set version above issued + this is ignored
STATUS_MAX_ROWS_TENANT = 2000
USB_STATES = ("blocked", "allowed", "none", "error")
_ID_OK = re.compile(r"^[a-z0-9][a-z0-9-]{1,47}$")
_REASON_MAX = 200

API_SCOPES = ("policy:read", "policy:write")
API_KEY_PREFIX = "cks_"
RATE_DEFAULT = 60               # requests per minute per key
RATE_BOUNDS = (1, 600)
MAX_KEYS = 50                   # active keys per tenant
LAST_USED_EVERY = 60.0

_lock = threading.Lock()
_signed: "OrderedDict[tuple, dict]" = OrderedDict()   # (tenant, host, version, key) -> set
_SIGNED_MAX = 4000
_rate: dict[int, deque] = {}
_rate_lock = threading.Lock()


class DevicePolicyError(ValueError):
    """Invalid input; the message is shown to the admin or API caller (Indonesian)."""


class NotFound(DevicePolicyError):
    pass


class ApiKeyError(Exception):
    """status: HTTP status to answer with."""

    def __init__(self, status: int, msg: str, retry_after: int = 0) -> None:
        super().__init__(msg)
        self.status, self.retry_after = status, retry_after


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS dlp_device_policies(
              id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL,
              policy_id TEXT NOT NULL, name TEXT NOT NULL, action TEXT NOT NULL,
              scope TEXT NOT NULL, scope_ref TEXT NOT NULL DEFAULT '',
              enabled INTEGER NOT NULL DEFAULT 0, created_by TEXT, created_at REAL,
              updated_by TEXT, updated_at REAL, reason TEXT,
              UNIQUE(tenant_id, policy_id));
            CREATE TABLE IF NOT EXISTS dlp_device_policyset(
              tenant_id TEXT PRIMARY KEY, version INTEGER NOT NULL, updated_at REAL);
            CREATE TABLE IF NOT EXISTS dlp_device_host_units(
              tenant_id TEXT NOT NULL, host TEXT NOT NULL, unit_id INTEGER NOT NULL,
              updated_by TEXT, updated_at REAL, PRIMARY KEY(tenant_id, host));
            CREATE TABLE IF NOT EXISTS dlp_device_status(
              tenant_id TEXT NOT NULL, host TEXT NOT NULL, set_version INTEGER,
              usb_state TEXT, detail TEXT, last_seen REAL, PRIMARY KEY(tenant_id, host));
            CREATE TABLE IF NOT EXISTS dlp_device_policy_log(
              id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, ts REAL,
              actor TEXT, via TEXT, key_id INTEGER, policy_id TEXT, change TEXT,
              before_json TEXT, after_json TEXT, reason TEXT, set_version INTEGER);
            CREATE INDEX IF NOT EXISTS idx_dlp_device_log ON dlp_device_policy_log(tenant_id, id);
            CREATE TABLE IF NOT EXISTS dlp_api_keys(
              id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL,
              name TEXT NOT NULL, prefix TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE,
              scopes TEXT NOT NULL, rate_per_min INTEGER NOT NULL,
              enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT, created_at REAL,
              last_used REAL, last_ip TEXT, revoked_by TEXT, revoked_at REAL);
            """
        )


# ── helpers ───────────────────────────────────────────────────────────────
def _reason(raw) -> str:
    r = " ".join(str(raw or "").split())
    if any(ord(ch) < 32 for ch in r):
        raise DevicePolicyError("alasan tidak boleh berisi karakter kontrol")
    return r[:_REASON_MAX]


def _host(raw) -> str:
    h = dlp_token_bind.clean_host(raw)
    if not h:
        raise DevicePolicyError("nama PC wajib diisi (huruf, angka, titik, garis bawah, minus)")
    return h


def _unit(tenant: str, unit_id) -> dict:
    u = dlp_token_bind.unit(tenant, unit_id)
    if not u:
        raise DevicePolicyError("departemen tidak ditemukan")
    return u


def _public(row: dict, units: dict | None = None) -> dict:
    out = {k: row.get(k) for k in ("policy_id", "name", "action", "scope", "scope_ref",
                                   "created_by", "created_at", "updated_by", "updated_at",
                                   "reason")}
    out["enabled"] = bool(row.get("enabled"))
    out["priority"] = PRIORITY[row["scope"]]
    if row["scope"] == "unit":
        u = (units or {}).get(str(row["scope_ref"]))
        out["unit"] = u or {"id": int(row["scope_ref"] or 0), "code": "", "name": "(dihapus)"}
    elif row["scope"] == "host":
        out["host"] = row["scope_ref"]
    return out


def _units_map(tenant: str) -> dict:
    return {str(u["id"]): u for u in dlp_token_bind.units(tenant)}


def _rows(tenant: str) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM dlp_device_policies WHERE tenant_id=? ORDER BY id", (tenant,))]


def _row(tenant: str, policy_id: str) -> dict:
    with events.db() as c:
        r = c.execute("SELECT * FROM dlp_device_policies WHERE tenant_id=? AND policy_id=?",
                      (tenant, str(policy_id or "")[:64])).fetchone()
    if not r:
        raise NotFound("kebijakan %s tidak ditemukan" % str(policy_id or "")[:48])
    return dict(r)


def set_version(tenant: str) -> int:
    with events.db() as c:
        r = c.execute("SELECT version FROM dlp_device_policyset WHERE tenant_id=?",
                      (tenancy.normalize(tenant),)).fetchone()
    return int(r["version"]) if r else 0


def _bump(c, tenant: str) -> int:
    """Next set version, inside the caller's write transaction. After a database
    restore the stored number can be lower than what PCs already run; they would
    refuse every new set as a replay, so the highest reported one counts too."""
    r = c.execute("SELECT version FROM dlp_device_policyset WHERE tenant_id=?",
                  (tenant,)).fetchone()
    cur = int(r["version"]) if r else 0
    seen = c.execute("SELECT COALESCE(MAX(set_version),0) FROM dlp_device_status "
                     "WHERE tenant_id=? AND set_version<=?",
                     (tenant, cur + POLICY_VERSION_SLACK)).fetchone()[0]
    version = max(cur, int(seen or 0)) + 1
    c.execute("INSERT INTO dlp_device_policyset(tenant_id,version,updated_at) VALUES(?,?,?) "
              "ON CONFLICT(tenant_id) DO UPDATE SET version=excluded.version,"
              "updated_at=excluded.updated_at", (tenant, version, time.time()))
    return version


def _log(c, tenant: str, actor: str, via: str, key_id: int, policy_id: str, change: str,
         before, after, reason: str, version: int) -> None:
    c.execute("INSERT INTO dlp_device_policy_log(tenant_id,ts,actor,via,key_id,policy_id,change,"
              "before_json,after_json,reason,set_version) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
              (tenant, time.time(), str(actor)[:128], via, int(key_id or 0), policy_id, change,
               json.dumps(before, sort_keys=True) if before is not None else None,
               json.dumps(after, sort_keys=True) if after is not None else None,
               reason, version))


def _audit(actor: str, action: str, tenant: str, detail: dict, target: str) -> None:
    secure_audit.append(actor, action, {"tenant": tenant, **detail}, target=target)


def _snap(row: dict | None) -> dict | None:
    if not row:
        return None
    return {k: row.get(k) for k in ("name", "action", "scope", "scope_ref")} | {
        "enabled": bool(row.get("enabled"))}


# ── policies ──────────────────────────────────────────────────────────────
def listing(tenant: str = "default") -> dict:
    tenant = tenancy.normalize(tenant)
    units = _units_map(tenant)
    return {"ok": True, "tenant": tenant, "version": set_version(tenant),
            "policies": [_public(r, units) for r in _rows(tenant)]}


def get_policy(tenant: str, policy_id: str) -> dict:
    tenant = tenancy.normalize(tenant)
    row = _row(tenant, policy_id)
    out = _public(row, _units_map(tenant))
    out["hosts"] = [h for h in _covered_hosts(tenant, row)]
    return {"ok": True, "tenant": tenant, "version": set_version(tenant), "policy": out}


def _slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", str(name or "").lower()).strip("-")[:40] or "usb"
    return s if s[0].isalnum() else "p-" + s


def create(tenant: str, actor: str, name: str, action: str = "block", scope: str = "tenant",
           unit_id=None, host: str = "", enabled: bool = False, policy_id: str = "",
           reason: str = "", via: str = "panel", key_id: int = 0) -> dict:
    tenant = tenancy.normalize(tenant)
    name = " ".join(str(name or "").split())[:80]
    if len(name) < 3:
        raise DevicePolicyError("nama kebijakan minimal 3 karakter")
    if action not in ACTIONS:
        raise DevicePolicyError("aksi harus block atau allow")
    if scope not in SCOPES:
        raise DevicePolicyError("cakupan harus tenant, unit, atau host")
    if not isinstance(enabled, bool):
        raise DevicePolicyError("enabled harus true atau false")
    ref = ""
    if scope == "unit":
        ref = str(_unit(tenant, unit_id)["id"])
    elif scope == "host":
        ref = _host(host)
    reason = _reason(reason)
    pid = str(policy_id or "").strip().lower()
    if pid and not _ID_OK.match(pid):
        raise DevicePolicyError("policy_id: huruf kecil, angka, minus; 2-48 karakter")
    now = time.time()
    with events.db(write=True) as c:
        n = c.execute("SELECT COUNT(*) FROM dlp_device_policies WHERE tenant_id=?",
                      (tenant,)).fetchone()[0]
        if n >= MAX_POLICIES:
            raise DevicePolicyError("maksimal %d kebijakan USB per tenant" % MAX_POLICIES)
        dup = c.execute("SELECT policy_id FROM dlp_device_policies WHERE tenant_id=? AND "
                        "scope=? AND scope_ref=? AND action=?",
                        (tenant, scope, ref if scope != "host" else ref, action)).fetchall()
        if scope == "host":
            dup = [d for d in c.execute(
                "SELECT policy_id, scope_ref FROM dlp_device_policies WHERE tenant_id=? AND "
                "scope='host' AND action=?", (tenant, action))
                if dlp_token_bind.canon(d["scope_ref"]) == dlp_token_bind.canon(ref)]
        if dup:
            raise DevicePolicyError("sudah ada kebijakan %s untuk cakupan ini: %s"
                                    % (action, dup[0]["policy_id"]))
        if not pid:
            base = "usb-%s-%s" % (action, {"tenant": "all", "unit": "unit-" + ref,
                                           "host": _slug(ref)}[scope])
            pid, i = base[:48], 2
            while c.execute("SELECT 1 FROM dlp_device_policies WHERE tenant_id=? AND policy_id=?",
                            (tenant, pid)).fetchone():
                pid, i = ("%s-%d" % (base[:44], i)), i + 1
        elif c.execute("SELECT 1 FROM dlp_device_policies WHERE tenant_id=? AND policy_id=?",
                       (tenant, pid)).fetchone():
            raise DevicePolicyError("policy_id %s sudah dipakai" % pid)
        c.execute("INSERT INTO dlp_device_policies(tenant_id,policy_id,name,action,scope,scope_ref,"
                  "enabled,created_by,created_at,updated_by,updated_at,reason) "
                  "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                  (tenant, pid, name, action, scope, ref, int(enabled), str(actor)[:128], now,
                   str(actor)[:128], now, reason))
        row = dict(c.execute("SELECT * FROM dlp_device_policies WHERE tenant_id=? AND policy_id=?",
                             (tenant, pid)).fetchone())
        version = _bump(c, tenant)
        _log(c, tenant, actor, via, key_id, pid, "create", None, _snap(row), reason, version)
    _audit(actor, "DLP_DEVICE_POLICY_CREATE", tenant,
           {"policy_id": pid, "after": _snap(row), "via": via, "key_id": key_id,
            "reason": reason, "set_version": version}, "dlp_device_policy:%s/%s" % (tenant, pid))
    return {"ok": True, "version": version,
            "policy": _public(row, _units_map(tenant) if scope == "unit" else None)}


def set_enabled(tenant: str, policy_id: str, enabled: bool, actor: str, reason: str = "",
                via: str = "panel", key_id: int = 0) -> dict:
    """Turn one policy on or off. Same state again changes nothing (no new version)."""
    tenant = tenancy.normalize(tenant)
    if not isinstance(enabled, bool):
        raise DevicePolicyError("enabled harus true atau false")
    reason = _reason(reason)
    with events.db(write=True) as c:
        r = c.execute("SELECT * FROM dlp_device_policies WHERE tenant_id=? AND policy_id=?",
                      (tenant, str(policy_id or "")[:64])).fetchone()
        if not r:
            raise NotFound("kebijakan %s tidak ditemukan" % str(policy_id or "")[:48])
        before = dict(r)
        if bool(before["enabled"]) == enabled:
            ver = c.execute("SELECT version FROM dlp_device_policyset WHERE tenant_id=?",
                            (tenant,)).fetchone()
            return {"ok": True, "changed": False, "version": int(ver["version"]) if ver else 0,
                    "policy": _public(before, _units_map(tenant))}
        now = time.time()
        c.execute("UPDATE dlp_device_policies SET enabled=?,updated_by=?,updated_at=?,reason=? "
                  "WHERE id=?", (int(enabled), str(actor)[:128], now, reason, before["id"]))
        after = dict(before, enabled=int(enabled), updated_by=str(actor)[:128], updated_at=now,
                     reason=reason)
        version = _bump(c, tenant)
        _log(c, tenant, actor, via, key_id, before["policy_id"], "enable" if enabled else "disable",
             _snap(before), _snap(after), reason, version)
    _audit(actor, "DLP_DEVICE_POLICY_TOGGLE", tenant,
           {"policy_id": before["policy_id"], "before": _snap(before), "after": _snap(after),
            "via": via, "key_id": key_id, "reason": reason, "set_version": version},
           "dlp_device_policy:%s/%s" % (tenant, before["policy_id"]))
    return {"ok": True, "changed": True, "version": version,
            "policy": _public(after, _units_map(tenant))}


def delete(tenant: str, policy_id: str, actor: str, reason: str = "", via: str = "panel",
           key_id: int = 0) -> dict:
    tenant = tenancy.normalize(tenant)
    reason = _reason(reason)
    with events.db(write=True) as c:
        r = c.execute("SELECT * FROM dlp_device_policies WHERE tenant_id=? AND policy_id=?",
                      (tenant, str(policy_id or "")[:64])).fetchone()
        if not r:
            raise NotFound("kebijakan %s tidak ditemukan" % str(policy_id or "")[:48])
        before = dict(r)
        c.execute("DELETE FROM dlp_device_policies WHERE id=?", (before["id"],))
        version = _bump(c, tenant)
        _log(c, tenant, actor, via, key_id, before["policy_id"], "delete", _snap(before), None,
             reason, version)
    _audit(actor, "DLP_DEVICE_POLICY_DELETE", tenant,
           {"policy_id": before["policy_id"], "before": _snap(before), "via": via,
            "key_id": key_id, "reason": reason, "set_version": version},
           "dlp_device_policy:%s/%s" % (tenant, before["policy_id"]))
    return {"ok": True, "version": version}


def history(tenant: str, policy_id: str = "", limit: int = 50) -> list[dict]:
    tenant = tenancy.normalize(tenant)
    q = ("SELECT ts,actor,via,key_id,policy_id,change,before_json,after_json,reason,set_version "
         "FROM dlp_device_policy_log WHERE tenant_id=?")
    args: list = [tenant]
    if policy_id:
        q += " AND policy_id=?"
        args.append(str(policy_id)[:64])
    q += " ORDER BY id DESC LIMIT ?"
    args.append(max(1, min(500, int(limit))))
    with events.db() as c:
        rows = [dict(r) for r in c.execute(q, args)]
    for r in rows:
        r["before"] = json.loads(r.pop("before_json")) if r.get("before_json") else None
        r["after"] = json.loads(r.pop("after_json")) if r.get("after_json") else None
    return rows


# ── which PC is in which department ───────────────────────────────────────
def host_units(tenant: str) -> dict[str, int]:
    """canon(host) -> unit id."""
    with events.db() as c:
        return {dlp_token_bind.canon(r["host"]): int(r["unit_id"]) for r in c.execute(
            "SELECT host, unit_id FROM dlp_device_host_units WHERE tenant_id=?",
            (tenancy.normalize(tenant),))}


def set_host_unit(tenant: str, host: str, unit_id, actor: str) -> dict:
    """Put a PC in a department (unit_id None/0: in none). Changes which unit
    policies reach it, so the set version goes up."""
    tenant = tenancy.normalize(tenant)
    host = _host(host)
    uid = None if unit_id in (None, "", 0, "0") else int(_unit(tenant, unit_id)["id"])
    with events.db(write=True) as c:
        old = [dict(r) for r in c.execute(
            "SELECT host, unit_id FROM dlp_device_host_units WHERE tenant_id=?", (tenant,))
            if dlp_token_bind.canon(r["host"]) == dlp_token_bind.canon(host)]
        before = int(old[0]["unit_id"]) if old else None
        if before == uid:
            return {"ok": True, "changed": False, "host": host, "unit_id": uid}
        for o in old:
            c.execute("DELETE FROM dlp_device_host_units WHERE tenant_id=? AND host=?",
                      (tenant, o["host"]))
        if uid is not None:
            c.execute("INSERT INTO dlp_device_host_units(tenant_id,host,unit_id,updated_by,"
                      "updated_at) VALUES(?,?,?,?,?)", (tenant, host, uid, str(actor)[:128],
                                                        time.time()))
        version = _bump(c, tenant)
        _log(c, tenant, actor, "panel", 0, "", "host_unit", {"host": host, "unit_id": before},
             {"host": host, "unit_id": uid}, "", version)
    _audit(actor, "DLP_DEVICE_HOST_UNIT", tenant, {"host": host, "before": before, "after": uid,
                                                   "set_version": version},
           "dlp_device_host:%s/%s" % (tenant, host))
    return {"ok": True, "changed": True, "host": host, "unit_id": uid, "version": version}


def _applies(row: dict, host: str, unit_of_host) -> bool:
    if row["scope"] == "tenant":
        return True
    if not host:
        return False
    if row["scope"] == "host":
        return dlp_token_bind.canon(row["scope_ref"]) == dlp_token_bind.canon(host)
    return unit_of_host is not None and str(unit_of_host) == str(row["scope_ref"])


def _covered_hosts(tenant: str, row: dict) -> list[dict]:
    """Known PCs (agents seen) a policy applies to, with what they report."""
    hu = host_units(tenant)
    out = []
    for h in hosts(tenant):
        if _applies(row, h["host"], hu.get(dlp_token_bind.canon(h["host"]))):
            out.append(h)
    return out


def effective(tenant: str, host: str, _rows_hu: tuple | None = None) -> dict:
    """What one PC should do with removable USB: the first enabled policy by priority."""
    tenant = tenancy.normalize(tenant)
    all_rows, hu = _rows_hu or (_rows(tenant), host_units(tenant))
    uid = hu.get(dlp_token_bind.canon(host)) if host else None
    rows = sorted((r for r in all_rows if r["enabled"] and _applies(r, host, uid)),
                  key=lambda r: (PRIORITY[r["scope"]], r["action"] != "allow", r["id"]))
    if not rows:
        return {"removable": "none", "policy_id": ""}
    return {"removable": rows[0]["action"], "policy_id": rows[0]["policy_id"]}


# ── signed policy set (agent 2.7.0 policy engine) ─────────────────────────
def _canonical(obj) -> bytes:
    # Byte for byte what policy_engine.canonical_json makes.
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def envelope_v2(ps: dict) -> dict:
    """CAKRA-71: what signature_v2 covers. signature (v1, Rangga's format) covers only
    {policies, version}, so tenant and host could be swapped and one PC's set replayed
    to another. Agent 2.8.1+ requires signature_v2; 2.8.0 still checks signature."""
    return {"schema": ps.get("schema"), "version": ps.get("version"),
            "tenant": ps.get("tenant"), "host": ps.get("host"),
            "policies": ps.get("policies") or [], "key_sha256": ps.get("key_sha256")}


def _engine_policy(row: dict, tenant: str, version: int, unit: dict | None) -> dict:
    scope = {"kind": row["scope"], "tenant": tenant}
    if row["scope"] == "unit":
        scope["unit"] = (unit or {}).get("code") or str(row["scope_ref"])
    elif row["scope"] == "host":
        scope["host"] = row["scope_ref"]
    return {
        "policy_id": row["policy_id"],
        "name": row["name"],
        "version": version,
        "priority": PRIORITY[row["scope"]] + (0 if row["action"] == "allow" else 1),
        # policy_engine: vector "removable" is the USB destination type of a finding.
        "match": {"vector": ["removable"]},
        "action": row["action"],
        # For the agent's device control: block = no write at all to removable
        # storage, any file, found or not (native_usb read_only, else
        # UsbWriteProtect); allow = lift it.
        "device_control": {"removable": "block_write" if row["action"] == "block" else "allow"},
        "scope": scope,
    }


def policy_set(tenant: str = "default", host: str = "") -> dict:
    """Signed set for one PC ({} when the tenant has no USB policy yet, or the
    server has no signing key). host '' (panel call, old shared token without a
    name): only the tenant-wide policies."""
    tenant = tenancy.normalize(tenant)
    version = set_version(tenant)
    if not version:
        return {}
    try:
        key = dlp_playbooks.key_fingerprint()
    except Exception:  # no signing key: agents keep their last good set
        return {}
    host = dlp_token_bind.clean_host(host)
    ck = (tenant, dlp_token_bind.canon(host), version, key)
    with _lock:
        hit = _signed.get(ck)
        if hit:
            _signed.move_to_end(ck)
            return json.loads(json.dumps(hit))
    uid = host_units(tenant).get(dlp_token_bind.canon(host)) if host else None
    units = _units_map(tenant)
    rows = [r for r in _rows(tenant) if r["enabled"] and _applies(r, host, uid)]
    policies = [_engine_policy(r, tenant, version, units.get(str(r["scope_ref"])))
                for r in rows]
    policies.sort(key=lambda p: (p["priority"], p["policy_id"]))
    signature = dlp_playbooks.sign_bytes(_canonical({"policies": policies, "version": version}))
    out = {"schema": SCHEMA, "version": version, "policies": policies, "signature": signature,
           "alg": "RS256", "tenant": tenant, "host": host, "issued_at": int(time.time()),
           "pubkey": {k: v for k, v in dlp_playbooks.public_key().items() if k in ("n", "e")},
           "key_sha256": key}
    out["signature_v2"] = dlp_playbooks.sign_bytes(_canonical(envelope_v2(out)))
    with _lock:
        _signed[ck] = out
        while len(_signed) > _SIGNED_MAX:
            _signed.popitem(last=False)
    return json.loads(json.dumps(out))


def config_fields(tenant: str, host: str) -> dict:
    """Extra keys for GET /api/dlp/agent/config. Agents up to 2.6.x ignore them."""
    s = policy_set(tenant, host)
    return {"policy_set": s} if s else {}


# ── what the PCs report ───────────────────────────────────────────────────
def record(tenant: str, host: str, set_version_raw: str = "", usb_state: str = "",
           detail: str = "") -> None:
    """Agent 2.7.0 headers on the config pull: X-Cakra-Policyset-Version,
    X-Cakra-Usb-State, X-Cakra-Usb-Detail. Nothing is stored for older agents."""
    host = dlp_token_bind.clean_host(host)
    sv = str(set_version_raw or "").strip()
    if not host or not sv:
        return
    tenant = tenancy.normalize(tenant)
    try:
        v = max(0, min(10**9, int(sv)))
    except ValueError:
        return
    if v > set_version(tenant) + POLICY_VERSION_SLACK:
        v = 0
    usb_state = usb_state if usb_state in USB_STATES else ""
    detail = re.sub(r"[\x00-\x1f]", " ", str(detail or ""))[:200]
    with events.db() as c:
        c.execute("INSERT INTO dlp_device_status(tenant_id,host,set_version,usb_state,detail,"
                  "last_seen) VALUES(?,?,?,?,?,?) ON CONFLICT(tenant_id,host) DO UPDATE SET "
                  "set_version=excluded.set_version,usb_state=excluded.usb_state,"
                  "detail=excluded.detail,last_seen=excluded.last_seen",
                  (tenant, host, v, usb_state, detail, time.time()))
        n = c.execute("SELECT COUNT(*) FROM dlp_device_status WHERE tenant_id=?",
                      (tenant,)).fetchone()[0]
        if n > STATUS_MAX_ROWS_TENANT:
            c.execute("DELETE FROM dlp_device_status WHERE rowid IN (SELECT rowid FROM "
                      "dlp_device_status WHERE tenant_id=? ORDER BY last_seen ASC LIMIT ?)",
                      (tenant, n - STATUS_MAX_ROWS_TENANT))


def _desktop_note(raw) -> str:
    from . import dlp_policy
    return dlp_policy.desktop_note(raw or "")


def hosts(tenant: str = "default") -> list[dict]:
    """Known PCs: every agent seen on a config pull (CAKRA-35 status) plus what
    2.7.0 agents report on USB, their department and what they should do."""
    tenant = tenancy.normalize(tenant)
    with events.db() as c:
        seen = {dlp_token_bind.canon(r["host"]): dict(r) for r in c.execute(
            "SELECT host, agent_version, COALESCE(agent_os,'') AS agent_os, "
            "COALESCE(agent_desktop,'') AS agent_desktop, last_seen "
            "FROM dlp_agent_status WHERE tenant_id=? "
            "ORDER BY last_seen DESC LIMIT 2000", (tenant,))}
        dev = {dlp_token_bind.canon(r["host"]): dict(r) for r in c.execute(
            "SELECT host, set_version, usb_state, detail, last_seen FROM dlp_device_status "
            "WHERE tenant_id=?", (tenant,))}
        assigned = {dlp_token_bind.canon(r["host"]): dict(r) for r in c.execute(
            "SELECT host, unit_id FROM dlp_device_host_units WHERE tenant_id=?", (tenant,))}
    units = _units_map(tenant)
    current = set_version(tenant)
    pre = (_rows(tenant), host_units(tenant))
    out = []
    for k in list(dict.fromkeys([*seen, *dev, *assigned])):
        s, d, a = seen.get(k, {}), dev.get(k, {}), assigned.get(k, {})
        host = s.get("host") or d.get("host") or a.get("host")
        uid = a.get("unit_id")
        eff = effective(tenant, host, pre)
        sv = d.get("set_version")
        out.append({"host": host, "agent_version": s.get("agent_version") or "",
                    "agent_os": s.get("agent_os") or "",
                    "desktop_note": _desktop_note(s.get("agent_desktop")),   # CAKRA-87
                    "last_seen": max(float(s.get("last_seen") or 0), float(d.get("last_seen") or 0)),
                    "unit": units.get(str(uid)) if uid is not None else None,
                    "should": eff["removable"], "policy_id": eff["policy_id"],
                    "set_version": sv, "usb_state": d.get("usb_state") or "",
                    "detail": d.get("detail") or "",
                    "applied": (sv is not None and current and int(sv) >= current) or False})
    return out


# ── API keys ──────────────────────────────────────────────────────────────
def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def _key_public(r: dict) -> dict:
    return {"id": int(r["id"]), "name": r["name"], "prefix": r["prefix"],
            "scopes": [s for s in str(r["scopes"]).split(",") if s],
            "rate_per_min": int(r["rate_per_min"]), "enabled": bool(r["enabled"]),
            "created_by": r["created_by"], "created_at": r["created_at"],
            "last_used": r["last_used"], "last_ip": r["last_ip"] or "",
            "revoked_by": r["revoked_by"] or "", "revoked_at": r["revoked_at"]}


def create_key(tenant: str, actor: str, name: str, scopes, rate_per_min=RATE_DEFAULT) -> dict:
    tenant = tenancy.normalize(tenant)
    name = " ".join(str(name or "").split())[:80]
    if len(name) < 3:
        raise DevicePolicyError("nama kunci minimal 3 karakter (mis. nama sistem pemakainya)")
    if not isinstance(scopes, (list, tuple)) or not scopes:
        raise DevicePolicyError("pilih minimal satu izin: %s" % ", ".join(API_SCOPES))
    sc = []
    for s in scopes:
        if s not in API_SCOPES:
            raise DevicePolicyError("izin tidak dikenal: %s" % str(s)[:30])
        if s not in sc:
            sc.append(s)
    if "policy:write" in sc and "policy:read" not in sc:
        sc.insert(0, "policy:read")
    try:
        rate = int(rate_per_min)
    except (TypeError, ValueError):
        raise DevicePolicyError("batas per menit harus angka")
    if not RATE_BOUNDS[0] <= rate <= RATE_BOUNDS[1]:
        raise DevicePolicyError("batas per menit antara %d dan %d" % RATE_BOUNDS)
    raw = API_KEY_PREFIX + secrets.token_urlsafe(32)
    with events.db(write=True) as c:
        n = c.execute("SELECT COUNT(*) FROM dlp_api_keys WHERE tenant_id=? AND enabled=1",
                      (tenant,)).fetchone()[0]
        if n >= MAX_KEYS:
            raise DevicePolicyError("maksimal %d kunci API aktif per tenant" % MAX_KEYS)
        cur = c.execute("INSERT INTO dlp_api_keys(tenant_id,name,prefix,key_hash,scopes,"
                        "rate_per_min,enabled,created_by,created_at) VALUES(?,?,?,?,?,?,1,?,?)",
                        (tenant, name, raw[:12], _hash(raw), ",".join(sc), rate,
                         str(actor)[:128], time.time()))
        kid = int(cur.lastrowid)
    _audit(actor, "API_KEY_CREATE", tenant, {"key_id": kid, "name": name, "scopes": sc,
                                             "rate_per_min": rate}, "api_key:%d" % kid)
    return {"ok": True, "id": kid, "key": raw, "prefix": raw[:12], "scopes": sc,
            "rate_per_min": rate, "note": "simpan kunci ini sekarang; tidak ditampilkan lagi"}


def list_keys(tenant: str) -> list[dict]:
    with events.db() as c:
        return [_key_public(dict(r)) for r in c.execute(
            "SELECT * FROM dlp_api_keys WHERE tenant_id=? ORDER BY enabled DESC, id DESC",
            (tenancy.normalize(tenant),))]


def revoke_key(tenant: str, key_id: int, actor: str) -> dict:
    tenant = tenancy.normalize(tenant)
    with events.db(write=True) as c:
        r = c.execute("SELECT * FROM dlp_api_keys WHERE id=? AND tenant_id=?",
                      (int(key_id), tenant)).fetchone()
        if not r:
            raise NotFound("kunci API tidak ditemukan")
        if not r["enabled"]:
            return {"ok": True, "changed": False}
        c.execute("UPDATE dlp_api_keys SET enabled=0,revoked_by=?,revoked_at=? WHERE id=?",
                  (str(actor)[:128], time.time(), int(key_id)))
    with _rate_lock:
        _rate.pop(int(key_id), None)
    _audit(actor, "API_KEY_REVOKE", tenant, {"key_id": int(key_id), "name": r["name"]},
           "api_key:%d" % int(key_id))
    return {"ok": True, "changed": True}


def _rate_ok(key_id: int, per_min: int) -> int:
    """0 when the call may go, else seconds to wait."""
    now = time.monotonic()
    with _rate_lock:
        q = _rate.setdefault(key_id, deque())
        while q and now - q[0] >= 60.0:
            q.popleft()
        if len(q) >= per_min:
            return max(1, int(60.0 - (now - q[0])) + 1)
        q.append(now)
        if len(_rate) > 10000:
            _rate.clear()
        return 0


def authenticate(raw: str, scope: str, ip: str = "") -> dict:
    """The key row for a request, or ApiKeyError (401 unknown or revoked, 403
    missing scope, 429 over the rate)."""
    raw = str(raw or "").strip()
    if not raw.startswith(API_KEY_PREFIX) or len(raw) > 200:
        raise ApiKeyError(401, "kunci API tidak valid")
    with events.db() as c:
        r = c.execute("SELECT * FROM dlp_api_keys WHERE key_hash=?", (_hash(raw),)).fetchone()
    if not r or not r["enabled"]:
        raise ApiKeyError(401, "kunci API tidak valid atau sudah dicabut")
    key = dict(r)
    if scope not in str(key["scopes"]).split(","):
        raise ApiKeyError(403, "kunci API ini tidak punya izin %s" % scope)
    wait = _rate_ok(int(key["id"]), int(key["rate_per_min"]))
    if wait:
        raise ApiKeyError(429, "terlalu banyak permintaan; coba lagi dalam %d detik" % wait, wait)
    now = time.time()
    if now - float(key.get("last_used") or 0) >= LAST_USED_EVERY or key.get("last_ip") != ip:
        with events.db() as c:
            c.execute("UPDATE dlp_api_keys SET last_used=?, last_ip=? WHERE id=?",
                      (now, str(ip)[:64], int(key["id"])))
    return {"id": int(key["id"]), "tenant": key["tenant_id"], "name": key["name"],
            "actor": "apikey:%d:%s" % (int(key["id"]), key["name"][:40])}
