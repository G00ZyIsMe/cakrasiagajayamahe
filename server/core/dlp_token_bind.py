"""CAKRA-53 (CAKRA-40 M5): one DLP agent token per PC.

An endpoint token belongs to one PC. The PC name is set when the token is made
(Pengaturan > Koneksi) or, when left empty, pinned to the first PC that uses the
token. From then on every claim of a PC name in a request (X-Cakra-Host header,
the host of each event, decision_stats.host) must be that PC; a request naming
another PC is refused as a whole (403), counted on the token and audited. The
server stores events and decision stats under the token's PC, not under the name
in the payload, so one PC cannot write in the name of another.

Endpoint tokens made before this change were shared by many PCs. The upgrade
marks them `shared` ("bersama (lama)"): they keep working as before, the PCs
seen with them are listed so the admin knows which per-PC tokens to make, and a
per-tenant setting refuses them once the PCs are moved.

CAKRA-54 (CAKRA-40 M7): a browser-extension (web) token belongs to one
department, a unit of the tenant (iam_units, Admin > Unit). Events sent with it are
stored with that department (`department`, `department_code` in the signals), taken
from the token, never from the payload. Web tokens made before have no department
("Tanpa departemen (lama)"): they keep working, their events carry no department.

`binding()` is the one place that says what a token is bound to.
"""
from __future__ import annotations

import re
import threading
import time

from . import events, tenancy

BOUND_CHANNELS = ("endpoint",)
DEPT_CHANNELS = ("web",)
HOSTS_PER_TOKEN = 500          # PCs remembered per shared token
SEEN_EVERY = 60.0              # write "last seen" of one PC at most once a minute
AUDIT_EVERY = 300.0            # one audit line per token and PC per 5 minutes
BULK_MAX = 200
_HOST_CHARS = re.compile(r"[^A-Za-z0-9._-]")

_LOCK = threading.Lock()
_SEEN: dict[tuple, float] = {}
_AUDITED: dict[tuple, float] = {}


class HostMismatch(Exception):
    def __init__(self, bound: str, other: str) -> None:
        super().__init__("token ini milik PC %s, bukan %s" % (bound, other))
        self.bound, self.other = bound, other


class SharedRefused(Exception):
    pass


def clean_host(raw) -> str:
    """The PC name as shown: ASCII letters, digits and ._- only (what agent 2.x
    puts in X-Cakra-Host), at most 64 characters."""
    return _HOST_CHARS.sub("", str(raw or "").strip())[:64]


def canon(raw) -> str:
    """For comparing: upper case, first label only (PC-01 == pc-01.corp.local)."""
    return clean_host(raw).split(".")[0].upper()


def migrate(c) -> None:
    cols = {r["name"] for r in c.execute("PRAGMA table_info(dlp_ingest_tokens)")}
    if "shared" not in cols:
        c.execute("ALTER TABLE dlp_ingest_tokens ADD COLUMN shared INTEGER NOT NULL DEFAULT 0")
        # Every endpoint token made before CAKRA-53 may be on many PCs.
        c.execute("UPDATE dlp_ingest_tokens SET shared=1 WHERE channel='endpoint'")
    for col, typ in (("bound_host", "TEXT"), ("bound_at", "REAL"), ("last_host", "TEXT"),
                     ("mismatch_count", "INTEGER NOT NULL DEFAULT 0"),
                     ("last_mismatch_host", "TEXT"), ("last_mismatch_at", "REAL")):
        if col not in cols:
            c.execute("ALTER TABLE dlp_ingest_tokens ADD COLUMN %s %s" % (col, typ))
    for col, typ in (("dept_unit_id", "INTEGER"), ("dept_code", "TEXT"), ("dept_name", "TEXT")):
        if col not in cols:  # CAKRA-54: the department of a web token
            c.execute("ALTER TABLE dlp_ingest_tokens ADD COLUMN %s %s" % (col, typ))
    c.execute("""CREATE TABLE IF NOT EXISTS dlp_token_hosts(
                   token_id INTEGER NOT NULL, host TEXT NOT NULL, first_seen REAL,
                   last_seen REAL, PRIMARY KEY(token_id, host))""")


def binding(tok: dict | None) -> str:
    """'pc' (one PC), 'shared' (old endpoint token), 'dept' (web token of one
    department), 'nodept' (old web token without one), '' (email, panel)."""
    ch = str((tok or {}).get("channel") or "")
    if ch in DEPT_CHANNELS:
        return "dept" if (tok or {}).get("dept_unit_id") else "nodept"
    if ch not in BOUND_CHANNELS:
        return ""
    return "shared" if int(tok.get("shared") or 0) else "pc"


# ── CAKRA-54: department of a web token ───────────────────────────────────
def unit(tenant: str, unit_id) -> dict | None:
    """The unit (department) of a tenant, or None."""
    try:
        uid = int(unit_id)
    except (TypeError, ValueError):
        return None
    try:
        with events.db() as c:
            r = c.execute("SELECT id, code, name FROM iam_units WHERE id=? AND tenant_id=?",
                          (uid, tenancy.normalize(tenant))).fetchone()
    except Exception:  # iam not initialised yet
        return None
    return dict(r) if r else None


def units(tenant: str) -> list[dict]:
    try:
        with events.db() as c:
            return [dict(r) for r in c.execute(
                "SELECT id, code, name FROM iam_units WHERE tenant_id=? ORDER BY name",
                (tenancy.normalize(tenant),))]
    except Exception:
        return []


def department(tok: dict | None) -> dict | None:
    """{"id","code","name"} of a web token's department: the unit as it is now
    (renamed units show the new name), else what was saved with the token."""
    if binding(tok) != "dept":
        return None
    cur = unit(tok.get("tenant_id") or "default", tok.get("dept_unit_id"))
    if cur:
        return cur
    return {"id": int(tok["dept_unit_id"]), "code": str(tok.get("dept_code") or ""),
            "name": str(tok.get("dept_name") or tok.get("dept_code") or "")}


def tag(meta: dict, event: dict, dept: dict | None) -> None:
    """Put the token's department on one normalized event (meta and stored signals)."""
    if not dept:
        return
    extra = {"department": dept["name"], "department_code": dept["code"]}
    meta.update(extra)
    sig = event.get("signals")
    if isinstance(sig, dict):
        sig.update(extra)


def _setting_key(tenant: str) -> str:
    return "refuse_shared_tokens:%s" % tenancy.normalize(tenant)


def refuse_shared(tenant: str) -> bool:
    with events.db() as c:
        r = c.execute("SELECT value FROM dlp_settings WHERE key=?",
                      (_setting_key(tenant),)).fetchone()
    return bool(r and str(r["value"]) == "1")


def set_refuse_shared(tenant: str, on: bool, actor: str) -> dict:
    with events.db() as c:
        c.execute("INSERT INTO dlp_settings(key,value,updated) VALUES(?,?,?) "
                  "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated",
                  (_setting_key(tenant), "1" if on else "0", time.time()))
    events.audit(actor, "DLP_TOKEN_SHARED_POLICY", "%s refuse=%d" % (tenancy.normalize(tenant), int(on)))
    return {"ok": True, "refuse_shared": bool(on)}


def _throttled(store: dict, key: tuple, every: float) -> bool:
    """True when `key` was handled less than `every` seconds ago."""
    now = time.monotonic()
    with _LOCK:
        if now - store.get(key, -1e9) < every:
            return True
        if len(store) > 20000:
            store.clear()
        store[key] = now
        return False


def check_shared(tok: dict) -> None:
    """Raise SharedRefused when the tenant refuses old shared tokens."""
    if binding(tok) == "shared" and refuse_shared(tok.get("tenant_id") or "default"):
        if not _throttled(_AUDITED, (int(tok["id"]), "#shared"), AUDIT_EVERY):
            events.audit("dlp:%s" % tok.get("name"), "DLP_TOKEN_SHARED_REFUSED",
                         "#%d" % int(tok["id"]))
        raise SharedRefused("Token bersama (lama) sudah ditolak. Pasang token per PC "
                            "dari Pengaturan > Koneksi.")


def claims(header_host="", evs=None, stats=None) -> list[str]:
    """Every PC name a request claims, cleaned, in order, without repeats."""
    out = []
    raw = [header_host]
    if isinstance(stats, dict):
        raw.append(stats.get("host"))
    for ev in evs or []:
        if isinstance(ev, dict):
            raw.append(next((ev.get(k) for k in ("host", "device", "client_host", "dhost")
                             if ev.get(k) not in (None, "", [])), ""))
    for h in raw:
        h = clean_host(h)
        if h and h not in out:
            out.append(h)
    return out


def _pin(tok: dict, host: str) -> str:
    """Pin an unbound per-PC token to `host`; returns the PC the token now has
    (another request may have pinned it a moment earlier)."""
    now = time.time()
    with events.db(write=True) as c:
        done = c.execute("UPDATE dlp_ingest_tokens SET bound_host=?, bound_at=? WHERE id=? "
                         "AND COALESCE(bound_host,'')=''", (host, now, int(tok["id"]))).rowcount
        cur = c.execute("SELECT bound_host FROM dlp_ingest_tokens WHERE id=?",
                        (int(tok["id"]),)).fetchone()
    bound = str(cur["bound_host"] or host) if cur else host
    if done:
        events.audit("dlp:%s" % tok.get("name"), "DLP_TOKEN_PIN", "#%d %s" % (int(tok["id"]), host))
    tok["bound_host"] = bound
    return bound


def _mismatch(tok: dict, bound: str, other: str) -> None:
    with events.db(write=True) as c:
        c.execute("UPDATE dlp_ingest_tokens SET mismatch_count=COALESCE(mismatch_count,0)+1, "
                  "last_mismatch_host=?, last_mismatch_at=? WHERE id=?",
                  (other, time.time(), int(tok["id"])))
    if not _throttled(_AUDITED, (int(tok["id"]), canon(other)), AUDIT_EVERY):
        events.audit("dlp:%s" % tok.get("name"), "DLP_TOKEN_HOST_MISMATCH",
                     "#%d milik %s, dipakai %s" % (int(tok["id"]), bound, other))


def seen(tok: dict, hosts: list[str]) -> None:
    """Remember which PCs used the token (last seen per PC), at most once a minute each."""
    now = time.time()
    todo = [h for h in hosts[:20] if h and not _throttled(_SEEN, (int(tok["id"]), canon(h)), SEEN_EVERY)]
    if not todo:
        return
    tid = int(tok["id"])
    with events.db(write=True) as c:
        for h in todo:
            if c.execute("UPDATE dlp_token_hosts SET last_seen=? WHERE token_id=? AND host=?",
                         (now, tid, h)).rowcount:
                continue
            n = c.execute("SELECT COUNT(*) FROM dlp_token_hosts WHERE token_id=?",
                          (tid,)).fetchone()[0]
            if n >= HOSTS_PER_TOKEN:
                continue
            c.execute("INSERT OR IGNORE INTO dlp_token_hosts(token_id,host,first_seen,last_seen) "
                      "VALUES(?,?,?,?)", (tid, h, now, now))
        c.execute("UPDATE dlp_ingest_tokens SET last_host=? WHERE id=?", (todo[-1], tid))


def enforce(tok: dict | None, header_host="", evs=None, stats=None) -> str:
    """The PC a token request is attributed to ('' = keep what the payload says).

    Per-PC token: pins on first use, raises HostMismatch when anything in the
    request names another PC. Shared token: raises SharedRefused when the tenant
    refuses them, otherwise records the PCs seen and returns ''."""
    kind = binding(tok)
    if kind not in ("pc", "shared"):
        return ""
    check_shared(tok)
    hosts = claims(header_host, evs, stats)
    if kind == "shared":
        seen(tok, hosts)
        return ""
    bound = clean_host(tok.get("bound_host"))
    if not bound and hosts:
        bound = _pin(tok, hosts[0])
    for h in hosts:
        if canon(h) != canon(bound):
            _mismatch(tok, bound, h)
            raise HostMismatch(bound, h)
    if bound:
        seen(tok, [bound])
    return bound


def hosts_of(token_ids: list[int]) -> dict[int, list[dict]]:
    if not token_ids:
        return {}
    out: dict[int, list[dict]] = {}
    marks = ",".join("?" * len(token_ids))
    with events.db() as c:
        for r in c.execute("SELECT token_id, host, first_seen, last_seen FROM dlp_token_hosts "
                           "WHERE token_id IN (%s) ORDER BY last_seen DESC" % marks,
                           [int(t) for t in token_ids]):
            out.setdefault(int(r["token_id"]), []).append(
                {"host": r["host"], "first_seen": r["first_seen"], "last_seen": r["last_seen"]})
    return out


def forget(tid: int) -> None:
    with events.db() as c:
        c.execute("DELETE FROM dlp_token_hosts WHERE token_id=?", (int(tid),))


def parse_hosts(text) -> list[str]:
    """PC names from a list, or from text: one per line, or a CSV whose first
    column is the PC name (a header row like 'pc'/'host'/'nama' is skipped)."""
    items = text if isinstance(text, list) else re.split(r"[\r\n]+", str(text or ""))
    out, keys = [], set()
    for it in items:
        first = re.split(r"[,;\t]", str(it or ""), maxsplit=1)[0].strip().strip('"').strip("'")
        if first.lower() in ("pc", "host", "hostname", "nama", "nama pc", "computer", "computername"):
            continue
        h = clean_host(first)
        if h and canon(h) not in keys:
            keys.add(canon(h))
            out.append(h)
    return out
