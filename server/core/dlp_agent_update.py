"""CAKRA-90: automatic agent update, panel side.

What an admin does (Pengaturan > Update agen):
  - sees the agent packages that ship with this panel (web/static/downloads:
    cakra-dlp-python-X.zip for Windows, cakra-dlp-linux-X.tar.gz, cakra-dlp-macos-X.tar.gz)
    and which PC runs which version, on which OS, and how its last update went;
  - starts one rollout per tenant: a target version and a ring that only widens
    (pilot = chosen PCs, units = those PCs plus some departments, all = every PC),
    then pauses, resumes or stops it. A rollback rollout orders PCs back to an
    older package (the only way an agent installs an older version);
  - sets the maintenance window of the tenant (default 19:00-06:00 local PC time and
    the whole weekend) or "segera" (as soon as the PC sees the rollout).

Only superadmin and admin (access.admin) may touch any of it, and every change is
written to the secure audit chain. A panel user cannot push code: a rollout can only
name a package that is already in web/static/downloads, which only the person who
deploys the panel can put there, and the agent checks the package against the
SHA-256 and size in the signed entry.

Delivery: every config pull of a PC in the ring gets `update_payload` /
`update_signature` / `update_pubkey` / `update_key_sha256`. The payload is a
canonical JSON body with kind="agent_update", signed with the same RS256 key as the
agent policy (dlp_playbooks), and bound to tenant + PC + seq:
  {"schema":1,"kind":"agent_update","tenant","host","seq","rollout_id","action",
   "version","packages":{"windows"|"linux"|"macos":{"file","sha256","size"}},
   "window":{...},"issued_at","expires_at","key_sha256"}
seq goes up on every change of the tenant's rollouts or window, so an agent refuses
an older entry (replay). Agents before 2.14.0 do not know the keys and ignore them.

The agent reports back on every config pull with X-Cakra-Update ("state=... target=...
rollout=... seq=...") and X-Cakra-Update-Detail. A move to failed / rolled_back is
logged and becomes an agent-health event (Event DLP + alert).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import threading
import time
from collections import OrderedDict
from pathlib import Path

from . import dlp_playbooks, dlp_token_bind, events, secure_audit, tenancy

SCHEMA = 1
KIND = "agent_update"
MIN_AUTO_VERSION = (2, 14, 0)      # first agent with the updater
DOWNLOADS = Path(__file__).resolve().parent.parent / "web" / "static" / "downloads"
# file name -> OS key the agent uses (cakra_updater.os_key())
_PKG_RE = re.compile(r"^cakra-dlp-(python|linux|macos)-([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})"
                     r"\.(zip|tar\.gz)$")
_PKG_OS = {("python", "zip"): "windows", ("linux", "tar.gz"): "linux",
           ("macos", "tar.gz"): "macos"}
OS_LABEL = {"windows": "Windows", "linux": "Linux", "macos": "macOS"}
MAX_PACKAGE_BYTES = 200 * 1024 * 1024
ACTIONS = ("update", "rollback")
STAGES = ("pilot", "units", "all")
STATUSES = ("running", "paused", "stopped", "done")
ACTIVE = ("running", "paused")
AGENT_STATES = ("idle", "waiting", "downloading", "staged", "applying", "ok", "failed",
                "rolled_back", "refused")
UPDATE_TTL = 60 * 86400        # an update entry not changed for 60 days stops working
ROLLBACK_TTL = 7 * 86400       # a rollback order is short-lived
MAX_PILOT = 200
MAX_UNITS = 100
DEFAULT_WINDOW = {"mode": "window", "start": "19:00", "end": "06:00", "weekends": True,
                  "jitter_minutes": 30, "max_kbps": 0}
_HHMM = re.compile(r"^([01][0-9]|2[0-3]):([0-5][0-9])$")
_VERSION = re.compile(r"^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$")
_SIGNED_MAX = 4000
_signed: "OrderedDict[tuple, dict]" = OrderedDict()
_lock = threading.Lock()
_pkg_cache: dict[str, tuple] = {}
_pkg_lock = threading.Lock()
SYSTEM_ACTOR = "system:agent-update"


class UpdateError(ValueError):
    """Bad input from the page (HTTP 400)."""


class NotFound(LookupError):
    pass


def vtuple(v: str) -> tuple:
    try:
        return tuple(int(x) for x in str(v or "").strip().split("."))[:4]
    except ValueError:
        return ()


_READY: set = set()


def _db(write: bool = False):
    """events.db() that creates this module's tables on first use per database file, so a config pull
    never fails with "no such table" when startup did not run init_db (tests, tools, a fresh DATA_DIR)."""
    if events.DB_PATH not in _READY:
        init_db()
    return events.db(write=write)


def init_db() -> None:
    with events.db(write=True) as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS dlp_update_settings(
              tenant_id TEXT PRIMARY KEY, window_json TEXT NOT NULL,
              updated_by TEXT, updated_at REAL);
            CREATE TABLE IF NOT EXISTS dlp_update_seq(
              tenant_id TEXT PRIMARY KEY, seq INTEGER NOT NULL, updated_at REAL);
            CREATE TABLE IF NOT EXISTS dlp_update_rollouts(
              id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL,
              version TEXT NOT NULL, action TEXT NOT NULL, stage TEXT NOT NULL,
              pilot_json TEXT NOT NULL, units_json TEXT NOT NULL, status TEXT NOT NULL,
              note TEXT, created_by TEXT, created_at REAL, updated_by TEXT, updated_at REAL);
            CREATE INDEX IF NOT EXISTS idx_dlp_update_rollouts
              ON dlp_update_rollouts(tenant_id, id);
            CREATE TABLE IF NOT EXISTS dlp_update_status(
              tenant_id TEXT NOT NULL, host TEXT NOT NULL, state TEXT, target TEXT,
              rollout_id INTEGER, seq INTEGER, detail TEXT, last_seen REAL,
              changed_at REAL, PRIMARY KEY(tenant_id, host));
            CREATE TABLE IF NOT EXISTS dlp_update_log(
              id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, host TEXT,
              ts REAL, rollout_id INTEGER, state TEXT, target TEXT, agent_version TEXT,
              detail TEXT);
            CREATE INDEX IF NOT EXISTS idx_dlp_update_log ON dlp_update_log(tenant_id, id);
            """
        )
    _READY.add(events.DB_PATH)


# ── packages shipped with the panel ─────────────────────────────────────────
def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def packages(directory: Path | None = None) -> list[dict]:
    """Agent packages in the downloads folder, newest version first. A package whose
    .sha256 side file disagrees with its content is listed as broken and never offered."""
    d = Path(directory or DOWNLOADS)
    out = []
    try:
        names = sorted(os.listdir(d))
    except OSError:
        return []
    for name in names:
        m = _PKG_RE.match(name)
        if not m:
            continue
        osk = _PKG_OS.get((m.group(1), m.group(3)))
        p = d / name
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if not osk or not os.path.isfile(p) or os.path.islink(p):
            continue
        key = str(p)
        with _pkg_lock:
            hit = _pkg_cache.get(key)
        if hit and hit[0] == (st.st_size, st.st_mtime_ns):
            sha = hit[1]
        else:
            sha = _sha256(p)
            with _pkg_lock:
                _pkg_cache[key] = ((st.st_size, st.st_mtime_ns), sha)
        side, broken = d / (name + ".sha256"), ""
        if side.is_file():
            try:
                want = side.read_text("utf-8").split()[0].strip().lower()
            except (OSError, IndexError):
                want = ""
            if want != sha:
                broken = "isi file tidak cocok dengan %s.sha256" % name
        if st.st_size <= 0 or st.st_size > MAX_PACKAGE_BYTES:
            broken = "ukuran paket tidak wajar"
        out.append({"file": name, "os": osk, "os_label": OS_LABEL[osk],
                    "version": m.group(2), "sha256": sha, "size": int(st.st_size),
                    "broken": broken, "auto": vtuple(m.group(2)) >= MIN_AUTO_VERSION})
    out.sort(key=lambda p: (vtuple(p["version"]), p["os"]), reverse=True)
    return out


def versions(pkgs: list[dict] | None = None) -> list[dict]:
    """One row per version: which OS packages it has."""
    by: dict[str, dict] = {}
    for p in pkgs if pkgs is not None else packages():
        v = by.setdefault(p["version"], {"version": p["version"], "os": {}, "auto":
                                         p["auto"]})
        if not p["broken"]:
            v["os"][p["os"]] = {"file": p["file"], "sha256": p["sha256"], "size": p["size"]}
    return sorted(by.values(), key=lambda v: vtuple(v["version"]), reverse=True)


def package_path(name: str, directory: Path | None = None) -> Path | None:
    """The file behind GET /api/dlp/agent/update/package/<name>: only a listed,
    unbroken package (no path from the request ever reaches the file system)."""
    for p in packages(directory):
        if p["file"] == name and not p["broken"]:
            return Path(directory or DOWNLOADS) / p["file"]
    return None


# ── maintenance window ──────────────────────────────────────────────────────
def clean_window(raw) -> dict:
    if not isinstance(raw, dict):
        raise UpdateError("jendela waktu tidak valid")
    w = dict(DEFAULT_WINDOW)
    mode = raw.get("mode", w["mode"])
    if mode not in ("window", "now"):
        raise UpdateError("pilih jendela waktu atau segera")
    w["mode"] = mode
    for k in ("start", "end"):
        v = str(raw.get(k, w[k])).strip()
        if not _HHMM.match(v):
            raise UpdateError("jam %s harus JJ:MM, mis. 19:00" % ("mulai" if k == "start"
                                                                  else "selesai"))
        w[k] = v
    if mode == "window" and w["start"] == w["end"]:
        raise UpdateError("jam mulai dan selesai tidak boleh sama")
    w["weekends"] = bool(raw.get("weekends", w["weekends"]))
    for k, lo, hi, label in (("jitter_minutes", 0, 240, "sebaran unduhan"),
                             ("max_kbps", 0, 1000000, "batas kecepatan")):
        v = raw.get(k, w[k])
        if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
            raise UpdateError("%s harus angka %d sampai %d" % (label, lo, hi))
        w[k] = v
    return w


def window(tenant: str) -> dict:
    with _db() as c:
        r = c.execute("SELECT window_json FROM dlp_update_settings WHERE tenant_id=?",
                      (tenancy.normalize(tenant),)).fetchone()
    try:
        return clean_window(json.loads(r["window_json"])) if r else dict(DEFAULT_WINDOW)
    except (UpdateError, ValueError):
        return dict(DEFAULT_WINDOW)


def _bump(c, tenant: str) -> int:
    r = c.execute("SELECT seq FROM dlp_update_seq WHERE tenant_id=?", (tenant,)).fetchone()
    seq = (int(r["seq"]) if r else 0) + 1
    c.execute("INSERT INTO dlp_update_seq(tenant_id,seq,updated_at) VALUES(?,?,?) "
              "ON CONFLICT(tenant_id) DO UPDATE SET seq=excluded.seq,updated_at=excluded."
              "updated_at", (tenant, seq, time.time()))
    return seq


def seq(tenant: str) -> int:
    with _db() as c:
        r = c.execute("SELECT seq FROM dlp_update_seq WHERE tenant_id=?",
                      (tenancy.normalize(tenant),)).fetchone()
    return int(r["seq"]) if r else 0


def set_window(tenant: str, raw, actor: str) -> dict:
    tenant = tenancy.normalize(tenant)
    w = clean_window(raw)
    old = window(tenant)
    if w == old:
        return overview(tenant)
    with _db(write=True) as c:
        c.execute("INSERT INTO dlp_update_settings(tenant_id,window_json,updated_by,updated_at)"
                  " VALUES(?,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET window_json="
                  "excluded.window_json,updated_by=excluded.updated_by,updated_at="
                  "excluded.updated_at", (tenant, json.dumps(w), str(actor)[:128], time.time()))
        s = _bump(c, tenant)
    secure_audit.append(actor, "DLP_AGENT_UPDATE_WINDOW", {"tenant": tenant, "before": old,
                                                           "after": w, "seq": s},
                        target="dlp_update:%s" % tenant)
    return overview(tenant)


# ── rollouts ────────────────────────────────────────────────────────────────
def _public(r: dict) -> dict:
    out = {k: r[k] for k in ("id", "version", "action", "stage", "status", "note",
                             "created_by", "created_at", "updated_by", "updated_at")}
    out["pilot_hosts"] = json.loads(r["pilot_json"] or "[]")
    out["unit_ids"] = json.loads(r["units_json"] or "[]")
    return out


def rollouts(tenant: str, limit: int = 20) -> list[dict]:
    with _db() as c:
        return [_public(dict(r)) for r in c.execute(
            "SELECT * FROM dlp_update_rollouts WHERE tenant_id=? ORDER BY id DESC LIMIT ?",
            (tenancy.normalize(tenant), int(limit)))]


def active(tenant: str) -> dict | None:
    with _db() as c:
        r = c.execute("SELECT * FROM dlp_update_rollouts WHERE tenant_id=? AND status IN "
                      "('running','paused') ORDER BY id DESC LIMIT 1",
                      (tenancy.normalize(tenant),)).fetchone()
    return _public(dict(r)) if r else None


def _row(tenant: str, rid) -> dict:
    with _db() as c:
        r = c.execute("SELECT * FROM dlp_update_rollouts WHERE tenant_id=? AND id=?",
                      (tenant, int(rid))).fetchone()
    if not r:
        raise NotFound("rollout tidak ditemukan")
    return dict(r)


def _hosts(raw) -> list[str]:
    items = raw if isinstance(raw, (list, tuple)) else str(raw or "").replace(",", "\n") \
        .splitlines()
    out: list[str] = []
    for it in items:
        h = dlp_token_bind.clean_host(it)
        if h and dlp_token_bind.canon(h) not in {dlp_token_bind.canon(x) for x in out}:
            out.append(h)
    if len(out) > MAX_PILOT:
        raise UpdateError("PC pilot paling banyak %d" % MAX_PILOT)
    return out


def _units(tenant: str, raw) -> list[int]:
    out: list[int] = []
    for u in raw or []:
        unit = dlp_token_bind.unit(tenant, u)
        if not unit:
            raise UpdateError("departemen tidak ditemukan")
        if int(unit["id"]) not in out:
            out.append(int(unit["id"]))
    if len(out) > MAX_UNITS:
        raise UpdateError("departemen paling banyak %d" % MAX_UNITS)
    return out


def create(tenant: str, actor: str, version: str, action: str = "update",
           stage: str = "pilot", pilot_hosts=None, unit_ids=None, note: str = "") -> dict:
    tenant = tenancy.normalize(tenant)
    version = str(version or "").strip()
    if not _VERSION.match(version):
        raise UpdateError("pilih versi paket")
    if action not in ACTIONS:
        raise UpdateError("aksi tidak dikenal")
    if stage not in STAGES:
        raise UpdateError("tahap tidak dikenal")
    if vtuple(version) < MIN_AUTO_VERSION:
        raise UpdateError("versi di bawah %s tidak punya update otomatis; pilih %s atau lebih "
                          "baru" % (".".join(map(str, MIN_AUTO_VERSION)),
                                    ".".join(map(str, MIN_AUTO_VERSION))))
    ver = next((v for v in versions() if v["version"] == version), None)
    if not ver or not ver["os"]:
        raise UpdateError("paket versi %s tidak ada di panel" % version)
    pilot = _hosts(pilot_hosts)
    units = _units(tenant, unit_ids)
    if stage == "pilot" and not pilot:
        raise UpdateError("isi minimal satu PC pilot, atau pilih tahap lain")
    if stage == "units" and not units and not pilot:
        raise UpdateError("pilih minimal satu departemen")
    note = " ".join(str(note or "").split())[:200]
    if any(ord(ch) < 32 for ch in note):
        raise UpdateError("catatan berisi karakter kontrol")
    if active(tenant):
        raise UpdateError("masih ada rollout berjalan; hentikan dulu")
    now = time.time()
    with _db(write=True) as c:
        cur = c.execute("INSERT INTO dlp_update_rollouts(tenant_id,version,action,stage,"
                        "pilot_json,units_json,status,note,created_by,created_at,updated_by,"
                        "updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                        (tenant, version, action, stage, json.dumps(pilot), json.dumps(units),
                         "running", note, str(actor)[:128], now, str(actor)[:128], now))
        rid = int(cur.lastrowid)
        s = _bump(c, tenant)
    secure_audit.append(actor, "DLP_AGENT_UPDATE_ROLLOUT", {
        "tenant": tenant, "rollout_id": rid, "version": version, "action": action,
        "stage": stage, "pilot_hosts": pilot, "unit_ids": units, "packages": ver["os"],
        "seq": s, "note": note}, target="dlp_update_rollout:%d" % rid)
    return overview(tenant)


def change(tenant: str, rid, actor: str, status: str | None = None, stage: str | None = None,
           pilot_hosts=None, unit_ids=None) -> dict:
    """Pause / resume / stop, or widen the ring. The ring never narrows: a PC that
    already updated keeps its version (to go back, start a rollback rollout)."""
    tenant = tenancy.normalize(tenant)
    r = _row(tenant, rid)
    if r["status"] not in ACTIVE:
        raise UpdateError("rollout sudah selesai atau dihentikan")
    new = {"status": r["status"], "stage": r["stage"],
           "pilot": json.loads(r["pilot_json"]), "units": json.loads(r["units_json"])}
    if status is not None:
        if status not in ("running", "paused", "stopped"):
            raise UpdateError("status tidak dikenal")
        new["status"] = status
    if stage is not None:
        if stage not in STAGES:
            raise UpdateError("tahap tidak dikenal")
        if STAGES.index(stage) < STAGES.index(r["stage"]):
            raise UpdateError("cakupan rollout hanya bisa diperluas")
        new["stage"] = stage
    if pilot_hosts is not None:
        add = _hosts(pilot_hosts)
        new["pilot"] = _hosts(new["pilot"] + add)
    if unit_ids is not None:
        new["units"] = sorted(set(new["units"]) | set(_units(tenant, unit_ids)))
    if new["stage"] == "units" and not new["units"] and not new["pilot"]:
        raise UpdateError("pilih minimal satu departemen")
    before = {"status": r["status"], "stage": r["stage"], "pilot": json.loads(r["pilot_json"]),
              "units": json.loads(r["units_json"])}
    if new == before:
        return overview(tenant)
    with _db(write=True) as c:
        c.execute("UPDATE dlp_update_rollouts SET status=?,stage=?,pilot_json=?,units_json=?,"
                  "updated_by=?,updated_at=? WHERE tenant_id=? AND id=?",
                  (new["status"], new["stage"], json.dumps(new["pilot"]),
                   json.dumps(new["units"]), str(actor)[:128], time.time(), tenant, int(rid)))
        s = _bump(c, tenant)
    secure_audit.append(actor, "DLP_AGENT_UPDATE_ROLLOUT_CHANGED", {
        "tenant": tenant, "rollout_id": int(rid), "before": before, "after": new, "seq": s},
        target="dlp_update_rollout:%d" % int(rid))
    return overview(tenant)


def in_ring(ro: dict, host: str, unit_of_host) -> bool:
    ch = dlp_token_bind.canon(host)
    if not ch:
        return False
    if ro["stage"] == "all":
        return True
    if ch in {dlp_token_bind.canon(h) for h in ro["pilot_hosts"]}:
        return True
    return ro["stage"] == "units" and unit_of_host is not None and \
        int(unit_of_host) in set(ro["unit_ids"])


def _host_units(tenant: str) -> dict[str, int]:
    try:
        from . import dlp_device_policy
        return dlp_device_policy.host_units(tenant)
    except Exception:
        return {}


# ── signed entry for one PC ─────────────────────────────────────────────────
def _canonical(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def entry(tenant: str, host: str) -> dict | None:
    """The unsigned body for this PC, or None (no running rollout, PC outside the ring)."""
    tenant = tenancy.normalize(tenant)
    host = dlp_token_bind.clean_host(host)
    ro = active(tenant)
    if not host or not ro or ro["status"] != "running":
        return None
    if not in_ring(ro, host, _host_units(tenant).get(dlp_token_bind.canon(host))):
        return None
    ver = next((v for v in versions() if v["version"] == ro["version"]), None)
    if not ver or not ver["os"]:
        return None
    issued = float(ro["updated_at"] or ro["created_at"] or 0)
    ttl = ROLLBACK_TTL if ro["action"] == "rollback" else UPDATE_TTL
    return {"schema": SCHEMA, "kind": KIND, "tenant": tenant,
            "host": dlp_token_bind.canon(host), "seq": seq(tenant), "rollout_id": int(ro["id"]),
            "action": ro["action"], "version": ro["version"], "packages": ver["os"],
            "window": window(tenant), "issued_at": int(issued), "expires_at": int(issued + ttl)}


def config_fields(tenant: str, host: str) -> dict:
    """Keys for GET /api/dlp/agent/config. Agents before 2.14.0 ignore them."""
    body = entry(tenant, host)
    if body is None:
        return {}
    try:
        key = dlp_playbooks.key_fingerprint()
    except Exception:   # no signing key: no update at all
        return {}
    body["key_sha256"] = key
    raw = _canonical(body)
    ck = (body["tenant"], body["host"], hashlib.sha256(raw).hexdigest())
    with _lock:
        hit = _signed.get(ck)
        if hit:
            _signed.move_to_end(ck)
            return dict(hit)
    out = {"update_payload": base64.b64encode(raw).decode(),
           "update_signature": dlp_playbooks.sign_bytes(raw),
           "update_pubkey": {k: v for k, v in dlp_playbooks.public_key().items()
                             if k in ("n", "e")},
           "update_key_sha256": key}
    with _lock:
        _signed[ck] = out
        while len(_signed) > _SIGNED_MAX:
            _signed.popitem(last=False)
    return dict(out)


# ── what the PCs report ─────────────────────────────────────────────────────
_HDR_TOKEN = re.compile(r"^(state|target|rollout|seq)=([A-Za-z0-9._-]{1,24})$")


def parse_header(raw: str) -> dict:
    out: dict = {}
    for tok in str(raw or "").split()[:8]:
        m = _HDR_TOKEN.match(tok)
        if m:
            out.setdefault(m.group(1), m.group(2))
    if out.get("state") not in AGENT_STATES:
        return {}
    if out.get("target") and not _VERSION.match(out["target"]):
        out.pop("target")
    for k in ("rollout", "seq"):
        try:
            out[k] = max(0, min(10**9, int(out.get(k, 0))))
        except ValueError:
            out[k] = 0
    return out


def record(tenant: str, host: str, raw: str, detail: str = "", agent_version: str = "",
           tok: dict | None = None) -> str:
    """X-Cakra-Update of agent 2.14.0+. Returns the state stored ('' for none).
    A new failed / rolled_back is logged and raised as an agent-health event."""
    host = dlp_token_bind.clean_host(host)
    h = parse_header(raw)
    if not host or not h:
        return ""
    tenant = tenancy.normalize(tenant)
    detail = re.sub(r"[^\x20-\x7e]", "?", str(detail or ""))[:200]
    now = time.time()
    with _db(write=True) as c:
        old = c.execute("SELECT state, target, rollout_id FROM dlp_update_status WHERE "
                        "tenant_id=? AND host=?", (tenant, host)).fetchone()
        moved = not old or (old["state"], old["target"] or "", int(old["rollout_id"] or 0)) != \
            (h["state"], h.get("target", ""), h["rollout"])
        c.execute("INSERT INTO dlp_update_status(tenant_id,host,state,target,rollout_id,seq,"
                  "detail,last_seen,changed_at) VALUES(?,?,?,?,?,?,?,?,?) "
                  "ON CONFLICT(tenant_id,host) DO UPDATE SET state=excluded.state,"
                  "target=excluded.target,rollout_id=excluded.rollout_id,seq=excluded.seq,"
                  "detail=excluded.detail,last_seen=excluded.last_seen,changed_at="
                  "CASE WHEN ? THEN excluded.changed_at ELSE dlp_update_status.changed_at END",
                  (tenant, host, h["state"], h.get("target", ""), h["rollout"], h["seq"],
                   detail, now, now, 1 if moved else 0))
        if moved and h["state"] not in ("idle", "waiting", "downloading"):
            c.execute("INSERT INTO dlp_update_log(tenant_id,host,ts,rollout_id,state,target,"
                      "agent_version,detail) VALUES(?,?,?,?,?,?,?,?)",
                      (tenant, host, now, h["rollout"], h["state"], h.get("target", ""),
                       str(agent_version or "")[:20], detail))
            c.execute("DELETE FROM dlp_update_log WHERE tenant_id=? AND id NOT IN (SELECT id "
                      "FROM dlp_update_log WHERE tenant_id=? ORDER BY id DESC LIMIT 2000)",
                      (tenant, tenant))
    if moved and h["state"] in ("failed", "rolled_back"):
        _alert(tenant, host, h, detail, agent_version, tok, now)
    return h["state"]


def _alert(tenant, host, h, detail, agent_version, tok, now) -> None:
    from . import dlp
    rolled = h["state"] == "rolled_back"
    title = "Update agen gagal, dikembalikan ke versi lama" if rolled else "Update agen gagal"
    ev = {"ts": int(now), "channel": "endpoint", "host": host, "user": "",
          "policy": title, "action": "report", "severity": "high" if rolled else "medium",
          "data_class": "AGENT_HEALTH", "destination": "update agen %s" % h.get("target", ""),
          "destination_type": "local", "path": "", "bytes": 0, "confidence": 0.0,
          "validators": [], "match_count": 0, "evidence": detail,
          "agent": "ref-py/%s" % (agent_version or ""), "kind": "agent_health",
          "health": {"check": "agent_update_" + h["state"], "detail": detail,
                     "rollout_id": h["rollout"], "target": h.get("target", "")},
          "event_id": hashlib.sha256(("update|%s|%s|%s|%s|%d" % (
              tenant, host, h["state"], h.get("target", ""), h["rollout"])).encode())
          .hexdigest()}
    try:
        dlp.ingest("endpoint", [ev], actor="dlp:%s" % ((tok or {}).get("name") or "agent"),
                   tenant=tenant, host=host, token=tok)
    except Exception as e:   # the audit line below is still written
        events.audit("system", "DLP_AGENT_UPDATE_EVENT_FAILED", str(e)[:200])
    secure_audit.append(SYSTEM_ACTOR, "DLP_AGENT_UPDATE_" + h["state"].upper(), {
        "tenant": tenant, "host": host, "target": h.get("target", ""),
        "rollout_id": h["rollout"], "agent_version": agent_version, "detail": detail},
        target="dlp_update_host:%s/%s" % (tenant, host))


# ── page ────────────────────────────────────────────────────────────────────
def _os_key(agent_os: str) -> str:
    s = str(agent_os or "").lower()
    if s.startswith("windows"):
        return "windows"
    if s.startswith("mac") or "darwin" in s:
        return "macos"
    return "linux" if s else ""


def overview(tenant: str) -> dict:
    tenant = tenancy.normalize(tenant)
    pkgs = packages()
    vers = versions(pkgs)
    latest = next((v["version"] for v in vers if v["os"]), "")
    ro = active(tenant)
    hu = _host_units(tenant)
    units = {int(u["id"]): u for u in dlp_token_bind.units(tenant)}
    now = time.time()
    with _db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT s.host, s.agent_version, COALESCE(s.agent_os,'') AS agent_os, s.last_seen, "
            "u.state AS upd_state, u.target AS upd_target, u.rollout_id AS upd_rollout, "
            "u.detail AS upd_detail, u.changed_at AS upd_changed FROM dlp_agent_status s "
            "LEFT JOIN dlp_update_status u ON u.tenant_id=s.tenant_id AND u.host=s.host "
            "WHERE s.tenant_id=? ORDER BY s.last_seen DESC LIMIT 1000", (tenant,))]
        log = [dict(r) for r in c.execute(
            "SELECT host, ts, rollout_id, state, target, agent_version, detail FROM "
            "dlp_update_log WHERE tenant_id=? ORDER BY id DESC LIMIT 50", (tenant,))]
    counts = {"total": 0, "current": 0, "outdated": 0, "manual": 0, "updating": 0,
              "failed": 0, "rolled_back": 0, "offline": 0}
    per_version: dict[str, dict] = {}
    for r in rows:
        v = r.get("agent_version") or ""
        osk = _os_key(r.get("agent_os"))
        r["os"] = osk
        uid = hu.get(dlp_token_bind.canon(r["host"]))
        r["unit"] = (units.get(int(uid)) or {}).get("name", "") if uid is not None else ""
        r["online"] = now - float(r.get("last_seen") or 0) < 86400
        r["auto"] = vtuple(v) >= MIN_AUTO_VERSION
        r["outdated"] = bool(latest) and bool(v) and vtuple(v) < vtuple(latest)
        r["in_ring"] = bool(ro and in_ring(ro, r["host"], uid))
        counts["total"] += 1
        counts["offline"] += 0 if r["online"] else 1
        if r["outdated"]:
            counts["outdated"] += 1
            if not r["auto"]:
                counts["manual"] += 1
        elif v:
            counts["current"] += 1
        st = r.get("upd_state") or ""
        if st in ("downloading", "staged", "applying"):
            counts["updating"] += 1
        elif st in ("failed", "refused"):
            counts["failed"] += 1
        elif st == "rolled_back":
            counts["rolled_back"] += 1
        pv = per_version.setdefault(v or "?", {"version": v or "?", "windows": 0, "linux": 0,
                                               "macos": 0, "other": 0, "total": 0})
        pv[osk if osk in OS_LABEL else "other"] += 1
        pv["total"] += 1
    return {"ok": True, "tenant": tenant, "packages": pkgs, "versions": vers,
            "latest": latest, "min_auto": ".".join(map(str, MIN_AUTO_VERSION)),
            "window": window(tenant), "default_window": dict(DEFAULT_WINDOW),
            "seq": seq(tenant), "active": ro, "rollouts": rollouts(tenant),
            "hosts": rows, "counts": counts,
            "per_version": sorted(per_version.values(), key=lambda x: vtuple(x["version"]),
                                  reverse=True),
            "units": [{"id": u["id"], "name": u["name"], "code": u.get("code", "")}
                      for u in units.values()],
            "log": log}
