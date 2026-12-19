"""SIEM core: sumber data, index event, detections, incidents, allowlist.

Alur: ingest() → normalisasi → simpan ke siem_events → detect.evaluate()
(batch baru + riwayat sepanjang jendela tiap rule agregat, supaya threshold
lintas-batch tetap akurat) → dedup/cooldown per rule+entity → siem_detections
→ hook SOAR.

False-positive control tambahan di sini:
  - Cooldown per rule+entity mencegah alert berulang dari satu kejadian.
  - Allowlist + default loopback dimuat ke engine.
  - Event non-dict / rusak dibuang sebelum evaluasi.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import sqlite3
import threading
import time

from . import detect, events, tenancy

# EICAR (uji antivirus, bukan malware aktif) — hash exact untuk demo deteksi.
_DEFAULT_BAD_HASHES = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
}
_ALLOW_KINDS = {"ip", "cidr", "user", "path", "process", "disabled_rule", "malware_hash"}

_EVENT_FIELDS = (
    "host", "src_ip", "dst_ip", "user", "action", "path", "status", "severity",
    "dst_port", "sha256", "old_sha256", "new_sha256", "change", "process",
    "indicator", "detail", "method", "query", "body", "service",
    "qname", "qtype", "domain", "bytes_out", "bytes_in", "proto", "share",
    "parent_process", "parent_detail", "md5", "src_port",
    "unit_id", "function_code", "authorized", "ot_protocol", "register",
    "risk_score",
    # data flow of DLP events, filled by dlp_flow (CAKRA-32)
    "direction", "origin_type", "origin", "origin_derived", "dest_type", "dest_name", "file_name",
)

_INT_FIELDS = {"dst_port", "bytes_out", "bytes_in", "src_port",
               "unit_id", "function_code", "risk_score", "origin_derived"}

_COOLDOWN = {
    "AUTH-BRUTE-001": 300,
    "WEB-SQLI-001": 120,
    "NET-SCAN-001": 300,
    "FIM-SENS-001": 600,
    "ROOTKIT-001": 900,
    "MALWARE-HASH-001": 3600,
    "MALWARE-BEHAV-001": 600,
    "NET-DNS-C2-001": 900,
    "NET-LATERAL-001": 600,
    "NET-EXFIL-001": 600,
    "IOC-MATCH-001": 1800,
    "HUNT-ALERT-001": 1800,
    "SOURCE-SILENT-001": 3600,
    "DECEPTION-001": 1800,
    "DECEPTION-002": 1800,
    "UEBA-ANOMALY-001": 1800,
    "OT-ANOMALY-001": 900,
    "DLP-EMAIL-001": 1800,
    "DLP-WEB-001": 1800,
    "DLP-MALWARE-001": 60,
    "DLP-TAMPER-001": 300,
    "DLP-VOLUME-001": 3600,
    "DSPM-SECRET-001": 86400,
}

_HOOKS = []


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS siem_sources(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, name TEXT UNIQUE, kind TEXT, token TEXT UNIQUE,
              enabled INTEGER DEFAULT 1, note TEXT, last_event REAL,
              event_count INTEGER DEFAULT 0);
            CREATE TABLE IF NOT EXISTS siem_events(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, source TEXT, type TEXT, host TEXT, src_ip TEXT, dst_ip TEXT,
              user TEXT, action TEXT, path TEXT, status TEXT, severity TEXT,
              dst_port INTEGER, sha256 TEXT, old_sha256 TEXT, new_sha256 TEXT,
              change TEXT, process TEXT, indicator TEXT, detail TEXT,
              method TEXT, query TEXT, body TEXT, service TEXT,
              qname TEXT, qtype TEXT, domain TEXT, bytes_out INTEGER,
              bytes_in INTEGER, proto TEXT, share TEXT,
              signals_json TEXT, raw_json TEXT);
            CREATE INDEX IF NOT EXISTS idx_siem_events_ts ON siem_events(ts);
            CREATE INDEX IF NOT EXISTS idx_siem_events_type ON siem_events(type, ts);
            CREATE TABLE IF NOT EXISTS siem_detections(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, rule_id TEXT, category TEXT, severity TEXT, confidence REAL,
              entity TEXT, title TEXT, description TEXT, evidence_json TEXT,
              mitre_json TEXT,
              status TEXT DEFAULT 'open', source TEXT, incident_id INTEGER);
            CREATE INDEX IF NOT EXISTS idx_siem_det_ts ON siem_detections(ts);
            CREATE TABLE IF NOT EXISTS siem_cooldown(
              rule_id TEXT, entity TEXT, until REAL, PRIMARY KEY(rule_id, entity));
            CREATE TABLE IF NOT EXISTS siem_allowlist(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, kind TEXT, value TEXT, note TEXT, actor TEXT);
            CREATE TABLE IF NOT EXISTS siem_incidents(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, title TEXT, severity TEXT, status TEXT DEFAULT 'open',
              assignee TEXT, detection_ids TEXT, summary TEXT, updated REAL);
            CREATE TABLE IF NOT EXISTS siem_incident_notes(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, incident_id INTEGER, actor TEXT, note TEXT, kind TEXT DEFAULT 'note');
            CREATE INDEX IF NOT EXISTS idx_siem_notes ON siem_incident_notes(incident_id, id);
            CREATE TABLE IF NOT EXISTS siem_pending(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, first_id INTEGER, last_id INTEGER, source TEXT, tenant_id TEXT,
              attempts INTEGER DEFAULT 0);
            """
        )
        have = {r["name"] for r in c.execute("PRAGMA table_info(siem_events)").fetchall()}
        for col in ("method", "query", "body", "service", "qname", "qtype",
                    "domain", "proto", "share", "parent_process", "parent_detail",
                    "md5", "authorized", "ot_protocol", "register", "direction",
                    "origin_type", "origin", "dest_type", "dest_name", "file_name"):
            if col not in have:
                c.execute("ALTER TABLE siem_events ADD COLUMN %s TEXT" % col)
        for col in ("bytes_out", "bytes_in", "src_port", "unit_id",
                    "function_code", "risk_score", "origin_derived"):
            if col not in have:
                c.execute("ALTER TABLE siem_events ADD COLUMN %s INTEGER" % col)
        # L10: `ts` is the time detection uses, `client_ts` what the client claimed.
        if "client_ts" not in have:
            c.execute("ALTER TABLE siem_events ADD COLUMN client_ts REAL")
        det_cols = {r["name"] for r in c.execute("PRAGMA table_info(siem_detections)").fetchall()}
        if "mitre_json" not in det_cols:
            c.execute("ALTER TABLE siem_detections ADD COLUMN mitre_json TEXT")
        for tbl in ("siem_sources", "siem_events", "siem_detections",
                    "siem_incidents"):
            tenancy.ensure_column(c, tbl)
        # CAKRA-49: the row an incident was opened from ("dlp_event:12", "detection:7").
        inc_cols = {r["name"] for r in c.execute("PRAGMA table_info(siem_incidents)").fetchall()}
        if "source_ref" not in inc_cols:
            c.execute("ALTER TABLE siem_incidents ADD COLUMN source_ref TEXT")
        c.execute("CREATE INDEX IF NOT EXISTS idx_siem_inc_source_ref ON siem_incidents(source_ref)")
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_siem_det_tenant_ts "
            "ON siem_detections(tenant_id, ts)")
        # L25: detection window (tenant_id, ts range); L4: dedup lookup per rule+entity.
        c.execute("CREATE INDEX IF NOT EXISTS idx_siem_events_tenant_ts "
                  "ON siem_events(tenant_id, ts)")
        # L9: history of the aggregate rules, read per type + time range + source IP.
        c.execute("CREATE INDEX IF NOT EXISTS idx_siem_events_window "
                  "ON siem_events(tenant_id, type, ts, src_ip)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_siem_det_rule_entity "
                  "ON siem_detections(rule_id, entity, ts)")
        # L32: hunts and search per source; open detections on the dashboard.
        c.execute("CREATE INDEX IF NOT EXISTS idx_siem_events_source ON siem_events(source, ts)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_siem_det_status ON siem_detections(status, tenant_id)")
        # CAKRA-32: other events of the same file. Partial, so only DLP rows pay for it.
        for name, col in (("sha", "sha256"), ("file", "file_name COLLATE NOCASE")):
            c.execute("CREATE INDEX IF NOT EXISTS idx_siem_events_dlp_%s ON siem_events("
                      "tenant_id, %s, ts) WHERE %s IS NOT NULL AND "
                      "type IN ('dlp_email','dlp_web','dlp_endpoint')" % (name, col, col.split()[0]))
        _migrate_source_tokens(c)
    optimize(everything=True)
    _invalidate_allow()
    _invalidate_stats()


def _token_hash(token: str) -> str:
    return "sha256:" + hashlib.sha256(str(token).encode()).hexdigest()


def _migrate_source_tokens(c) -> None:
    """T2: keep only hashes. Sources written by the panel itself (DLP, DSPM)
    never ingest over HTTP, so they get no token at all."""
    c.execute("UPDATE siem_sources SET token=NULL WHERE token IS NOT NULL AND note IN "
              "('DLP email connector','DLP web connector','DLP endpoint connector',"
              "'DSPM scanner')")
    for r in c.execute("SELECT id, token FROM siem_sources WHERE token IS NOT NULL "
                       "AND token NOT LIKE 'sha256:%'").fetchall():
        c.execute("UPDATE siem_sources SET token=? WHERE id=?",
                  (_token_hash(r["token"]), r["id"]))


def public_source(row) -> dict:
    """Source row without its token column."""
    d = dict(row)
    d["has_token"] = bool(d.pop("token", None))
    return d


# L3: SQLite treats LIMIT -1 as "no limit"; every list function clamps instead.
def clamp_limit(limit, default: int = 100, hi: int = 1000) -> int:
    try:
        n = int(limit)
    except (TypeError, ValueError):
        n = default
    return max(1, min(n, hi))


# ── hooks ──────────────────────────────────────────────────────────────────
def register_hook(fn) -> None:
    if fn not in _HOOKS:
        _HOOKS.append(fn)


def _fire(det: dict) -> None:
    for fn in list(_HOOKS):
        try:
            fn(det)
        except Exception:
            continue


# ── allowlist ──────────────────────────────────────────────────────────────
def _allow_rows() -> list[dict]:
    with events.db() as c:
        cur = c.execute("SELECT * FROM siem_allowlist ORDER BY id DESC LIMIT 500")
        return [dict(r) for r in cur.fetchall()]


def _bad_hashes() -> set[str]:
    out = set(_DEFAULT_BAD_HASHES)
    for item in os.environ.get("GARUDA_MALWARE_HASHES", "").split(","):
        item = item.strip().lower()
        if item:
            out.add(item)
    return out


def _ioc_feed() -> tuple[set[str], set[str], set[str]]:
    ips: set[str] = set()
    domains: set[str] = set()
    hashes: set[str] = set()
    try:
        with events.db() as c:
            rows = c.execute("SELECT type, value FROM iocs").fetchall()
    except Exception:
        return ips, domains, hashes
    for row in rows:
        kind = str(row["type"] or "").lower()
        value = str(row["value"] or "").strip()
        if not value:
            continue
        if kind in ("ip", "ipv4", "ipv6", "ipv4-addr", "ipv6-addr"):
            ips.add(value)
        elif kind in ("domain", "domain-name", "hostname"):
            domains.add(value.lower().rstrip("."))
        elif kind in ("sha256", "file:hashes.'sha-256'", "file-hash"):
            hashes.add(value.lower())
    return ips, domains, hashes


_ALLOW_LOCK = threading.Lock()
_ALLOW_CACHE: dict = {"key": None, "cfg": None}


def _invalidate_allow() -> None:
    with _ALLOW_LOCK:
        _ALLOW_CACHE["key"] = None


def _allow_key():
    """Cheap change detector. Both tables use AUTOINCREMENT ids, so (count, max id)
    changes on every insert/delete, also when written by another module or worker."""
    with events.db() as c:
        a = c.execute("SELECT COUNT(*), COALESCE(MAX(id),0) FROM siem_allowlist").fetchone()
        try:
            i = c.execute("SELECT COUNT(*), COALESCE(MAX(id),0) FROM iocs").fetchone()
            ioc = (int(i[0]), int(i[1]))
        except Exception:
            ioc = (-1, -1)
    return (int(a[0]), int(a[1]), ioc, os.environ.get("GARUDA_MALWARE_HASHES", ""))


def allow_config() -> dict:
    """Allowlist + IOC feed. Cached until the allowlist or IOC table changes
    (L4); a copy is returned so callers may mutate it."""
    key = _allow_key()
    with _ALLOW_LOCK:
        if _ALLOW_CACHE["key"] == key and _ALLOW_CACHE["cfg"] is not None:
            cfg = _ALLOW_CACHE["cfg"]
            return {k: list(v) for k, v in cfg.items()}
    cfg = _build_allow_config()
    with _ALLOW_LOCK:
        _ALLOW_CACHE["key"], _ALLOW_CACHE["cfg"] = key, cfg
    return {k: list(v) for k, v in cfg.items()}


def _build_allow_config() -> dict:
    bad_ips, bad_domains, bad_hashes = _ioc_feed()
    cfg = {"ips": ["127.0.0.1", "::1"], "cidrs": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
           "users": [], "paths": [], "processes": [], "disabled_rules": [],
           "malware_hashes": sorted(_bad_hashes() | bad_hashes),
           "bad_ips": sorted(bad_ips), "bad_domains": sorted(bad_domains)}
    for row in _allow_rows():
        kind, value = str(row.get("kind")), str(row.get("value") or "")
        if not value:
            continue
        if kind == "ip":
            cfg["ips"].append(value)
        elif kind == "cidr":
            cfg["cidrs"].append(value)
        elif kind == "user":
            cfg["users"].append(value)
        elif kind == "path":
            cfg["paths"].append(value)
        elif kind == "process":
            cfg["processes"].append(value)
        elif kind == "disabled_rule":
            cfg["disabled_rules"].append(value)
        elif kind == "malware_hash":
            cfg["malware_hashes"].append(value.lower())
    return cfg


def add_allow(kind: str, value: str, note: str = "", actor: str = "operator") -> dict:
    kind = str(kind or "").strip().lower()
    value = str(value or "").strip()
    if kind not in _ALLOW_KINDS:
        raise ValueError("kind allowlist tidak valid: " + kind)
    if not value:
        raise ValueError("value allowlist kosong")
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO siem_allowlist(ts,kind,value,note,actor) VALUES(?,?,?,?,?)",
            (time.time(), kind, value[:512], str(note or "")[:256], actor),
        )
        aid = int(cur.lastrowid)
    _invalidate_allow()
    events.audit(actor, "SIEM_ALLOW_ADD", "%s=%s #%d" % (kind, value[:120], aid))
    return {"ok": True, "id": aid}


def del_allow(allow_id: int, actor: str = "operator") -> dict:
    with events.db() as c:
        c.execute("DELETE FROM siem_allowlist WHERE id=?", (int(allow_id),))
    _invalidate_allow()
    events.audit(actor, "SIEM_ALLOW_DEL", "#%d" % int(allow_id))
    return {"ok": True}


def list_allow() -> list[dict]:
    return _allow_rows()


# ── ingest limits (L11) ────────────────────────────────────────────────────
# A request over the size limit gets 413 (send smaller batches), a source over its
# rate gets 429 + Retry-After. Nothing of a refused request is stored, so a client
# may simply send it again.
class IngestLimitError(Exception):
    def __init__(self, status: int, detail: str, retry_after: int = 0) -> None:
        super().__init__(detail)
        self.status, self.detail, self.retry_after = status, detail, retry_after


def _env_limit(name: str, default: int) -> int:
    try:
        val = int(os.environ.get(name, "") or default)
    except ValueError:
        return default
    return val if val > 0 else default


def ingest_limits() -> dict:
    """Per source. The event burst always fits one full request."""
    per_request = _env_limit("GARUDA_SIEM_INGEST_MAX_EVENTS", 20000)
    return {"max_events": per_request,
            "requests_pm": _env_limit("GARUDA_SIEM_INGEST_RPM", 1200),
            "events_pm": max(per_request, _env_limit("GARUDA_SIEM_INGEST_EPM", 300000))}


_BUCKET_LOCK = threading.Lock()
_BUCKETS: dict[str, list[float]] = {}  # key -> [requests left, events left, updated]


def check_ingest_limit(key: str, count: int, now: float | None = None) -> None:
    """Token bucket per source. Raises IngestLimitError without taking anything."""
    lim = ingest_limits()
    if count > lim["max_events"]:
        raise IngestLimitError(413, "terlalu banyak event: %d, maksimal %d per request"
                               % (count, lim["max_events"]))
    now = time.monotonic() if now is None else float(now)
    req_cap, ev_cap = float(lim["requests_pm"]), float(lim["events_pm"])
    with _BUCKET_LOCK:
        if len(_BUCKETS) > 4096:
            for k in [k for k, b in _BUCKETS.items() if now - b[2] > 60]:
                del _BUCKETS[k]
        reqs, evs, at = _BUCKETS.get(key, (req_cap, ev_cap, now))
        gone = max(0.0, now - at)
        reqs = min(req_cap, reqs + gone * req_cap / 60.0)
        evs = min(ev_cap, evs + gone * ev_cap / 60.0)
        wait = max((1 - reqs) * 60.0 / req_cap, (count - evs) * 60.0 / ev_cap)
        if wait > 0:
            _BUCKETS[key] = [reqs, evs, now]
            raise IngestLimitError(
                429, "batas ingest sumber tercapai (%d request, %d event per menit)"
                % (lim["requests_pm"], lim["events_pm"]), max(1, math.ceil(wait)))
        _BUCKETS[key] = [reqs - 1, evs - count, now]


# ── ingest ─────────────────────────────────────────────────────────────────
TS_FUTURE = 60.0          # clock skew that is accepted as is
TS_PAST = 365 * 86400.0   # older than this is a broken clock, not a late agent


def clamp_ts(raw, now: float) -> tuple[float, float | None]:
    """(time used for detection, time the client claimed). A late event keeps its
    own time; a time that cannot be true is replaced by the arrival time."""
    try:
        claimed = float(raw) if raw not in (None, "") else None
    except (TypeError, ValueError, OverflowError):
        claimed = None
    if claimed is None or not math.isfinite(claimed):
        return now, None
    ok = now - TS_PAST <= claimed <= now + TS_FUTURE
    return (claimed if ok else now), claimed


def _norm(source: str, ev: dict, now: float) -> dict | None:
    if not isinstance(ev, dict):
        return None
    ts, client_ts = clamp_ts(ev.get("ts"), now)
    row = {
        "ts": ts,
        "client_ts": client_ts,
        "source": source[:64],
        "type": str(ev.get("type") or "event").lower()[:32],
        "signals": ev.get("signals"),
        "signals_json": events.fit_json(ev.get("signals"), 16384) if ev.get("signals") is not None else "",
        "raw_json": events.fit_json(ev, 16384),
    }
    for key in _EVENT_FIELDS:
        val = ev.get(key)
        if val is None:
            row[key] = None
        elif key in _INT_FIELDS:
            try:
                row[key] = int(val)
            except (TypeError, ValueError, OverflowError):
                row[key] = None
            if row[key] is not None and not -2**63 <= row[key] < 2**63:
                row[key] = None
        else:
            row[key] = str(val)[:1024]
    return row


def _store_events(rows: list[dict], tenant: str = "default") -> int:
    """Insert rows; returns the id of the last one (ids of one call are contiguous)."""
    if not rows:
        return 0
    cols = ["ts", "client_ts", "source", "type", "signals_json", "raw_json",
            *_EVENT_FIELDS, "tenant_id"]
    with events.db() as c:
        c.executemany(
            "INSERT INTO siem_events(%s) VALUES(%s)" % (
                ",".join(cols), ",".join("?" for _ in cols)),
            [[row.get(k) for k in cols[:-1]] + [tenant] for row in rows],
        )
        return int(c.execute("SELECT MAX(id) FROM siem_events").fetchone()[0])


def _recent(now: float, seconds: float = 600, limit: int = 5000,
            tenant: str | None = None, type_: str = "") -> list[dict]:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    lim = clamp_limit(limit, 5000, 50000)
    # L25: without table statistics SQLite picks idx_siem_events_tenant (which
    # covers nearly every row) and walks back to the first row. Force the ts
    # range index; fall back to the plain query if an index is missing.
    idx = "idx_siem_events_tenant_ts" if w else "idx_siem_events_ts"
    if type_:
        w, args = w + " AND type=?", [*args, type_]
        idx = "idx_siem_events_window" if tenant is not None else "idx_siem_events_type"
    sql = "SELECT * FROM siem_events %s WHERE ts>=?%s ORDER BY id DESC LIMIT ?"
    with events.db() as c:
        try:
            rows = c.execute(sql % ("INDEXED BY " + idx, w),
                             [now - seconds, *args, lim]).fetchall()
        except sqlite3.OperationalError:
            rows = c.execute(sql % ("", w), [now - seconds, *args, lim]).fetchall()
        return [_event(r) for r in rows]


def _event(row) -> dict:
    d = dict(row)
    try:
        d["signals"] = json.loads(d.get("signals_json") or "null")
    except Exception:
        d["signals"] = None
    return d


_HISTORY_COLS = ("ts", "type", "src_ip", "dst_ip", "user", "action", "dst_port", "host",
                 "service", "qname", "qtype", "domain", "bytes_out", "bytes_in", "share",
                 "process", "signals_json")
_HISTORY_ROWS = 50000


def _history(rows: list[dict], first_id: int, tenant: str) -> list[dict]:
    """Stored events the aggregate rules need to judge this batch (L9): per type only
    that rule's own window, around the time of the new events, and only for the
    groups (source IP, DLP user) that occur in the batch. Reads the window index."""
    by_type: dict[str, list[dict]] = {}
    for r in rows:
        by_type.setdefault(r["type"], []).append(r)
    plan = []
    for typ, (seconds, key) in detect.HISTORY.items():
        new = by_type.get(typ) or []
        if typ == "auth":  # a successful login cannot complete a brute force
            new = [r for r in new if str(r.get("action") or "").lower() in detect._AUTH_FAIL]
        plan.append(((typ,), seconds, key, new))
    dlp_rows = [r for t in detect.DLP_TYPES for r in by_type.get(t) or []]
    if dlp_rows:
        window = min(int(detect._dlp_tuning().get("volume_window", 600)),
                     detect.MAX_VOLUME_WINDOW)
        plan.append((detect.DLP_TYPES, window, "user", dlp_rows))
    out: list[dict] = []
    with events.db() as c:
        for types, seconds, key, new in plan:
            where, args = "", []
            if key:
                # rows without the key fall back to another field in the dlp rule
                if not any(r.get(key) for r in new) and key != "user":
                    continue
                where = " AND (%s IN (SELECT value FROM json_each(?))%s)" % (
                    key, " OR user IS NULL" if key == "user" else "")
                args = [json.dumps(sorted({str(r[key]) for r in new if r.get(key)}))]
            if not new or seconds <= 0:
                continue
            for lo, hi in _time_ranges([r["ts"] for r in new], seconds):
                for typ in types:
                    cur = c.execute(
                        "SELECT %s FROM siem_events INDEXED BY idx_siem_events_window "
                        "WHERE tenant_id=? AND type=? AND ts>=? AND ts<=? AND id<?%s "
                        "ORDER BY ts DESC LIMIT ?" % (",".join(_HISTORY_COLS), where),
                        [tenant, typ, lo, hi, first_id, *args, _HISTORY_ROWS])
                    out.extend(_event(r) for r in cur.fetchall())
    return out


def _time_ranges(times: list[float], seconds: float) -> list[tuple[float, float]]:
    """Merge the windows around each time; newest 50 ranges (a scattered backlog)."""
    out: list[list[float]] = []
    for t in sorted(times, reverse=True):
        if out and out[-1][0] <= t + seconds:
            out[-1][0] = t - seconds
        elif len(out) == 50:
            break
        else:
            out.append([t - seconds, t + seconds])
    return [(lo, hi) for lo, hi in out]


def _blocked(c, det: dict, now: float, window: float, tenant: str) -> bool:
    """Cooldown per rule+entity+tenant, and one detection per evaluation window. The
    same event time means the same event: judged again after a restart."""
    entity = "%s|%s" % (tenant, det["entity"])
    r = c.execute("SELECT until FROM siem_cooldown WHERE rule_id=? AND entity=?",
                  (det["rule_id"], entity)).fetchone()
    if r and float(r["until"] or 0) > now:
        return True
    return c.execute(
        "SELECT 1 FROM siem_detections WHERE rule_id=? AND entity=? AND tenant_id=? "
        "AND (ts>=? OR ts=?) LIMIT 1",
        (det["rule_id"], det["entity"], tenant, now - window, det["ts"])).fetchone() is not None


def _insert_detection(c, det: dict, source: str, tenant: str) -> int:
    cur = c.execute(
        "INSERT INTO siem_detections(ts,rule_id,category,severity,confidence,entity,"
        "title,description,evidence_json,mitre_json,status,source,tenant_id) VALUES(?,?,?,?,?,?,?,?,?,?, 'open',?,?)",
        (det["ts"], det["rule_id"], det["category"], det["severity"],
         float(det.get("confidence") or 0.9), det["entity"], det["title"],
         det["description"], json.dumps(det.get("evidence") or {}, ensure_ascii=False),
         json.dumps(det.get("mitre") or [], ensure_ascii=False), source, tenant))
    return int(cur.lastrowid)


def store_detection(det: dict, source: str = "internal", tenant: str = "default",
                    window: float = 600.0) -> dict | None:
    """Simpan detection dengan dedup/cooldown. Dipakai ingest dan modul lain (hunt,
    health, deception). Cooldown dan detection ditulis dalam satu transaksi, jadi
    cooldown tidak pernah aktif tanpa detection-nya."""
    now = time.time()
    with events.db() as c:  # cheap answer for the common case, without the write lock
        if _blocked(c, det, now, window, tenant):
            return None
    with events.db(write=True) as c:
        if _blocked(c, det, now, window, tenant):
            return None
        det_id = _insert_detection(c, det, source, tenant)
        c.execute(
            "INSERT INTO siem_cooldown(rule_id,entity,until) VALUES(?,?,?) "
            "ON CONFLICT(rule_id,entity) DO UPDATE SET until=excluded.until",
            (det["rule_id"], "%s|%s" % (tenant, det["entity"]),
             now + _COOLDOWN.get(det["rule_id"], 300)))
    _invalidate_stats()
    det["id"] = det_id
    det["source"] = source
    det["tenant"] = tenant
    _fire(det)
    return det


_ACTIVE: set[int] = set()     # pending batches this process is evaluating right now
_IOC_SEEN: dict[str, tuple] = {}


def store_batch(source: str, evs: list[dict], tenant: str = "default") -> dict:
    """First half of ingest: events, source counter and a 'not evaluated yet' marker
    in one transaction. Joins the caller's transaction, so a caller can commit its own
    bookkeeping together with the events (L16/L17). Follow with evaluate_batch()."""
    tenant = tenancy.normalize(tenant)
    now = time.time()
    rows = [r for r in (_norm(source, e, now) for e in (evs or [])) if r]
    batch = {"rows": rows, "source": source, "tenant": tenant, "first_id": 0, "pending": 0}
    with events.db(write=True) as c:
        if rows:
            last = _store_events(rows, tenant=tenant)
            batch["first_id"] = last - len(rows) + 1
            cur = c.execute("INSERT INTO siem_pending(ts,first_id,last_id,source,tenant_id) "
                            "VALUES(?,?,?,?,?)", (now, batch["first_id"], last, source, tenant))
            batch["pending"] = int(cur.lastrowid)
            _ACTIVE.add(batch["pending"])
        c.execute("UPDATE siem_sources SET last_event=?, event_count=COALESCE(event_count,0)+? "
                  "WHERE name=?", (now, len(rows), source))
    return batch


def evaluate_batch(batch: dict) -> list[dict]:
    """Second half of ingest. The marker is only removed when every rule ran; after a
    crash or an error evaluate_pending() does the batch again."""
    if not batch["rows"]:
        return []
    try:
        stored = _evaluate(batch)
        with events.db() as c:
            c.execute("DELETE FROM siem_pending WHERE id=?", (batch["pending"],))
        return stored
    except Exception as exc:
        # The events are stored: an error here must not make the sender repeat them.
        events.audit("siem", "SIEM_EVAL_ERROR", "batch #%d %s: %s" % (
            batch["pending"], type(exc).__name__, str(exc)[:200]))
        return []
    finally:
        _ACTIVE.discard(batch["pending"])


def _evaluate(batch: dict) -> list[dict]:
    rows, source, tenant = batch["rows"], batch["source"], batch["tenant"]
    now = time.time()
    try:
        from . import deception
        deception.inspect(rows, now, tenant)
    except Exception as exc:
        events.audit("siem", "DECEPTION_ERROR", str(exc)[:240])
    allow = detect.Allow(allow_config())
    # Riwayat di-scope ke tenant batch ini → antar-tenant tidak saling memicu, dan
    # tidak memuat batch ini sendiri → tiap event dihitung satu kali.
    dets = detect.evaluate(rows, allow, now=now,
                           history=_history(rows, batch["first_id"], tenant))
    try:
        from . import sigma
        dets.extend(sigma.evaluate(rows, allow, now=now))
    except Exception as exc:
        events.audit("siem", "SIGMA_ERROR", str(exc)[:240])
    found = [(det, 600.0) for det in dets]
    found += [(det, 3600.0) for det in _new_iocs(allow, now, tenant)]

    stored, seen = [], set()
    for det, window in found:
        key = (det["rule_id"], det["entity"])
        if key in seen:
            continue
        seen.add(key)
        if store_detection(det, source, tenant, window):
            stored.append(det)
    return stored


def _new_iocs(allow, now: float, tenant: str) -> list[dict]:
    """Events are matched against the IOC/hash lists on arrival. When a list changes,
    check the last hour once more (the window of those two rules)."""
    with _ALLOW_LOCK:
        key = _ALLOW_CACHE["key"]
    before = _IOC_SEEN.get(tenant)
    _IOC_SEEN[tenant] = key
    if before is None or key is None or before == key:
        return []
    rows = [r for t in ("file", "network", "dns")
            for r in _recent(now, 3600 if t == "file" else 600, _HISTORY_ROWS, tenant, t)]
    return detect.evaluate(rows, allow, now=now, only={"IOC-MATCH-001", "MALWARE-HASH-001"})


def evaluate_pending(min_age: float = 60.0) -> int:
    """Evaluate batches whose process died between storing and evaluating."""
    with events.db() as c:
        todo = [dict(r) for r in c.execute(
            "SELECT * FROM siem_pending WHERE ts<=? ORDER BY id LIMIT 50",
            (time.time() - min_age,)).fetchall()]
    done = 0
    for p in todo:
        if p["id"] in _ACTIVE:
            continue
        with events.db() as c:
            if int(p["attempts"] or 0) >= 3:
                c.execute("DELETE FROM siem_pending WHERE id=?", (p["id"],))
            else:
                c.execute("UPDATE siem_pending SET attempts=attempts+1 WHERE id=?", (p["id"],))
            rows = [_event(r) for r in c.execute(
                "SELECT * FROM siem_events WHERE id BETWEEN ? AND ? ORDER BY id",
                (p["first_id"], p["last_id"])).fetchall()]
        if int(p["attempts"] or 0) >= 3:
            events.audit("siem", "SIEM_EVAL_GIVEUP", "batch #%d event #%d-#%d" % (
                p["id"], p["first_id"], p["last_id"]))
            continue
        _ACTIVE.add(p["id"])
        evaluate_batch({"rows": rows, "source": p["source"], "tenant": p["tenant_id"],
                        "first_id": p["first_id"], "pending": p["id"]})
        if not rows:  # removed by retention in the meantime
            _ACTIVE.discard(p["id"])
            with events.db() as c:
                c.execute("DELETE FROM siem_pending WHERE id=?", (p["id"],))
        done += 1
    return done


def ingest(source: str, evs: list[dict], actor: str = "ingest",
           tenant: str = "default") -> dict:
    batch = store_batch(source, evs, tenant)
    return {"accepted": len(batch["rows"]), "detections": evaluate_batch(batch)}


# ── detections & incidents ─────────────────────────────────────────────────
def _detection(row) -> dict:
    d = dict(row)
    for key, col, empty in (("evidence", "evidence_json", {}), ("mitre", "mitre_json", [])):
        try:
            d[key] = json.loads(d.get(col) or "null") or empty
        except Exception:
            d[key] = empty
    return d


def get_detection(det_id: int, tenant: str | None = None) -> dict | None:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        r = c.execute("SELECT * FROM siem_detections WHERE id=?%s" % w,
                      [int(det_id), *args]).fetchone()
    return _detection(r) if r else None


_CHANNEL_SQL = ("COALESCE(CASE WHEN json_valid(evidence_json) THEN COALESCE("
                "NULLIF(json_extract(evidence_json,'$.channel'),''),"
                "NULLIF(json_extract(evidence_json,'$.policy'),'')) END, source, '')")


def list_detections(limit: int = 100, status: str = "", tenant: str | None = None,
                    *, severity: str = "", rule: str = "", channel: str = "",
                    since: float = 0, q: str = "", mentions: str = "") -> list[dict]:
    """Newest first. Every filter runs in SQL before LIMIT (L29). `q` looks in the
    visible text, `mentions` also in the evidence."""
    sql = "SELECT * FROM siem_detections WHERE 1=1"
    args: list = []
    for value, cond in ((status, "COALESCE(NULLIF(status,''),'open')=?"),
                        (severity.lower(), "LOWER(severity)=?"),
                        (rule.lower(), "INSTR(LOWER(rule_id),?)>0"),
                        (channel.lower(), "INSTR(LOWER(%s),?)>0" % _CHANNEL_SQL),
                        (float(since or 0), "ts>=?")):
        if value:
            sql += " AND " + cond
            args.append(value)
    for needle, cols in ((q, ("rule_id", "title", "description", "entity", "source")),
                         (mentions, ("entity", "title", "description", "source",
                                     "evidence_json"))):
        if needle:
            sql += " AND INSTR(LOWER(%s),?)>0" % "||' '||".join(
                "COALESCE(%s,'')" % col for col in cols)
            args.append(needle.lower())
    w, wargs = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        return [_detection(r) for r in c.execute(
            sql + w + " ORDER BY id DESC LIMIT ?",
            [*args, *wargs, clamp_limit(limit, 100, 1000)]).fetchall()]


def set_detection_status(det_id: int, status: str, actor: str = "operator") -> dict:
    status = str(status or "").strip().lower()
    if status not in ("open", "ack", "closed", "false_positive"):
        raise ValueError("status deteksi tidak valid")
    with events.db() as c:
        c.execute("UPDATE siem_detections SET status=? WHERE id=?", (status, int(det_id)))
    _invalidate_stats()
    events.audit(actor, "SIEM_DETECTION_STATUS", "#%d %s" % (int(det_id), status))
    return {"ok": True}


def create_incident(title: str, severity: str, detection_ids: list[int] | None = None,
                    summary: str = "", actor: str = "soar", tenant: str = "",
                    source_ref: str = "") -> dict:
    now = time.time()
    det_ids = [int(x) for x in (detection_ids or [])]
    with events.db(write=True) as c:
        if not tenant and det_ids:  # T15: stay in the tenant of the detection
            r = c.execute("SELECT tenant_id FROM siem_detections WHERE id=?", (det_ids[0],)).fetchone()
            tenant = r["tenant_id"] if r else ""
        cur = c.execute(
            "INSERT INTO siem_incidents(ts,title,severity,status,assignee,detection_ids,"
            "summary,updated,tenant_id,source_ref) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (now, str(title)[:256], str(severity or "medium"), "open", "",
             json.dumps(det_ids), str(summary)[:4000], now, tenancy.normalize(tenant),
             str(source_ref or "")[:64]))
        iid = int(cur.lastrowid)
        if det_ids:
            c.executemany("UPDATE siem_detections SET incident_id=? WHERE id=?",
                          [(iid, d) for d in det_ids])
    _invalidate_stats()
    events.audit(actor, "IR_INCIDENT_OPEN", "#%d %s" % (iid, title[:120]))
    return get_incident(iid) or {"id": iid}


def incident_for_ref(source_ref: str) -> int | None:
    """CAKRA-49: id of the incident already opened from this row, if any."""
    with events.db() as c:
        r = c.execute("SELECT id FROM siem_incidents WHERE source_ref=? ORDER BY id LIMIT 1",
                      (str(source_ref),)).fetchone()
    return int(r["id"]) if r else None


def incidents_for_refs(refs: list[str]) -> dict[str, int]:
    """CAKRA-49: {source_ref: incident id} for the rows shown on one page."""
    refs = [str(x) for x in refs if x][:500]
    if not refs:
        return {}
    with events.db() as c:
        rows = c.execute("SELECT source_ref, MIN(id) AS id FROM siem_incidents WHERE source_ref "
                         "IN (%s) GROUP BY source_ref" % ",".join("?" * len(refs)), refs).fetchall()
    return {r["source_ref"]: int(r["id"]) for r in rows}


def list_incidents(limit: int = 100, tenant: str | None = None) -> list[dict]:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        cur = c.execute(
            "SELECT * FROM siem_incidents WHERE 1=1%s ORDER BY id DESC LIMIT ?" % w,
            [*args, clamp_limit(limit, 100, 1000)])
        out = []
        for r in cur.fetchall():
            d = dict(r)
            try:
                d["detection_ids"] = json.loads(d.get("detection_ids") or "[]")
            except Exception:
                d["detection_ids"] = []
            out.append(d)
        return out


def get_incident(incident_id: int) -> dict | None:
    with events.db() as c:
        r = c.execute("SELECT * FROM siem_incidents WHERE id=?", (int(incident_id),)).fetchone()
        if not r:
            return None
        d = dict(r)
        try:
            d["detection_ids"] = json.loads(d.get("detection_ids") or "[]")
        except Exception:
            d["detection_ids"] = []
        cur = c.execute(
            "SELECT * FROM siem_incident_notes WHERE incident_id=? ORDER BY id ASC",
            (int(incident_id),))
        d["notes"] = [dict(x) for x in cur.fetchall()]
        return d


def add_note(incident_id: int, note: str, actor: str = "operator", kind: str = "note") -> dict:
    now = time.time()
    with events.db() as c:
        c.execute(
            "INSERT INTO siem_incident_notes(ts,incident_id,actor,note,kind) VALUES(?,?,?,?,?)",
            (now, int(incident_id), actor, str(note)[:4000], str(kind or "note")[:24]))
        c.execute("UPDATE siem_incidents SET updated=? WHERE id=?", (now, int(incident_id)))
    return {"ok": True}


def set_incident_status(incident_id: int, status: str, actor: str = "operator") -> dict:
    status = str(status or "").strip().lower()
    if status not in ("open", "investigating", "contained", "resolved", "closed"):
        raise ValueError("status insiden tidak valid")
    now = time.time()
    with events.db() as c:
        c.execute("UPDATE siem_incidents SET status=?, updated=? WHERE id=?",
                  (status, now, int(incident_id)))
    _invalidate_stats()
    events.audit(actor, "IR_INCIDENT_STATUS", "#%d %s" % (int(incident_id), status))
    return {"ok": True}


def assign_incident(incident_id: int, assignee: str, actor: str = "operator") -> dict:
    now = time.time()
    with events.db() as c:
        c.execute("UPDATE siem_incidents SET assignee=?, updated=? WHERE id=?",
                  (str(assignee or "")[:120], now, int(incident_id)))
    events.audit(actor, "IR_INCIDENT_ASSIGN", "#%d %s" % (int(incident_id), assignee))
    return {"ok": True}


# ── search & state ─────────────────────────────────────────────────────────
def search_window_days() -> float:
    """Free-text search only scans this many days back (L2). 0 = no bound.
    Filters on source/type/tenant alone are not bounded."""
    try:
        return max(0.0, float(os.environ.get("GARUDA_SEARCH_WINDOW_DAYS", "30")))
    except ValueError:
        return 30.0


def _search_where(q: str, source: str, type_: str, tenant: str | None,
                  since: float | None) -> tuple[str, list]:
    sql, args = "", []
    if source:
        sql += " AND source=?"
        args.append(source)
    if type_:
        sql += " AND type=?"
        args.append(type_)
    if q:
        # a Windows path is stored with doubled backslashes inside the JSON
        sql += " AND (raw_json LIKE ? OR raw_json LIKE ?)" if "\\" in q else " AND raw_json LIKE ?"
        args.append("%" + q + "%")
        if "\\" in q:
            args.append("%" + q.replace("\\", "\\\\") + "%")
        days = search_window_days()
        if since is None and days:
            since = time.time() - days * 86400
    if since:
        sql += " AND ts>=?"
        args.append(float(since))
    w, wargs = tenancy.tenant_where("tenant_id", tenant)
    return sql + w, [*args, *wargs]


def search_events(q: str = "", source: str = "", type_: str = "", limit: int = 200,
                  tenant: str | None = None, since: float | None = None) -> list[dict]:
    where, args = _search_where(q, source, type_, tenant, since)
    with events.db() as c:
        out = []
        for r in c.execute("SELECT * FROM siem_events WHERE 1=1%s ORDER BY id DESC LIMIT ?"
                           % where, [*args, clamp_limit(limit, 200, 1000)]).fetchall():
            d = dict(r)
            try:
                d["raw"] = json.loads(d.get("raw_json") or "{}")
            except Exception:
                d["raw"] = {}
            out.append(d)
        return out


def count_events(q: str = "", source: str = "", type_: str = "",
                 tenant: str | None = None, since: float | None = None,
                 after_id: int = 0) -> dict:
    """Same filters as search_events, counted in SQL without a row limit (L26):
    all matches, those with an id above after_id, and the highest matching id."""
    where, args = _search_where(q, source, type_, tenant, since)
    with events.db() as c:
        r = c.execute("SELECT COUNT(*) AS n, COALESCE(SUM(id>?),0) AS fresh, "
                      "COALESCE(MAX(id),0) AS max_id FROM siem_events WHERE 1=1%s" % where,
                      [int(after_id), *args]).fetchone()
        return {"count": int(r["n"]), "fresh": int(r["fresh"]), "max_id": int(r["max_id"])}


def _count(sql: str, args: list | None = None) -> int:
    with events.db() as c:
        r = c.execute(sql, args or []).fetchone()
        return int(r[0] or 0) if r else 0


_STATS_TTL = 5.0
_STATS_LOCK = threading.Lock()
_STATS_CACHE: dict = {}  # tenant (None: all) -> {at, max_id, val}


def _invalidate_stats() -> None:
    with _STATS_LOCK:
        _STATS_CACHE.clear()


def stats(tenant: str | None = None) -> dict:
    """Dashboard counters (L12). Table totals are cached for a few seconds and
    dropped on every detection/incident/source/retention change made here. Events
    that arrived since are counted from the last known id, so that stays exact."""
    now = time.time()
    w, args = tenancy.tenant_where("tenant_id", tenant)

    def count(table: str, cond: str = "1=1", *more) -> int:
        return _count("SELECT COUNT(*) FROM %s WHERE %s%s" % (table, cond, w), [*more, *args])

    with _STATS_LOCK:
        hit = _STATS_CACHE.get(tenant)
    if hit and now - hit["at"] < _STATS_TTL:
        return {**hit["val"], "events": hit["val"]["events"] + count("siem_events", "id>?", hit["max_id"]),
                "events_1h": count("siem_events", "ts>=?", now - 3600)}
    max_id = _count("SELECT COALESCE(MAX(id),0) FROM siem_events")
    out = {
        "sources": count("siem_sources"),
        "events": count("siem_events", "id<=?", max_id),
        "events_1h": count("siem_events", "ts>=?", now - 3600),
        "detections_open": count("siem_detections", "status='open'"),
        "detections": count("siem_detections"),
        "incidents_open": count("siem_incidents", "status NOT IN ('resolved','closed')"),
        "incidents": count("siem_incidents"),
    }
    with _STATS_LOCK:
        if len(_STATS_CACHE) > 200:
            _STATS_CACHE.clear()
        _STATS_CACHE[tenant] = {"at": now, "val": dict(out), "max_id": max_id}
    return out


def state(tenant: str | None = None) -> dict:
    tenant = tenancy.normalize(tenant)
    return {
        "tenant": tenant,
        "stats": stats(tenant),
        "sources": _sources(tenant=tenant),
        "events": search_events(limit=80, tenant=tenant),
        "detections": list_detections(limit=80, tenant=tenant),
        "incidents": list_incidents(limit=60, tenant=tenant),
        "allowlist": list_allow(),
        "rules": detect.RULES,
    }


def list_tenants() -> list[str]:
    out = {tenancy.DEFAULT_TENANT}
    with events.db() as c:
        for tbl in ("siem_sources", "siem_events", "siem_detections",
                    "siem_incidents"):
            try:
                rows = c.execute(
                    "SELECT DISTINCT tenant_id FROM %s WHERE tenant_id IS NOT NULL LIMIT 500"
                    % tbl).fetchall()
                out.update(str(r[0]) for r in rows if r[0])
            except Exception:
                continue
    return sorted(out)


def _sources(tenant: str | None = None) -> list[dict]:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        cur = c.execute(
            "SELECT * FROM siem_sources WHERE 1=1%s ORDER BY id DESC LIMIT 100" % w,
            args)
        return [public_source(r) for r in cur.fetchall()]


def create_source(name: str, kind: str = "log", note: str = "",
                  actor: str = "operator", tenant: str = "default") -> dict:
    import secrets
    tenant = tenancy.normalize(tenant)
    name = str(name or "").strip()
    if not name:
        raise ValueError("nama sumber kosong")
    token = secrets.token_hex(16)
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO siem_sources(ts,name,kind,token,enabled,note,tenant_id) VALUES(?,?,?,?,1,?,?)",
            (time.time(), "%s/%s" % (tenant, name[:110]), str(kind or "log")[:32],
             _token_hash(token), str(note or "")[:256], tenant))
        sid = int(cur.lastrowid)
    _invalidate_stats()
    events.audit(actor, "SIEM_SOURCE_ADD", "#%d %s (%s)" % (sid, name, kind))
    return {"ok": True, "id": sid, "token": token}


def ensure_source(name: str, kind: str = "internal", note: str = "",
                  tenant: str = "default") -> dict:
    """Sumber internal tanpa token ingest — dipakai bridge audit panel sendiri."""
    tenant = tenancy.normalize(tenant)
    raw = str(name or "").strip()
    if not raw:
        raise ValueError("nama sumber kosong")
    full = "%s/%s" % (tenant, raw[:110])
    with events.db(write=True) as c:
        row = c.execute("SELECT * FROM siem_sources WHERE name=?", (full,)).fetchone()
        if row:
            return {"ok": True, "id": int(row["id"]), "name": full, "created": False}
        cur = c.execute(
            "INSERT INTO siem_sources(ts,name,kind,token,enabled,note,tenant_id) "
            "VALUES(?,?,?,NULL,1,?,?)",
            (time.time(), full, str(kind or "internal")[:32],
             str(note or "")[:256], tenant))
        sid = int(cur.lastrowid)
    _invalidate_stats()
    events.audit("siem", "SIEM_SOURCE_ADD", "#%d %s (%s)" % (sid, full, kind))
    return {"ok": True, "id": sid, "name": full, "created": True}


def delete_source(source_id: int, actor: str = "operator") -> dict:
    with events.db() as c:
        c.execute("DELETE FROM siem_sources WHERE id=?", (int(source_id),))
    _invalidate_stats()
    events.audit(actor, "SIEM_SOURCE_DEL", "#%d" % int(source_id))
    return {"ok": True}


def set_source_enabled(source_id: int, enabled: bool, actor: str = "operator") -> dict:
    with events.db() as c:
        c.execute("UPDATE siem_sources SET enabled=? WHERE id=?",
                  (1 if enabled else 0, int(source_id)))
    events.audit(actor, "SIEM_SOURCE_TOGGLE", "#%d enabled=%s" % (int(source_id), bool(enabled)))
    return {"ok": True}


def source_by_token(token: str) -> dict | None:
    if not token:
        return None
    with events.db() as c:
        r = c.execute("SELECT * FROM siem_sources WHERE token=? AND enabled=1 LIMIT 1",
                      (_token_hash(token),)).fetchone()
        return public_source(r) if r else None


# ── maintenance: retention (opt-in), WAL checkpoint, optimize (L18) ────────
# Retention is OFF unless the environment sets a number of days > 0:
#   GARUDA_RETENTION_EVENTS_DAYS       siem_events older than N days
#   GARUDA_RETENTION_DETECTIONS_DAYS   closed/ack/false_positive detections older
#                                      than N days that belong to no incident
#   GARUDA_RETENTION_COOLDOWN_DAYS     expired siem_cooldown rows older than N days
# The audit tables (audit, audit_log hash chain, audit.jsonl) are never touched.
_RETENTION_BATCH = 5000
_MAINT = {"checkpoint": 0.0, "retention": 0.0, "optimize": 0.0}
_MAINT_LOCK = threading.Lock()
CHECKPOINT_EVERY = 600.0
RETENTION_EVERY = 3600.0
OPTIMIZE_EVERY = 6 * 3600.0


def _env_days(name: str) -> float:
    try:
        return max(0.0, float(os.environ.get(name, "0") or 0))
    except ValueError:
        return 0.0


def retention_config() -> dict:
    return {"events_days": _env_days("GARUDA_RETENTION_EVENTS_DAYS"),
            "detections_days": _env_days("GARUDA_RETENTION_DETECTIONS_DAYS"),
            "cooldown_days": _env_days("GARUDA_RETENTION_COOLDOWN_DAYS")}


def _delete_batched(sql: str, args: list, max_batches: int = 200) -> int:
    """DELETE ... WHERE id IN (SELECT id ... LIMIT n) in short transactions, so
    ingest is never blocked for long. `sql` selects ids and ends before LIMIT."""
    total = 0
    for _ in range(max_batches):
        with events.db() as c:
            cur = c.execute(sql, [*args, _RETENTION_BATCH])
            n = cur.rowcount
        total += max(0, n)
        if n < _RETENTION_BATCH:
            break
        time.sleep(0.05)
    return total


def apply_retention(now: float | None = None) -> dict:
    now = time.time() if now is None else float(now)
    cfg = retention_config()
    out = {"events": 0, "detections": 0, "cooldown": 0}
    if cfg["events_days"]:
        out["events"] = _delete_batched(
            "DELETE FROM siem_events WHERE id IN "
            "(SELECT id FROM siem_events WHERE ts<? LIMIT ?)",
            [now - cfg["events_days"] * 86400])
    if cfg["detections_days"]:
        out["detections"] = _delete_batched(
            "DELETE FROM siem_detections WHERE id IN (SELECT id FROM siem_detections "
            "WHERE ts<? AND status IN ('closed','false_positive','ack') "
            "AND (incident_id IS NULL OR incident_id=0) LIMIT ?)",
            [now - cfg["detections_days"] * 86400])
    if cfg["cooldown_days"]:
        out["cooldown"] = _delete_batched(
            "DELETE FROM siem_cooldown WHERE rowid IN "
            "(SELECT rowid FROM siem_cooldown WHERE until<? LIMIT ?)",
            [now - cfg["cooldown_days"] * 86400])
    if any(out.values()):
        _invalidate_stats()
        events.audit("siem", "SIEM_RETENTION", json.dumps(out))
    return out


def checkpoint() -> None:
    """PASSIVE never waits for readers or writers, so it cannot block ingest."""
    with events.db() as c:
        c.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchall()


def optimize(everything: bool = False) -> None:
    """Table statistics for the query planner (L32). `everything` also looks at tables
    this connection has not read yet, with at most 400 rows per index."""
    try:
        with events.db() as c:
            c.execute("PRAGMA analysis_limit=400").fetchall()
            c.execute("PRAGMA optimize%s" % ("=0x10002" if everything else "")).fetchall()
    except Exception as exc:  # only slower queries
        events.audit("siem", "OPTIMIZE_ERROR", str(exc)[:200])


def maintenance(now: float | None = None) -> dict:
    """Called from the ops scheduler tick; each job has its own interval."""
    now = time.time() if now is None else float(now)
    done: dict = {}
    if evaluate_pending():
        done["pending"] = True
    with _MAINT_LOCK:
        due = {k: now - _MAINT[k] >= iv for k, iv in
               (("checkpoint", CHECKPOINT_EVERY), ("retention", RETENTION_EVERY),
                ("optimize", OPTIMIZE_EVERY))}
        for k, flag in due.items():
            if flag:
                _MAINT[k] = now
    if due["checkpoint"]:
        checkpoint()
        done["checkpoint"] = True
    if due["optimize"]:
        optimize()
        done["optimize"] = True
    if due["retention"]:
        done["retention"] = apply_retention(now)
    return done
