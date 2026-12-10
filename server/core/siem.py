"""SIEM core: sumber data, index event, detections, incidents, allowlist.

Alur: ingest() → normalisasi → simpan ke siem_events → detect.evaluate()
(events 10 menit terakhir, supaya threshold lintas-batch tetap akurat) →
dedup/cooldown per rule+entity → siem_detections → hook SOAR.

False-positive control tambahan di sini:
  - Cooldown per rule+entity mencegah alert berulang dari satu kejadian.
  - Allowlist + default loopback dimuat ke engine.
  - Event non-dict / rusak dibuang sebelum evaluasi.
"""
from __future__ import annotations

import hashlib
import json
import os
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
)

_INT_FIELDS = {"dst_port", "bytes_out", "bytes_in", "src_port",
               "unit_id", "function_code", "risk_score"}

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
            """
        )
        have = {r["name"] for r in c.execute("PRAGMA table_info(siem_events)").fetchall()}
        for col in ("method", "query", "body", "service", "qname", "qtype",
                    "domain", "proto", "share", "parent_process", "parent_detail",
                    "md5", "authorized", "ot_protocol", "register"):
            if col not in have:
                c.execute("ALTER TABLE siem_events ADD COLUMN %s TEXT" % col)
        for col in ("bytes_out", "bytes_in", "src_port", "unit_id",
                    "function_code", "risk_score"):
            if col not in have:
                c.execute("ALTER TABLE siem_events ADD COLUMN %s INTEGER" % col)
        det_cols = {r["name"] for r in c.execute("PRAGMA table_info(siem_detections)").fetchall()}
        if "mitre_json" not in det_cols:
            c.execute("ALTER TABLE siem_detections ADD COLUMN mitre_json TEXT")
        for tbl in ("siem_sources", "siem_events", "siem_detections",
                    "siem_incidents"):
            tenancy.ensure_column(c, tbl)
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_siem_det_tenant_ts "
            "ON siem_detections(tenant_id, ts)")
        _migrate_source_tokens(c)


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


def allow_config() -> dict:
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
    events.audit(actor, "SIEM_ALLOW_ADD", "%s=%s #%d" % (kind, value[:120], aid))
    return {"ok": True, "id": aid}


def del_allow(allow_id: int, actor: str = "operator") -> dict:
    with events.db() as c:
        c.execute("DELETE FROM siem_allowlist WHERE id=?", (int(allow_id),))
    events.audit(actor, "SIEM_ALLOW_DEL", "#%d" % int(allow_id))
    return {"ok": True}


def list_allow() -> list[dict]:
    return _allow_rows()


# ── ingest ─────────────────────────────────────────────────────────────────
def _norm(source: str, ev: dict, now: float) -> dict | None:
    if not isinstance(ev, dict):
        return None
    try:
        ts = float(ev.get("ts") or now)
    except (TypeError, ValueError):
        ts = now
    row = {
        "ts": ts,
        "source": source[:64],
        "type": str(ev.get("type") or "event").lower()[:32],
        "signals": ev.get("signals"),
        "signals_json": json.dumps(ev.get("signals"))[:2048] if ev.get("signals") is not None else "",
        "raw_json": json.dumps(ev, ensure_ascii=False)[:16384],
    }
    for key in _EVENT_FIELDS:
        val = ev.get(key)
        if val is None:
            row[key] = None
        elif key in _INT_FIELDS:
            try:
                row[key] = int(val)
            except (TypeError, ValueError):
                row[key] = None
        else:
            row[key] = str(val)[:1024]
    return row


def _store_events(rows: list[dict], tenant: str = "default") -> None:
    if not rows:
        return
    cols = ["ts", "source", "type", "signals_json", "raw_json", *_EVENT_FIELDS,
            "tenant_id"]
    with events.db() as c:
        c.executemany(
            "INSERT INTO siem_events(%s) VALUES(%s)" % (
                ",".join(cols), ",".join("?" for _ in cols)),
            [[row.get(k) for k in cols[:-1]] + [tenant] for row in rows],
        )


def _recent(now: float, seconds: float = 600, limit: int = 5000,
            tenant: str | None = None) -> list[dict]:
    out = []
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        cur = c.execute(
            "SELECT * FROM siem_events WHERE ts>=?%s ORDER BY id DESC LIMIT ?" % w,
            [now - seconds, *args, int(limit)])
        for r in cur.fetchall():
            d = dict(r)
            try:
                d["signals"] = json.loads(d.get("signals_json") or "null")
            except Exception:
                d["signals"] = None
            out.append(d)
    return out


def _cooldown_hit(rule_id: str, entity: str, now: float,
                  tenant: str = "") -> bool:
    # cooldown berlaku per rule+entity+tenant supaya tenant lain tidak tertahan
    if tenant:
        entity = "%s|%s" % (tenant, entity)
    with events.db(write=True) as c:
        r = c.execute(
            "SELECT until FROM siem_cooldown WHERE rule_id=? AND entity=?",
            (rule_id, entity)).fetchone()
        if r and float(r["until"] or 0) > now:
            return True
        c.execute(
            "INSERT INTO siem_cooldown(rule_id,entity,until) VALUES(?,?,?) "
            "ON CONFLICT(rule_id,entity) DO UPDATE SET until=excluded.until",
            (rule_id, entity, now + _COOLDOWN.get(rule_id, 300)))
    return False


def _detected_in_window(rule_id: str, entity: str, now: float,
                        window: float = 600.0, tenant: str | None = None) -> bool:
    """Satu detection per rule+entity per window evaluasi.

    Mencegah event lama yang masih di jendela 10 menit memicu alert ulang saat
    batch baru masuk setelah cooldown-nya habis.
    """
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        r = c.execute(
            "SELECT 1 FROM siem_detections WHERE rule_id=? AND entity=? AND ts>=?%s LIMIT 1" % w,
            (rule_id, entity, now - window, *args)).fetchone()
        return bool(r)


def _store_detection(det: dict, source: str, tenant: str = "default") -> int:
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO siem_detections(ts,rule_id,category,severity,confidence,entity,"
            "title,description,evidence_json,mitre_json,status,source,tenant_id) VALUES(?,?,?,?,?,?,?,?,?,?, 'open',?,?)",
            (det["ts"], det["rule_id"], det["category"], det["severity"],
             float(det.get("confidence") or 0.9), det["entity"], det["title"],
             det["description"], json.dumps(det.get("evidence") or {}, ensure_ascii=False),
             json.dumps(det.get("mitre") or [], ensure_ascii=False), source, tenant))
        return int(cur.lastrowid)


def store_detection(det: dict, source: str = "internal",
                    tenant: str = "default") -> dict | None:
    """Simpan detection dari modul lain (hunt, health, deception) dengan dedup sama."""
    now = time.time()
    key = (det["rule_id"], det["entity"])
    if (_cooldown_hit(*key, now, tenant=tenant)
            or _detected_in_window(*key, now, tenant=tenant)):
        return None
    det_id = _store_detection(det, source, tenant=tenant)
    det["id"] = det_id
    det["source"] = source
    det["tenant"] = tenant
    _fire(det)
    return det


def ingest(source: str, evs: list[dict], actor: str = "ingest",
           tenant: str = "default") -> dict:
    tenant = tenancy.normalize(tenant)
    now = time.time()
    rows = [r for r in (_norm(source, e, now) for e in (evs or [])) if r]
    _store_events(rows, tenant=tenant)
    try:
        from . import deception
        deception.inspect(rows, now)
    except Exception as exc:
        events.audit("siem", "DECEPTION_ERROR", str(exc)[:240])
    with events.db() as c:
        c.execute("UPDATE siem_sources SET last_event=?, event_count=COALESCE(event_count,0)+? "
                  "WHERE name=?", (now, len(rows), source))
    if not rows:
        return {"accepted": 0, "detections": []}

    allow = detect.Allow(allow_config())
    # _store_events() di atas sudah memasukkan batch ini, jadi _recent() sudah
    # memuatnya. Menambahkan rows lagi membuat tiap event dihitung dua kali:
    # 7 login gagal lolos ambang 8, 8 port lolos ambang 15 (false positive).
    # _recent di-scope ke tenant batch ini → antar-tenant tidak saling memicu.
    window = _recent(now, tenant=tenant)
    dets = detect.evaluate(window, allow, now=now)
    try:
        from . import sigma
        dets.extend(sigma.evaluate(window, allow, now=now))
    except Exception as exc:
        events.audit("siem", "SIGMA_ERROR", str(exc)[:240])

    stored = []
    for det in dets:
        key = (det["rule_id"], det["entity"])
        if _cooldown_hit(*key, now, tenant=tenant):
            continue
        if _detected_in_window(*key, now, tenant=tenant):
            continue
        det_id = _store_detection(det, source, tenant=tenant)
        det["id"] = det_id
        det["source"] = source
        det["tenant"] = tenant
        stored.append(det)
        _fire(det)
    return {"accepted": len(rows), "detections": stored}


# ── detections & incidents ─────────────────────────────────────────────────
def list_detections(limit: int = 100, status: str = "",
                    tenant: str | None = None) -> list[dict]:
    q = "SELECT * FROM siem_detections WHERE 1=1"
    args: list = []
    if status:
        q += " AND status=?"
        args.append(status)
    w, wargs = tenancy.tenant_where("tenant_id", tenant)
    q += w
    args.extend(wargs)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(int(limit))
    with events.db() as c:
        out = []
        for r in c.execute(q, args).fetchall():
            d = dict(r)
            try:
                d["evidence"] = json.loads(d.get("evidence_json") or "{}")
            except Exception:
                d["evidence"] = {}
            try:
                d["mitre"] = json.loads(d.get("mitre_json") or "[]")
            except Exception:
                d["mitre"] = []
            out.append(d)
        return out


def set_detection_status(det_id: int, status: str, actor: str = "operator") -> dict:
    status = str(status or "").strip().lower()
    if status not in ("open", "ack", "closed", "false_positive"):
        raise ValueError("status deteksi tidak valid")
    with events.db() as c:
        c.execute("UPDATE siem_detections SET status=? WHERE id=?", (status, int(det_id)))
    events.audit(actor, "SIEM_DETECTION_STATUS", "#%d %s" % (int(det_id), status))
    return {"ok": True}


def create_incident(title: str, severity: str, detection_ids: list[int] | None = None,
                    summary: str = "", actor: str = "soar") -> dict:
    now = time.time()
    det_ids = [int(x) for x in (detection_ids or [])]
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO siem_incidents(ts,title,severity,status,assignee,detection_ids,"
            "summary,updated) VALUES(?,?,?,?,?,?,?,?)",
            (now, str(title)[:256], str(severity or "medium"), "open", "",
             json.dumps(det_ids), str(summary)[:4000], now))
        iid = int(cur.lastrowid)
        if det_ids:
            c.executemany("UPDATE siem_detections SET incident_id=? WHERE id=?",
                          [(iid, d) for d in det_ids])
    events.audit(actor, "IR_INCIDENT_OPEN", "#%d %s" % (iid, title[:120]))
    return get_incident(iid) or {"id": iid}


def list_incidents(limit: int = 100, tenant: str | None = None) -> list[dict]:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        cur = c.execute(
            "SELECT * FROM siem_incidents WHERE 1=1%s ORDER BY id DESC LIMIT ?" % w,
            [*args, int(limit)])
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
def search_events(q: str = "", source: str = "", type_: str = "", limit: int = 200,
                  tenant: str | None = None) -> list[dict]:
    sql = "SELECT * FROM siem_events WHERE 1=1"
    args: list = []
    if source:
        sql += " AND source=?"
        args.append(source)
    if type_:
        sql += " AND type=?"
        args.append(type_)
    if q:
        sql += " AND raw_json LIKE ?"
        args.append("%" + q + "%")
    w, wargs = tenancy.tenant_where("tenant_id", tenant)
    sql += w
    args.extend(wargs)
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(min(int(limit), 1000))
    with events.db() as c:
        out = []
        for r in c.execute(sql, args).fetchall():
            d = dict(r)
            try:
                d["raw"] = json.loads(d.get("raw_json") or "{}")
            except Exception:
                d["raw"] = {}
            out.append(d)
        return out


def _count(sql: str, args: list | None = None) -> int:
    with events.db() as c:
        r = c.execute(sql, args or []).fetchone()
        return int(r[0] or 0) if r else 0


def stats() -> dict:
    now = time.time()
    return {
        "sources": _count("SELECT COUNT(*) FROM siem_sources"),
        "events": _count("SELECT COUNT(*) FROM siem_events"),
        "events_1h": _count("SELECT COUNT(*) FROM siem_events WHERE ts>=?", [now - 3600]),
        "detections_open": _count("SELECT COUNT(*) FROM siem_detections WHERE status='open'"),
        "detections": _count("SELECT COUNT(*) FROM siem_detections"),
        "incidents_open": _count("SELECT COUNT(*) FROM siem_incidents WHERE status NOT IN ('resolved','closed')"),
        "incidents": _count("SELECT COUNT(*) FROM siem_incidents"),
    }


def state(tenant: str | None = None) -> dict:
    tenant = tenancy.normalize(tenant)
    return {
        "tenant": tenant,
        "stats": stats(),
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
    events.audit("siem", "SIEM_SOURCE_ADD", "#%d %s (%s)" % (sid, full, kind))
    return {"ok": True, "id": sid, "name": full, "created": True}


def delete_source(source_id: int, actor: str = "operator") -> dict:
    with events.db() as c:
        c.execute("DELETE FROM siem_sources WHERE id=?", (int(source_id),))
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
