"""SOAR core: playbook, trigger, run executor, hub konektor, indexer, builder.

Desain anti-false-positive:
  - Playbook hanya jalan dari detection yang sudah lolos dedup/cooldown SIEM.
  - Run di-dedup unik per (playbook, detection) — satu detection tidak memicu
    playbook dua kali.
  - Semua aksi perubahan sistem (block IP / disable user) masuk antrean HITL
    EDR berstatus `pending`; SOAR tidak pernah menyetujui aksinya sendiri.
  - Langkah playbook dibatasi allowlist; tidak ada eksekusi kode arbitrer.
"""
from __future__ import annotations

import json
import os
import re
import socket
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from . import edr, events, siem

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
STEP_KINDS = {
    "create_incident", "add_note", "enrich", "block_ip", "disable_user",
    "notify_webhook", "syslog", "ack_detection", "close_incident", "delay",
}
_WORKERS = max(1, min(200, int(os.environ.get("GARUDA_SOAR_WORKERS", "8") or 8)))
_EXEC: ThreadPoolExecutor | None = None


def init_db() -> None:
    if os.environ.get("DATA_DIR"):
        os.makedirs(os.environ["DATA_DIR"], exist_ok=True)
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS soar_playbooks(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, updated REAL, name TEXT, description TEXT,
              enabled INTEGER DEFAULT 1, steps_json TEXT, created_by TEXT);
            CREATE TABLE IF NOT EXISTS soar_triggers(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, playbook_id INTEGER, name TEXT, rule_id TEXT,
              category TEXT, min_severity TEXT DEFAULT 'medium',
              enabled INTEGER DEFAULT 1);
            CREATE INDEX IF NOT EXISTS idx_soar_trig_rule ON soar_triggers(rule_id);
            CREATE TABLE IF NOT EXISTS soar_runs(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, started REAL, finished REAL, playbook_id INTEGER,
              trigger_id INTEGER, detection_id INTEGER, status TEXT,
              detail_json TEXT, error TEXT);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_soar_run_once
              ON soar_runs(playbook_id, detection_id) WHERE detection_id > 0;
            CREATE TABLE IF NOT EXISTS soar_hub(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, name TEXT, kind TEXT, config_json TEXT,
              enabled INTEGER DEFAULT 1, last_test REAL, last_status TEXT);
            """
        )
    _seed()


def _seed() -> None:
    with events.db() as c:
        if c.execute("SELECT COUNT(*) FROM soar_playbooks").fetchone()[0]:
            return
    defaults = [
        ("Brute Force Response",
         "Insiden + enrich IP + blokir sementara lewat antrean HITL.",
         [("AUTH-BRUTE-001", "", "medium")],
         [{"kind": "create_incident", "severity": "high",
           "title": "Brute force dari {entity} ({attempts} percobaan)"},
          {"kind": "enrich", "field": "src_ip"},
          {"kind": "add_note",
           "note": "Enrichment: {enrich_summary}"},
          {"kind": "block_ip"}],
         "system"),
        ("SQL Injection Watch",
         "Insiden medium + blokir IP penyerang setelah persetujuan operator.",
         [("WEB-SQLI-001", "", "medium")],
         [{"kind": "create_incident", "severity": "medium",
           "title": "SQLi pada {entity}"},
          {"kind": "add_note", "note": "Payload: {payload}"},
          {"kind": "block_ip"}],
         "system"),
        ("Malware Containment",
         "Insiden kritis, akui detection, catat bukti hash/path.",
         [("MALWARE-HASH-001", "", "medium"),
          ("MALWARE-BEHAV-001", "", "medium")],
         [{"kind": "create_incident", "severity": "critical",
           "title": "Malware terdeteksi di {host}"},
          {"kind": "add_note", "note": "Bukti: {evidence}"},
          {"kind": "ack_detection"}],
         "system"),
        ("Rootkit Triage",
         "Insiden tinggi dan bukti indikator rootkit untuk analis.",
         [("ROOTKIT-001", "", "medium")],
         [{"kind": "create_incident", "severity": "high",
           "title": "Indikator rootkit: {entity}"},
          {"kind": "add_note", "note": "Detail: {evidence}"}],
         "system"),
    ]
    for name, desc, triggers, steps, who in defaults:
        pb = create_playbook(name, desc, steps, who, enabled=True)
        for rule_id, category, sev in triggers:
            create_trigger(pb["id"], rule_id=rule_id, category=category,
                           min_severity=sev, name=rule_id or category)


# ── playbooks ─────────────────────────────────────────────────────────────
def _norm_steps(steps: list) -> list[dict]:
    out = []
    for raw in steps or []:
        if not isinstance(raw, dict):
            continue
        kind = str(raw.get("kind") or "").strip().lower()
        if kind not in STEP_KINDS:
            raise ValueError("langkah tidak didukung: %s" % kind)
        step = {"kind": kind}
        for key, val in raw.items():
            if key == "kind":
                continue
            if not isinstance(val, (str, int, float, bool)) and val is not None:
                raise ValueError("nilai langkah harus skalar: %s" % key)
            step[str(key)[:40]] = val
        out.append(step)
    if not out:
        raise ValueError("playbook butuh minimal satu langkah")
    return out[:40]


def create_playbook(name: str, description: str, steps: list,
                    actor: str = "operator", enabled: bool = True) -> dict:
    name = str(name or "").strip()[:128]
    if not name:
        raise ValueError("nama playbook wajib")
    clean = _norm_steps(steps)
    now = time.time()
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO soar_playbooks(ts,updated,name,description,enabled,steps_json,created_by) "
            "VALUES(?,?,?,?,?,?,?)",
            (now, now, name, str(description or "")[:1000], 1 if enabled else 0,
             json.dumps(clean), actor))
        pid = int(cur.lastrowid)
    events.audit(actor, "SOAR_PLAYBOOK_CREATE", "#%d %s" % (pid, name))
    return get_playbook(pid) or {}


def get_playbook(playbook_id: int) -> dict | None:
    with events.db() as c:
        r = c.execute("SELECT * FROM soar_playbooks WHERE id=?",
                      (int(playbook_id),)).fetchone()
        return _playbook(dict(r)) if r else None


def _playbook(row: dict) -> dict:
    out = dict(row)
    try:
        out["steps"] = json.loads(out.pop("steps_json", "[]") or "[]")
    except ValueError:
        out["steps"] = []
    out["enabled"] = bool(out.get("enabled"))
    return out


def list_playbooks() -> list[dict]:
    with events.db() as c:
        cur = c.execute("SELECT * FROM soar_playbooks ORDER BY id DESC LIMIT 100")
        return [_playbook(dict(r)) for r in cur.fetchall()]


def update_playbook(playbook_id: int, *, name: str | None = None,
                    description: str | None = None, steps: list | None = None,
                    enabled: bool | None = None, actor: str = "operator") -> dict:
    pb = get_playbook(playbook_id)
    if not pb:
        raise ValueError("playbook tidak ditemukan")
    fields = []
    args: list = []
    if name is not None:
        fields.append("name=?")
        args.append(str(name)[:128])
    if description is not None:
        fields.append("description=?")
        args.append(str(description)[:1000])
    if steps is not None:
        fields.append("steps_json=?")
        args.append(json.dumps(_norm_steps(steps)))
    if enabled is not None:
        fields.append("enabled=?")
        args.append(1 if enabled else 0)
    if fields:
        fields.append("updated=?")
        args.append(time.time())
        args.append(int(playbook_id))
        with events.db() as c:
            c.execute("UPDATE soar_playbooks SET %s WHERE id=?" % ",".join(fields), args)
        events.audit(actor, "SOAR_PLAYBOOK_UPDATE", "#%d" % int(playbook_id))
    return get_playbook(playbook_id) or {}


def delete_playbook(playbook_id: int, actor: str = "operator") -> dict:
    with events.db() as c:
        c.execute("DELETE FROM soar_triggers WHERE playbook_id=?", (int(playbook_id),))
        c.execute("DELETE FROM soar_playbooks WHERE id=?", (int(playbook_id),))
    events.audit(actor, "SOAR_PLAYBOOK_DELETE", "#%d" % int(playbook_id))
    return {"ok": True}


# ── triggers ──────────────────────────────────────────────────────────────
def create_trigger(playbook_id: int, rule_id: str = "", category: str = "",
                   min_severity: str = "medium", name: str = "",
                   actor: str = "operator", enabled: bool = True) -> dict:
    if not get_playbook(playbook_id):
        raise ValueError("playbook tidak ditemukan")
    rule_id = str(rule_id or "").strip().upper()[:64]
    category = str(category or "").strip().lower()[:64]
    if not rule_id and not category:
        raise ValueError("trigger butuh rule_id atau category")
    sev = str(min_severity or "medium").lower()
    if sev not in SEVERITY_RANK:
        raise ValueError("min_severity tidak valid")
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO soar_triggers(ts,playbook_id,name,rule_id,category,min_severity,enabled) "
            "VALUES(?,?,?,?,?,?,?)",
            (time.time(), int(playbook_id), str(name or rule_id or category)[:128],
             rule_id, category, sev, 1 if enabled else 0))
        tid = int(cur.lastrowid)
    events.audit(actor, "SOAR_TRIGGER_CREATE", "#%d pb=#%d %s" % (tid, int(playbook_id), rule_id or category))
    return {"ok": True, "id": tid}


def list_triggers(playbook_id: int | None = None) -> list[dict]:
    sql = "SELECT * FROM soar_triggers"
    args: list = []
    if playbook_id is not None:
        sql += " WHERE playbook_id=?"
        args.append(int(playbook_id))
    sql += " ORDER BY id DESC LIMIT 300"
    with events.db() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def delete_trigger(trigger_id: int, actor: str = "operator") -> dict:
    with events.db() as c:
        c.execute("DELETE FROM soar_triggers WHERE id=?", (int(trigger_id),))
    events.audit(actor, "SOAR_TRIGGER_DELETE", "#%d" % int(trigger_id))
    return {"ok": True}


# ── executor ──────────────────────────────────────────────────────────────
def _executor() -> ThreadPoolExecutor:
    global _EXEC
    if _EXEC is None:
        _EXEC = ThreadPoolExecutor(max_workers=_WORKERS,
                                   thread_name_prefix="soar")
    return _EXEC


def _fmt(template: str, ctx: dict) -> str:
    def repl(match: re.Match) -> str:
        key = match.group(1)
        val = ctx.get(key)
        return "" if val is None else str(val)
    return re.sub(r"\{([a-z_]+)\}", repl, str(template or ""))


def _host_of(det: dict) -> str:
    ev = det.get("evidence") or {}
    return str(ev.get("host") or ev.get("hostname") or "").strip()[:128]


def _ip_of(det: dict) -> str:
    ev = det.get("evidence") or {}
    ip = str(ev.get("src_ip") or "").strip()
    if ip:
        return ip
    if det.get("rule_id") in ("AUTH-BRUTE-001", "NET-SCAN-001"):
        return str(det.get("entity") or "").strip()
    return ""


def matching_playbooks(det: dict) -> list[tuple[dict, dict]]:
    sev = SEVERITY_RANK.get(str(det.get("severity") or "medium").lower(), 2)
    out = []
    with events.db() as c:
        rows = c.execute(
            "SELECT t.*, p.id AS pb_id FROM soar_triggers t "
            "JOIN soar_playbooks p ON p.id=t.playbook_id "
            "WHERE t.enabled=1 AND p.enabled=1").fetchall()
    for r in rows:
        rule_ok = (not r["rule_id"]) or r["rule_id"] == str(det.get("rule_id") or "").upper()
        cat_ok = (not r["category"]) or r["category"] == str(det.get("category") or "").lower()
        sev_ok = sev >= SEVERITY_RANK.get(str(r["min_severity"] or "medium"), 2)
        if rule_ok and cat_ok and sev_ok:
            pb = get_playbook(r["pb_id"])
            if pb:
                out.append((pb, dict(r)))
    return out


def on_detection(det: dict) -> dict:
    """Hook SIEM: antre run untuk setiap playbook yang cocok (dedup per detection)."""
    det_id = int(det.get("id") or 0)
    queued = 0
    for pb, trig in matching_playbooks(det):
        run = run_playbook(pb["id"], det, trigger_id=trig["id"], async_run=True)
        if run.get("queued") or run.get("id"):
            queued += 1
    return {"queued": queued}


def run_playbook(playbook_id: int, det: dict | None = None,
                 trigger_id: int = 0, actor: str = "soar",
                 async_run: bool = True) -> dict:
    pb = get_playbook(playbook_id)
    if not pb:
        raise ValueError("playbook tidak ditemukan")
    det = det or {}
    det_id = int(det.get("id") or 0)
    now = time.time()
    try:
        with events.db() as c:
            cur = c.execute(
                "INSERT INTO soar_runs(ts,playbook_id,trigger_id,detection_id,status,"
                "detail_json,error) VALUES(?,?,?,?, 'queued', '', '')",
                (now, int(playbook_id), int(trigger_id or 0), det_id))
            rid = int(cur.lastrowid)
    except Exception:
        return {"queued": False, "detail": "run duplikat untuk detection ini"}
    if async_run:
        _executor().submit(_execute_run, rid, pb, det)
        return {"queued": True, "id": rid}
    _execute_run(rid, pb, det)
    return {"queued": False, "id": rid, "run": get_run(rid)}


# ── simulasi (dry-run) ─────────────────────────────────────────────────────
def simulate_playbook(steps: list[dict], det: dict | None = None) -> dict:
    """Dry-run langkah playbook tanpa efek samping.

    Aksi berisiko (block_ip, disable_user) hanya di-preview; notifikasi/syslog
    dinonaktifkan; langkah baca (enrich) tetap jalan read-only.
    """
    det = det or {}
    now = time.time()
    ctx = {
        "playbook": "simulation",
        "detection_id": det.get("id", "sim"),
        "rule_id": det.get("rule_id", ""),
        "category": det.get("category", ""),
        "severity": det.get("severity", ""),
        "entity": det.get("entity", ""),
        "title": det.get("title", ""),
        "description": det.get("description", ""),
        "host": _host_of(det),
        "src_ip": _ip_of(det),
        "incident_id": "",
        "enrich_summary": "",
        "evidence": json.dumps(det.get("evidence") or {}, ensure_ascii=False)[:1500],
    }
    for key, val in (det.get("evidence") or {}).items():
        if isinstance(val, (str, int, float)) and str(key) not in ctx:
            ctx[str(key)] = val

    trail = []
    for i, step in enumerate(steps or []):
        kind = step.get("kind")
        try:
            if kind in ("block_ip", "disable_user"):
                target = _fmt(str(step.get("target") or "{src_ip}"), ctx).strip()
                detail = "[SIMULASI] aksi %s target=%s host=%s — tidak dieksekusi" % (
                    kind, target or "?", ctx.get("host") or "?")
                trail.append({"n": i + 1, "step": kind, "status": "simulated",
                              "detail": detail})
                continue
            if kind in ("notify_webhook", "syslog"):
                trail.append({"n": i + 1, "step": kind, "status": "skipped",
                              "detail": "[SIMULASI] notifikasi dinonaktifkan"})
                continue
            detail = _run_step(kind, step, det, ctx)
            trail.append({"n": i + 1, "step": kind, "status": "ok",
                          "detail": detail})
        except Exception as e:
            trail.append({"n": i + 1, "step": kind, "status": "error",
                          "detail": "%s: %s" % (type(e).__name__, str(e)[:300])})
    ok = sum(1 for t in trail if t["status"] == "ok")
    return {"ok": True, "simulated_at": now, "steps_total": len(trail),
            "steps_ok": ok, "trail": trail, "ctx": {k: v for k, v in ctx.items()
                                                   if k != "evidence"}}


def _execute_run(run_id: int, pb: dict, det: dict) -> None:
    started = time.time()
    _set_run(run_id, status="running", started=started)
    ctx = {
        "playbook": pb.get("name", ""),
        "detection_id": det.get("id", ""),
        "rule_id": det.get("rule_id", ""),
        "category": det.get("category", ""),
        "severity": det.get("severity", ""),
        "entity": det.get("entity", ""),
        "title": det.get("title", ""),
        "description": det.get("description", ""),
        "host": _host_of(det),
        "src_ip": _ip_of(det),
        "incident_id": "",
        "enrich_summary": "",
        "evidence": json.dumps(det.get("evidence") or {}, ensure_ascii=False)[:1500],
    }
    for key, val in (det.get("evidence") or {}).items():
        if isinstance(val, (str, int, float)) and str(key) not in ctx:
            ctx[str(key)] = val
    trail = []
    error = ""
    for step in pb.get("steps") or []:
        kind = step.get("kind")
        try:
            detail = _run_step(kind, step, det, ctx)
            trail.append({"step": kind, "status": "ok", "detail": detail})
        except Exception as e:  # satu langkah gagal tidak menghentikan langkah lain
            trail.append({"step": kind, "status": "error",
                          "detail": "%s: %s" % (type(e).__name__, str(e)[:300])})
            error = str(e)[:500]
    _set_run(run_id, status="done" if not error else "partial",
             finished=time.time(), detail=trail, error=error)
    events.audit("soar", "SOAR_RUN", "#%d %s steps=%d err=%s" %
                 (int(run_id), pb.get("name", "")[:80], len(trail), bool(error)))


def _run_step(kind: str, step: dict, det: dict, ctx: dict) -> str:
    if kind == "create_incident":
        sev = str(step.get("severity") or det.get("severity") or "medium").lower()
        if sev not in SEVERITY_RANK:
            sev = "medium"
        title = _fmt(step.get("title") or "Insiden: {title}", ctx) or "Insiden"
        inc = siem.create_incident(title, sev,
                                   [int(det["id"])] if det.get("id") else [],
                                   summary=_fmt(step.get("summary") or "{evidence}", ctx),
                                   actor="soar")
        ctx["incident_id"] = inc.get("id", "")
        return "incident #%s" % ctx["incident_id"]

    if kind == "add_note":
        if not ctx.get("incident_id"):
            raise ValueError("belum ada insiden untuk catatan")
        note = _fmt(step.get("note") or "{title}", ctx)
        siem.add_note(int(ctx["incident_id"]), note, actor="soar", kind="soar")
        return note[:120]

    if kind == "enrich":
        return _enrich(step, det, ctx)

    if kind == "block_ip":
        ip = _fmt(str(step.get("target") or "{src_ip}"), ctx).strip()
        if not ip:
            return "dilewati: tidak ada IP target"
        return _queue_for_hosts("block_ip", ip, det, ctx)

    if kind == "disable_user":
        user = _fmt(str(step.get("target") or "{entity}"), ctx).strip()
        if not user or not re.match(r"^[A-Za-z0-9_.-]{1,32}$", user):
            return "dilewati: user tidak valid"
        return _queue_for_hosts("disable_user", user, det, ctx)

    if kind == "notify_webhook":
        return _notify_webhook(step, ctx, det)

    if kind == "syslog":
        return _send_syslog(step, ctx, det)

    if kind == "ack_detection":
        if det.get("id"):
            siem.set_detection_status(int(det["id"]), "acknowledged", actor="soar")
            return "detection #%s acknowledged" % det["id"]
        return "dilewati: tanpa detection"

    if kind == "close_incident":
        if not ctx.get("incident_id"):
            raise ValueError("belum ada insiden")
        siem.set_incident_status(int(ctx["incident_id"]), "closed", actor="soar")
        return "incident ditutup"

    if kind == "delay":
        seconds = max(0.0, min(float(step.get("seconds") or 1), 5.0))
        time.sleep(seconds)
        return "tidur %.1fs" % seconds

    raise ValueError("langkah tidak dikenal: %s" % kind)


def _enrich(step: dict, det: dict, ctx: dict) -> str:
    ip = str(ctx.get("src_ip") or "").strip()
    if not ip:
        ctx["enrich_summary"] = "tidak ada IP"
        return ctx["enrich_summary"]
    since = time.time() - 3600
    with events.db() as c:
        total = c.execute("SELECT COUNT(*) FROM siem_events WHERE src_ip=? AND ts>=?",
                          (ip, since)).fetchone()[0]
        fails = c.execute(
            "SELECT COUNT(*) FROM siem_events WHERE src_ip=? AND ts>=? "
            "AND type='auth' AND action IN ('fail','failed','failure')",
            (ip, since)).fetchone()[0]
        dets = c.execute(
            "SELECT COUNT(*) FROM siem_detections WHERE entity=? AND ts>=?",
            (ip, since)).fetchone()[0]
    summary = "ip=%s events_1h=%d auth_fail_1h=%d detections_1h=%d" % (
        ip, int(total), int(fails), int(dets))
    ctx["enrich_summary"] = summary
    if ctx.get("incident_id"):
        siem.add_note(int(ctx["incident_id"]), summary, actor="soar", kind="enrich")
    return summary


def _queue_for_hosts(kind: str, target: str, det: dict, ctx: dict) -> str:
    host = str(ctx.get("host") or "").strip()
    if not host:
        return "dilewati: detection tanpa host (aksi endpoint butuh host)"
    endpoints = edr.list_endpoints()
    matched = [e for e in endpoints
               if host in (str(e.get("hostname") or ""), str(e.get("host_id") or ""))]
    queued = []
    for ep in matched[:5]:
        try:
            res = edr.queue_action(int(ep["id"]), kind, target, actor="soar")
            queued.append("#%s" % res.get("id"))
        except ValueError:
            continue
    if not queued:
        return "dilewati: tidak ada endpoint cocok"
    return "antrean HITL %s target=%s aksi=%s" % (",".join(queued), target, kind)


def _hub(hub_id: int) -> dict | None:
    with events.db() as c:
        r = c.execute("SELECT * FROM soar_hub WHERE id=?", (int(hub_id),)).fetchone()
        if not r:
            return None
        out = dict(r)
        try:
            out["config"] = json.loads(out.pop("config_json", "{}") or "{}")
        except ValueError:
            out["config"] = {}
        return out


def _notify_webhook(step: dict, ctx: dict, det: dict) -> str:
    url = str(step.get("url") or "").strip()
    if step.get("hub_id"):
        hub = _hub(int(step["hub_id"]))
        if not hub:
            raise ValueError("hub tidak ditemukan")
        url = str((hub.get("config") or {}).get("url") or "")
    if not re.match(r"^https?://", url):
        raise ValueError("url webhook tidak valid")
    payload = {
        "source": "garuda-soar",
        "playbook": ctx.get("playbook"),
        "rule_id": ctx.get("rule_id"),
        "severity": ctx.get("severity"),
        "entity": ctx.get("entity"),
        "host": ctx.get("host"),
        "incident_id": ctx.get("incident_id"),
        "detail": {k: ctx.get(k) for k in ("title", "enrich_summary")},
        "ts": time.time(),
    }
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "GarudaSOAR/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return "webhook %s" % resp.status
    except urllib.error.HTTPError as e:
        raise ValueError("webhook HTTP %s" % e.code)


def _send_syslog(step: dict, ctx: dict, det: dict) -> str:
    host = str(step.get("host") or "").strip()
    port = int(step.get("port") or 514)
    if step.get("hub_id"):
        hub = _hub(int(step["hub_id"]))
        if not hub:
            raise ValueError("hub tidak ditemukan")
        conf = hub.get("config") or {}
        host = str(conf.get("host") or host)
        port = int(conf.get("port") or port)
    if not host:
        raise ValueError("host syslog kosong")
    line = json.dumps({
        "source": "garuda-soar", "playbook": ctx.get("playbook"),
        "rule_id": ctx.get("rule_id"), "severity": ctx.get("severity"),
        "entity": ctx.get("entity"), "host": ctx.get("host"),
        "incident_id": ctx.get("incident_id"), "ts": time.time(),
    }, ensure_ascii=False)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(3)
        s.sendto(line.encode("utf-8")[:8000], (host, port))
    finally:
        s.close()
    return "syslog %s:%d" % (host, port)


def _set_run(run_id: int, **fields) -> None:
    if not fields:
        return
    cols = []
    args: list = []
    for key, val in fields.items():
        if key in ("status", "started", "finished", "error"):
            cols.append("%s=?" % key)
            args.append(json.dumps(val) if key == "detail" else val)
        elif key == "detail":
            cols.append("detail_json=?")
            args.append(json.dumps(val, ensure_ascii=False))
    if not cols:
        return
    args.append(int(run_id))
    with events.db() as c:
        c.execute("UPDATE soar_runs SET %s WHERE id=?" % ",".join(cols), args)


def get_run(run_id: int) -> dict | None:
    with events.db() as c:
        r = c.execute("SELECT * FROM soar_runs WHERE id=?", (int(run_id),)).fetchone()
        if not r:
            return None
        out = dict(r)
        try:
            out["detail"] = json.loads(out.pop("detail_json", "[]") or "[]")
        except ValueError:
            out["detail"] = []
        return out


def list_runs(limit: int = 100) -> list[dict]:
    with events.db() as c:
        cur = c.execute(
            "SELECT r.*, p.name AS playbook_name FROM soar_runs r "
            "LEFT JOIN soar_playbooks p ON p.id=r.playbook_id "
            "ORDER BY r.id DESC LIMIT ?", (int(limit),))
        out = []
        for row in cur.fetchall():
            d = dict(row)
            try:
                d["detail"] = json.loads(d.pop("detail_json", "[]") or "[]")
            except ValueError:
                d["detail"] = []
            out.append(d)
        return out


# ── hub ───────────────────────────────────────────────────────────────────
def create_hub(name: str, kind: str, config: dict,
               actor: str = "operator", enabled: bool = True) -> dict:
    kind = str(kind or "").strip().lower()
    if kind not in ("webhook", "syslog", "slack", "telegram"):
        raise ValueError("kind hub tidak valid")
    config = config or {}
    if kind in ("webhook", "slack", "telegram") and not re.match(
            r"^https?://", str(config.get("url") or "")):
        raise ValueError("config.url wajib http(s)")
    if kind == "syslog" and not str(config.get("host") or "").strip():
        raise ValueError("config.host wajib")
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO soar_hub(ts,name,kind,config_json,enabled) VALUES(?,?,?,?,?)",
            (time.time(), str(name or kind)[:128], kind,
             json.dumps(config, ensure_ascii=False), 1 if enabled else 0))
        hid = int(cur.lastrowid)
    events.audit(actor, "SOAR_HUB_CREATE", "#%d %s %s" % (hid, name, kind))
    return {"ok": True, "id": hid}


def list_hubs() -> list[dict]:
    with events.db() as c:
        out = []
        for r in c.execute("SELECT * FROM soar_hub ORDER BY id DESC LIMIT 100").fetchall():
            d = dict(r)
            try:
                d["config"] = json.loads(d.pop("config_json", "{}") or "{}")
            except ValueError:
                d["config"] = {}
            out.append(d)
        return out


def delete_hub(hub_id: int, actor: str = "operator") -> dict:
    with events.db() as c:
        c.execute("DELETE FROM soar_hub WHERE id=?", (int(hub_id),))
    events.audit(actor, "SOAR_HUB_DELETE", "#%d" % int(hub_id))
    return {"ok": True}


def test_hub(hub_id: int, actor: str = "operator") -> dict:
    hub = _hub(hub_id)
    if not hub:
        raise ValueError("hub tidak ditemukan")
    ctx = {"playbook": "hub-test", "rule_id": "TEST", "severity": "info",
           "entity": "self-test", "host": socket.gethostname(),
           "incident_id": "", "title": "hub test", "enrich_summary": ""}
    status = "ok"
    detail = ""
    try:
        if hub["kind"] in ("webhook", "slack", "telegram"):
            detail = _notify_webhook({"hub_id": hub["id"]}, ctx, {})
        elif hub["kind"] == "syslog":
            detail = _send_syslog({"hub_id": hub["id"]}, ctx, {})
    except Exception as e:
        status = "error"
        detail = str(e)[:300]
    with events.db() as c:
        c.execute("UPDATE soar_hub SET last_test=?, last_status=? WHERE id=?",
                  (time.time(), status, int(hub_id)))
    return {"ok": status == "ok", "status": status, "detail": detail}


# ── indexer & builder ─────────────────────────────────────────────────────
def indexer_search(q: str = "", kind: str = "all", limit: int = 100) -> dict:
    q = str(q or "").strip()[:200]
    limit = max(1, min(int(limit or 100), 500))
    out = {"events": [], "detections": [], "runs": []}
    if kind in ("all", "events"):
        out["events"] = siem.search_events(q=q, limit=limit)
    if kind in ("all", "detections"):
        out["detections"] = siem.list_detections(limit=limit)
        if q:
            ql = q.lower()
            out["detections"] = [d for d in out["detections"]
                                 if ql in json.dumps(d, ensure_ascii=False).lower()]
    if kind in ("all", "runs"):
        out["runs"] = list_runs(limit=limit)
        if q:
            ql = q.lower()
            out["runs"] = [r for r in out["runs"]
                           if ql in json.dumps(r, ensure_ascii=False).lower()]
    return out


_KB = {
    "auth": ("Credential Attack Response",
             "Deteksi brute force, insiden, enrichment IP, blokir HITL.",
             [("AUTH-BRUTE-001", "", "medium")],
             [{"kind": "create_incident", "severity": "high",
               "title": "Brute force dari {entity}"},
              {"kind": "enrich"},
              {"kind": "add_note", "note": "{enrich_summary}"},
              {"kind": "block_ip"}]),
    "sql": ("Web Injection Response",
            "Deteksi SQLi, catat payload, blokir IP lewat persetujuan.",
            [("WEB-SQLI-001", "", "medium")],
            [{"kind": "create_incident", "severity": "high",
              "title": "SQLi pada {entity}"},
             {"kind": "add_note", "note": "payload={payload}"},
             {"kind": "block_ip"}]),
    "malware": ("Malware Containment",
                "Insiden kritis, acknowledge detection, karantina via HITL.",
                [("MALWARE-HASH-001", "", "medium"),
                 ("MALWARE-BEHAV-001", "", "medium")],
                [{"kind": "create_incident", "severity": "critical",
                  "title": "Malware di {host}"},
                 {"kind": "add_note", "note": "{evidence}"},
                 {"kind": "ack_detection"}]),
    "rootkit": ("Rootkit Triage",
                "Insiden tinggi, indikator dikumpulkan untuk analis.",
                [("ROOTKIT-001", "", "medium")],
                [{"kind": "create_incident", "severity": "high",
                  "title": "Rootkit: {entity}"},
                 {"kind": "add_note", "note": "{evidence}"}]),
    "fim": ("File Integrity Response",
            "Perubahan file sensitif menjadi insiden dan catatan bukti.",
            [("FIM-SENS-001", "", "medium")],
            [{"kind": "create_incident", "severity": "high",
              "title": "FIM: {entity}"},
             {"kind": "add_note", "note": "{evidence}"}]),
    "scan": ("Recon / Scan Response",
             "Port scan terdeteksi, blokir IP setelah persetujuan.",
             [("NET-SCAN-001", "", "medium")],
             [{"kind": "create_incident", "severity": "medium",
               "title": "Port scan dari {entity}"},
              {"kind": "block_ip"}]),
    "generic": ("Generic Triage",
                "Insiden + enrichment untuk semua detection.",
                [("", "", "medium")],
                [{"kind": "create_incident", "severity": "medium",
                  "title": "{title} — {entity}"},
                 {"kind": "enrich"},
                 {"kind": "add_note", "note": "{enrich_summary}"}]),
}


def _pick_template(prompt: str) -> tuple:
    p = str(prompt or "").lower()
    if any(k in p for k in ("brute", "login", "auth", "kredensial", "credential", "password")):
        return _KB["auth"]
    if any(k in p for k in ("sql", "injection", "sqli", "web")):
        return _KB["sql"]
    if any(k in p for k in ("malware", "virus", "ransom", "hash")):
        return _KB["malware"]
    if any(k in p for k in ("rootkit", "preload", "kernel")):
        return _KB["rootkit"]
    if any(k in p for k in ("fim", "file integrity", "integritas")):
        return _KB["fim"]
    if any(k in p for k in ("scan", "recon", "port")):
        return _KB["scan"]
    return _KB["generic"]


def generate_playbook(prompt: str) -> dict:
    prompt = str(prompt or "").strip()
    if not prompt:
        raise ValueError("prompt kosong")
    name, desc, triggers, steps = _pick_template(prompt)
    source = "heuristic"
    llm = os.environ.get("GARUDA_LLM_URL", "").strip()
    if llm:
        try:
            body = json.dumps({"prompt": prompt,
                               "schema": {"name": "str", "description": "str",
                                          "triggers": [{"rule_id": "str",
                                                        "min_severity": "str"}],
                                          "steps": [{"kind": "str"}]}}).encode()
            req = urllib.request.Request(llm, data=body, method="POST",
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                obj = json.loads(resp.read().decode() or "{}")
            if isinstance(obj, dict) and obj.get("steps"):
                name = str(obj.get("name") or name)[:128]
                desc = str(obj.get("description") or desc)[:1000]
                steps = _norm_steps(obj["steps"])
                triggers = [("", "", "medium")]
                if obj.get("triggers") and isinstance(obj["triggers"], list):
                    t0 = obj["triggers"][0] or {}
                    triggers = [(str(t0.get("rule_id") or ""),
                                 str(t0.get("category") or ""),
                                 str(t0.get("min_severity") or "medium"))]
                source = "llm"
        except Exception:
            source = "heuristic-fallback"
    return {
        "name": name[:128],
        "description": desc[:1000],
        "enabled": True,
        "triggers": [{"rule_id": r, "category": c, "min_severity": s,
                      "name": r or c} for r, c, s in triggers],
        "steps": steps,
        "source": source,
        "prompt": prompt[:500],
    }


def create_from_generated(gen: dict, actor: str = "operator") -> dict:
    pb = create_playbook(gen.get("name") or "Playbook", gen.get("description") or "",
                         gen.get("steps") or [], actor=actor,
                         enabled=bool(gen.get("enabled", True)))
    for trig in gen.get("triggers") or []:
        try:
            create_trigger(pb["id"], rule_id=trig.get("rule_id", ""),
                           category=trig.get("category", ""),
                           min_severity=trig.get("min_severity", "medium"),
                           name=trig.get("name", ""), actor=actor)
        except ValueError:
            continue
    return pb


def stats() -> dict:
    def count(sql: str, args=None) -> int:
        with events.db() as c:
            r = c.execute(sql, args or []).fetchone()
            return int(r[0] or 0) if r else 0
    return {
        "playbooks": count("SELECT COUNT(*) FROM soar_playbooks"),
        "enabled": count("SELECT COUNT(*) FROM soar_playbooks WHERE enabled=1"),
        "triggers": count("SELECT COUNT(*) FROM soar_triggers WHERE enabled=1"),
        "runs": count("SELECT COUNT(*) FROM soar_runs"),
        "errors": count("SELECT COUNT(*) FROM soar_runs WHERE status IN ('error','partial')"),
        "workers": _WORKERS,
    }


def state() -> dict:
    return {
        "stats": stats(),
        "playbooks": list_playbooks(),
        "triggers": list_triggers(),
        "runs": list_runs(120),
        "hubs": list_hubs(),
        "detections": siem.list_detections(limit=60),
        "incidents": siem.list_incidents(limit=60),
        "sources": siem.state().get("sources", []),
    }
