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
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage

from . import edr, events, siem, tenancy

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
STEP_KINDS = {
    "create_incident", "add_note", "enrich", "block_ip", "disable_user",
    "notify_webhook", "syslog", "ack_detection", "close_incident", "delay",
    "quarantine_email", "release_email", "notify_email", "apply_label",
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
              detail_json TEXT, error TEXT, skipped INTEGER DEFAULT 0,
              tenant_id TEXT NOT NULL DEFAULT 'default');
            CREATE UNIQUE INDEX IF NOT EXISTS idx_soar_run_once
              ON soar_runs(playbook_id, detection_id) WHERE detection_id > 0;
            CREATE TABLE IF NOT EXISTS soar_hub(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, name TEXT, kind TEXT, config_json TEXT,
              enabled INTEGER DEFAULT 1, last_test REAL, last_status TEXT);
            """
        )
        for tbl in ("soar_runs",):
            tenancy.ensure_column(c, tbl)
        cols = {str(r[1]) for r in c.execute("PRAGMA table_info(soar_runs)")}
        if "skipped" not in cols:
            c.execute("ALTER TABLE soar_runs ADD COLUMN skipped INTEGER DEFAULT 0")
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
        dup = c.execute("SELECT id FROM soar_playbooks WHERE name=? LIMIT 1",
                        (name,)).fetchone()
        if dup:
            raise ValueError("playbook '%s' sudah ada (#%d)" % (name, int(dup["id"])))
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
                "detail_json,error,tenant_id) VALUES(?,?,?,?, 'queued', '', '',?)",
                (now, int(playbook_id), int(trigger_id or 0), det_id,
                 tenancy.normalize(det.get("tenant"))))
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
        "tenant": det.get("tenant") or "default",
        "evidence": json.dumps(det.get("evidence") or {}, ensure_ascii=False)[:1500],
    }
    for key, val in (det.get("evidence") or {}).items():
        if str(key) in ctx:
            continue
        if isinstance(val, (str, int, float)):
            ctx[str(key)] = val
        elif isinstance(val, (list, tuple)):
            # list (validators, policies, channels) disalin sebagai CSV supaya
            # template {validators} tidak kosong.
            ctx[str(key)] = ",".join(str(x) for x in val)
        elif isinstance(val, dict):
            ctx[str(key)] = json.dumps(val, ensure_ascii=False)[:500]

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
            if kind in ("notify_webhook", "syslog", "quarantine_email",
                        "release_email", "notify_email", "apply_label"):
                trail.append({"n": i + 1, "step": kind, "status": "skipped",
                              "detail": "[SIMULASI] aksi eksternal dinonaktifkan"})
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
        "tenant": det.get("tenant") or "default",
        "evidence": json.dumps(det.get("evidence") or {}, ensure_ascii=False)[:1500],
    }
    for key, val in (det.get("evidence") or {}).items():
        if str(key) in ctx:
            continue
        if isinstance(val, (str, int, float)):
            ctx[str(key)] = val
        elif isinstance(val, (list, tuple)):
            # list (validators, policies, channels) disalin sebagai CSV supaya
            # template {validators} tidak kosong.
            ctx[str(key)] = ",".join(str(x) for x in val)
        elif isinstance(val, dict):
            ctx[str(key)] = json.dumps(val, ensure_ascii=False)[:500]
    trail = []
    error = ""
    skipped = 0
    for step in pb.get("steps") or []:
        kind = step.get("kind")
        try:
            detail = _run_step(kind, step, det, ctx)
            is_skip = str(detail or "").lower().startswith("dilewati")
            if is_skip:
                skipped += 1
            trail.append({"step": kind,
                          "status": "skipped" if is_skip else "ok",
                          "detail": detail})
        except Exception as e:  # satu langkah gagal tidak menghentikan langkah lain
            trail.append({"step": kind, "status": "error",
                          "detail": "%s: %s" % (type(e).__name__, str(e)[:300])})
            error = str(e)[:500]
    status = "done" if not error and not skipped else "partial"
    _set_run(run_id, status=status, finished=time.time(), detail=trail,
             error=error, skipped=skipped)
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

    if kind == "quarantine_email":
        return _quarantine_email(step, ctx, release=False)

    if kind == "release_email":
        return _quarantine_email(step, ctx, release=True)

    if kind == "notify_email":
        return _notify_email(step, ctx)

    if kind == "apply_label":
        label = _fmt(step.get("label") or "{data_class}", ctx).strip()
        if not label:
            return "dilewati: label tidak tersedia"
        entity = _fmt(step.get("target") or "{entity}", ctx).strip() or "unknown"
        from . import dlp
        dlp.apply_label(entity, label, source="soar",
                        detection_id=int(det.get("id") or 0),
                        tenant=ctx.get("tenant") or "default")
        provider = _provider_label(step, ctx, label)
        if provider:
            return "label %s -> %s (%s)" % (label[:40], entity[:80], provider)
        return "label %s -> %s" % (label[:40], entity[:80])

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


# ── provider write-back: Graph / Gmail ────────────────────────────────────
def _form_post(url: str, form: dict) -> dict:
    data = urllib.parse.urlencode(form).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read(1_000_000).decode("utf-8", "replace") or "{}")


def _json_call(url: str, token: str, method: str = "GET",
               body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": "Bearer " + token,
        "Content-Type": "application/json",
        "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        raw = r.read(1_000_000).decode("utf-8", "replace")
        return json.loads(raw or "{}")


def _graph_token(cfg: dict) -> str:
    tenant = str(cfg.get("tenant_id") or cfg.get("tenant") or "common")
    out = _form_post(
        "https://login.microsoftonline.com/%s/oauth2/v2.0/token" % tenant,
        {"client_id": cfg["client_id"], "client_secret": cfg["client_secret"],
         "scope": "https://graph.microsoft.com/.default",
         "grant_type": "client_credentials"})
    token = str(out.get("access_token") or "")
    if not token:
        raise ValueError("Graph tidak mengembalikan access_token")
    return token


def _graph_message_id(cfg: dict, token: str, msgid: str, subject: str) -> str:
    user = str(cfg.get("user") or cfg.get("mailbox") or "").strip()
    if not user:
        raise ValueError("hub graph butuh config.user")
    base = "https://graph.microsoft.com/v1.0/users/%s/messages" % urllib.parse.quote(user)
    if msgid:
        q = urllib.parse.quote("internetMessageId eq '%s'" % msgid.replace("'", "''"))
        out = _json_call(base + "?$select=id&$filter=" + q, token)
        rows = out.get("value") or []
        if rows:
            return str(rows[0].get("id") or "")
    if subject:
        q = urllib.parse.quote('"%s"' % subject.replace('"', " ")[:120])
        out = _json_call(base + "?$select=id&$search=" + q, token)
        rows = out.get("value") or []
        if rows:
            return str(rows[0].get("id") or "")
    return ""


def _graph_quarantine(step: dict, ctx: dict, cfg: dict, release: bool) -> str:
    token = _graph_token(cfg)
    msgid = str(ctx.get("message_id") or "").strip()
    subject = str(ctx.get("subject") or "").strip()
    gid = _graph_message_id(cfg, token, msgid, subject)
    if not gid:
        return "dilewati: pesan tidak ditemukan di Graph"
    user = str(cfg.get("user") or cfg.get("mailbox")).strip()
    base = "https://graph.microsoft.com/v1.0/users/%s/messages/%s" % (
        urllib.parse.quote(user), urllib.parse.quote(gid))
    if release:
        folder = str(cfg.get("inbox_folder") or "inbox")
        _json_call(base + "/move", token, "POST", {"destinationId": folder})
        return "Graph: pesan dikembalikan ke %s" % folder
    folder = str(cfg.get("quarantine_folder") or "").strip()
    if not folder:
        raise ValueError("hub graph butuh quarantine_folder untuk karantina")
    _json_call(base + "/move", token, "POST", {"destinationId": folder})
    return "Graph: pesan dipindahkan ke folder karantina"


def _gmail_token(cfg: dict) -> str:
    out = _form_post("https://oauth2.googleapis.com/token", {
        "client_id": cfg["client_id"], "client_secret": cfg["client_secret"],
        "refresh_token": cfg["refresh_token"], "grant_type": "refresh_token"})
    token = str(out.get("access_token") or "")
    if not token:
        raise ValueError("Gmail tidak mengembalikan access_token")
    return token


def _gmail_label(cfg: dict, token: str, name: str) -> str:
    user = str(cfg.get("user") or "me")
    base = "https://gmail.googleapis.com/gmail/v1/users/%s" % urllib.parse.quote(user)
    out = _json_call(base + "/labels", token)
    for lab in out.get("labels") or []:
        if str(lab.get("name") or "").lower() == name.lower():
            return str(lab.get("id") or "")
    made = _json_call(base + "/labels", token, "POST", {
        "name": name, "labelListVisibility": "labelShow",
        "messageListVisibility": "show"})
    return str(made.get("id") or "")


def _gmail_find(cfg: dict, token: str, msgid: str, subject: str) -> str:
    user = str(cfg.get("user") or "me")
    base = "https://gmail.googleapis.com/gmail/v1/users/%s" % urllib.parse.quote(user)
    q = ""
    if msgid:
        q = "rfc822msgid:%s" % msgid
    elif subject:
        q = "subject:(%s)" % subject.replace('"', " ")[:120]
    if not q:
        return ""
    out = _json_call(base + "/messages?q=" + urllib.parse.quote(q), token)
    rows = out.get("messages") or []
    return str(rows[0].get("id") or "") if rows else ""


def _gmail_quarantine(step: dict, ctx: dict, cfg: dict, release: bool) -> str:
    token = _gmail_token(cfg)
    gid = _gmail_find(cfg, token, str(ctx.get("message_id") or "").strip(),
                      str(ctx.get("subject") or "").strip())
    if not gid:
        return "dilewati: pesan tidak ditemukan di Gmail"
    user = str(cfg.get("user") or "me")
    base = "https://gmail.googleapis.com/gmail/v1/users/%s" % urllib.parse.quote(user)
    qname = str(cfg.get("quarantine_label") or "CAKRA-Quarantine")
    qid = _gmail_label(cfg, token, qname)
    if release:
        _json_call(base + "/messages/%s/modify" % urllib.parse.quote(gid), token,
                   "POST", {"addLabelIds": ["INBOX"], "removeLabelIds": [qid]})
        return "Gmail: pesan dikembalikan ke INBOX"
    _json_call(base + "/messages/%s/modify" % urllib.parse.quote(gid), token,
               "POST", {"addLabelIds": [qid], "removeLabelIds": ["INBOX"]})
    return "Gmail: pesan diberi label %s dan keluar dari INBOX" % qname


def _provider_label(step: dict, ctx: dict, label: str) -> str:
    hub = _hub_for(step, "graph") or _hub_for(step, "gmail")
    if not hub:
        return ""
    cfg = hub.get("config") or {}
    if hub.get("kind") == "graph":
        token = _graph_token(cfg)
        gid = _graph_message_id(cfg, token, str(ctx.get("message_id") or "").strip(),
                                str(ctx.get("subject") or "").strip())
        if not gid:
            return "dilewati: pesan tidak ditemukan di Graph"
        user = str(cfg.get("user") or cfg.get("mailbox")).strip()
        base = "https://graph.microsoft.com/v1.0/users/%s/messages/%s" % (
            urllib.parse.quote(user), urllib.parse.quote(gid))
        _json_call(base, token, "PATCH", {"categories": [label]})
        return "Graph label %s" % label[:60]
    token = _gmail_token(cfg)
    gid = _gmail_find(cfg, token, str(ctx.get("message_id") or "").strip(),
                      str(ctx.get("subject") or "").strip())
    if not gid:
        return "dilewati: pesan tidak ditemukan di Gmail"
    lid = _gmail_label(cfg, token, label[:60])
    user = str(cfg.get("user") or "me")
    base = "https://gmail.googleapis.com/gmail/v1/users/%s" % urllib.parse.quote(user)
    _json_call(base + "/messages/%s/modify" % urllib.parse.quote(gid), token,
               "POST", {"addLabelIds": [lid]})
    return "Gmail label %s" % label[:60]


# ── aksi DLP: karantina email / notifikasi / label ────────────────────────
def _hub_for(step: dict, kind: str) -> dict | None:
    ref = step.get("connector") or step.get("hub") or step.get("hub_id")
    hubs = [h for h in list_hubs() if h.get("kind") == kind]
    if ref not in (None, ""):
        for h in hubs:
            if str(h.get("id")) == str(ref) or str(h.get("name")) == str(ref):
                return h
        return None
    for h in hubs:
        if int(h.get("enabled") or 0):
            return h
    return hubs[0] if hubs else None


def _imap_open(cfg: dict):
    import imaplib
    host = str(cfg.get("host") or "").strip()
    port = int(cfg.get("port") or 993)
    if not host:
        raise ValueError("config.host imap kosong")
    if bool(cfg.get("ssl", True)):
        cli = imaplib.IMAP4_SSL(host, port, timeout=10)
    else:
        cli = imaplib.IMAP4(host, port, timeout=10)
    cli.login(str(cfg.get("user") or ""), str(cfg.get("password") or ""))
    return cli


def _imap_find(cli, msgid: str, subject: str) -> bytes | None:
    uids: list[bytes] = []
    if msgid:
        typ, data = cli.search(None, "HEADER", "Message-ID", '"%s"' % msgid)
        if typ == "OK" and data and data[0]:
            uids = data[0].split()
    if not uids and subject:
        safe = subject.replace('"', " ")[:180]
        typ, data = cli.search(None, "SUBJECT", '"%s"' % safe)
        if typ == "OK" and data and data[0]:
            uids = data[0].split()
    return uids[-1] if uids else None


def _quarantine_email(step: dict, ctx: dict, release: bool = False) -> str:
    msgid = str(ctx.get("message_id") or "").strip()
    subject = str(ctx.get("subject") or "").strip()
    if not msgid and not subject:
        return "dilewati: message_id/subject tidak tersedia"
    hub = _hub_for(step, "imap")
    if not hub:
        ghub = _hub_for(step, "graph")
        if ghub:
            detail = _graph_quarantine(step, ctx, ghub.get("config") or {}, release)
            from . import dlp
            dlp.record_action("release_email" if release else "quarantine_email",
                              ctx.get("entity") or "", msgid,
                              "ok" if detail.startswith(("Graph", "Gmail")) else "skipped",
                              detail, tenant=ctx.get("tenant") or "default")
            return detail
        mhub = _hub_for(step, "gmail")
        if mhub:
            detail = _gmail_quarantine(step, ctx, mhub.get("config") or {}, release)
            from . import dlp
            dlp.record_action("release_email" if release else "quarantine_email",
                              ctx.get("entity") or "", msgid,
                              "ok" if detail.startswith(("Graph", "Gmail")) else "skipped",
                              detail, tenant=ctx.get("tenant") or "default")
            return detail
        from . import dlp
        if dlp.mode() == "prevent":
            raise ValueError("mode prevent: hub IMAP/Graph/Gmail wajib untuk karantina")
        return "dilewati: hub imap/graph/gmail belum dikonfigurasi"
    cfg = hub.get("config") or {}
    mailbox = str(step.get("mailbox") or cfg.get("mailbox") or "INBOX")
    quarantine = str(step.get("quarantine") or cfg.get("quarantine") or "Quarantine")
    from . import dlp
    try:
        cli = _imap_open(cfg)
        try:
            if not release:
                cli.create(quarantine)  # abaikan bila folder sudah ada
                cli.select(mailbox)
                uid = _imap_find(cli, msgid, subject)
                if not uid:
                    detail = "dilewati: email tidak ditemukan di %s" % mailbox
                else:
                    cli.copy(uid, quarantine)
                    cli.store(uid, "+FLAGS", "\\Deleted")
                    cli.expunge()
                    detail = "email dipindahkan ke %s" % quarantine
            else:
                cli.select(quarantine)
                uid = _imap_find(cli, msgid, subject)
                if not uid:
                    detail = "dilewati: email tidak ada di %s" % quarantine
                else:
                    cli.copy(uid, mailbox)
                    cli.store(uid, "+FLAGS", "\\Deleted")
                    cli.expunge()
                    detail = "email dikembalikan ke %s" % mailbox
        finally:
            try:
                cli.logout()
            except Exception:
                pass
    except Exception as exc:
        dlp.record_action("release_email" if release else "quarantine_email",
                          ctx.get("entity") or "", msgid, "error",
                          "%s: %s" % (type(exc).__name__, str(exc)[:240]),
                          tenant=ctx.get("tenant") or "default")
        raise
    dlp.record_action("release_email" if release else "quarantine_email",
                      ctx.get("entity") or "", msgid,
                      "ok" if detail.startswith("email") else "skipped", detail,
                      tenant=ctx.get("tenant") or "default")
    return detail


def _notify_email(step: dict, ctx: dict) -> str:
    import smtplib
    hub = _hub_for(step, "smtp")
    if not hub:
        return "dilewati: hub smtp belum dikonfigurasi"
    cfg = hub.get("config") or {}
    host = str(cfg.get("host") or "").strip()
    if not host:
        raise ValueError("config.host smtp kosong")
    to = _fmt(step.get("to") or "{recipient}", ctx).strip()
    if not to:
        to = str(ctx.get("user") or "").strip()
    if "@" not in to:
        return "dilewati: alamat tujuan tidak valid"
    msg = EmailMessage()
    msg["Subject"] = _fmt(step.get("subject") or
                          "[CAKRA] Peringatan DLP: {rule_id}", ctx)
    msg["From"] = str(cfg.get("from") or cfg.get("user") or "cakra@localhost")
    msg["To"] = to
    msg.set_content(_fmt(step.get("body") or
                         "Deteksi {rule_id} pada {entity}. Severity: {severity}.", ctx))
    port = int(cfg.get("port") or 587)
    with smtplib.SMTP(host, port, timeout=10) as smtp:
        if bool(cfg.get("tls", True)):
            smtp.starttls()
        if cfg.get("user"):
            smtp.login(str(cfg["user"]), str(cfg.get("password") or ""))
        smtp.send_message(msg)
    from . import dlp
    dlp.record_action("notify_email", ctx.get("entity") or "", "", "ok",
                      "notifikasi ke %s" % to,
                      tenant=ctx.get("tenant") or "default")
    return "email terkirim ke %s" % to


def _set_run(run_id: int, **fields) -> None:
    if not fields:
        return
    cols = []
    args: list = []
    for key, val in fields.items():
        if key in ("status", "started", "finished", "error", "skipped"):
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


def list_runs(limit: int = 100, tenant: str | None = None) -> list[dict]:
    w, args = tenancy.tenant_where("r.tenant_id", tenant)
    with events.db() as c:
        cur = c.execute(
            "SELECT r.*, p.name AS playbook_name FROM soar_runs r "
            "LEFT JOIN soar_playbooks p ON p.id=r.playbook_id "
            "WHERE 1=1%s ORDER BY r.id DESC LIMIT ?" % w,
            [*args, int(limit)])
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
    if kind not in ("webhook", "syslog", "slack", "telegram", "imap", "smtp",
                    "graph", "gmail"):
        raise ValueError("kind hub tidak valid")
    config = config or {}
    if kind in ("webhook", "slack", "telegram") and not re.match(
            r"^https?://", str(config.get("url") or "")):
        raise ValueError("config.url wajib http(s)")
    if kind == "syslog" and not str(config.get("host") or "").strip():
        raise ValueError("config.host wajib")
    if kind in ("imap", "smtp"):
        if not str(config.get("host") or "").strip():
            raise ValueError("config.host wajib")
        if not str(config.get("user") or "").strip():
            raise ValueError("config.user wajib")
    if kind == "graph":
        for k in ("tenant_id", "client_id", "client_secret", "user"):
            if not str(config.get(k) or "").strip():
                raise ValueError("hub graph butuh tenant_id, client_id, client_secret, user")
    if kind == "gmail":
        for k in ("client_id", "client_secret", "refresh_token"):
            if not str(config.get(k) or "").strip():
                raise ValueError("hub gmail butuh client_id, client_secret, refresh_token")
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
        elif hub["kind"] == "imap":
            cfg = hub.get("config") or {}
            cli = _imap_open(cfg)
            try:
                cli.select(str(cfg.get("mailbox") or "INBOX"))
                detail = "imap login + select OK"
            finally:
                try:
                    cli.logout()
                except Exception:
                    pass
        elif hub["kind"] == "graph":
            cfg = hub.get("config") or {}
            token = _graph_token(cfg)
            _json_call("https://graph.microsoft.com/v1.0/users/%s/messages?$top=1" %
                       urllib.parse.quote(str(cfg.get("user") or "")), token)
            detail = "graph mail read OK"
        elif hub["kind"] == "gmail":
            cfg = hub.get("config") or {}
            token = _gmail_token(cfg)
            _json_call("https://gmail.googleapis.com/gmail/v1/users/me/profile", token)
            detail = "gmail profile OK"
        elif hub["kind"] == "smtp":
            import smtplib
            cfg = hub.get("config") or {}
            with smtplib.SMTP(str(cfg.get("host")), int(cfg.get("port") or 587),
                              timeout=10) as smtp:
                smtp.ehlo()
                if bool(cfg.get("tls", True)):
                    smtp.starttls()
                if cfg.get("user"):
                    smtp.login(str(cfg["user"]), str(cfg.get("password") or ""))
                detail = "smtp login OK"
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
    "dlp": ("DLP Email Containment",
            "Email berlabel sensitif/eksternal: insiden, label, karantina, notifikasi pengirim.",
            [("DLP-EMAIL-001", "", "medium")],
            [{"kind": "create_incident", "severity": "high",
              "title": "DLP email: {title} ({entity})"},
             {"kind": "apply_label", "label": "{data_class}"},
             {"kind": "quarantine_email"},
             {"kind": "notify_email", "to": "{sender}",
              "subject": "[CAKRA] Email Anda dikarantina: {rule_id}",
              "body": "Email ke {recipient} dikarantina karena policy {policy} ({data_class}). Hubungi tim keamanan bila ini keliru."},
             {"kind": "add_note", "note": "policy={policy} class={data_class} action={action} risk={risk_score}"}]),
    "dlp_web": ("DLP Web Escalation",
                "Unggahan sensitif ke web/CASB: insiden, label, catatan bukti.",
                [("DLP-WEB-001", "", "medium")],
                [{"kind": "create_incident", "severity": "high",
                  "title": "DLP web: {entity}"},
                 {"kind": "apply_label", "label": "{data_class}"},
                 {"kind": "add_note", "note": "url={url} policy={policy} bytes={bytes}"}]),
    "dlp_endpoint": ("DLP Endpoint Containment",
                     "Data sensitif keluar dari endpoint Windows: insiden, label, bukti forensik.",
                     [("DLP-ENDPOINT-001", "", "medium")],
                     [{"kind": "create_incident", "severity": "high",
                       "title": "DLP endpoint: {entity}"},
                      {"kind": "apply_label", "label": "{data_class}"},
                      {"kind": "add_note", "note": "host={host} dest={destination} type={destination_type} policy={policy} validators={validators} conf={confidence}"}]),
    "dlp_volume": ("DLP Volume Investigation",
                   "Pelanggaran DLP berulang oleh satu user: insiden insider-risk.",
                   [("DLP-VOLUME-001", "", "medium")],
                   [{"kind": "create_incident", "severity": "medium",
                     "title": "DLP berulang: {entity}"},
                    {"kind": "apply_label", "label": "INSIDER-RISK"},
                    {"kind": "add_note", "note": "hits={hits} policies={policies} blocked={blocked}"}]),
    "dspm": ("DSPM Secret Triage",
             "Secret/kredensial di repo kritis: insiden, label RESTRICTED, bukti.",
             [("DSPM-SECRET-001", "", "medium")],
             [{"kind": "create_incident", "severity": "high",
               "title": "Secret di repo: {path}"},
              {"kind": "apply_label", "label": "RESTRICTED"},
              {"kind": "add_note", "note": "kind={kind} line={line} confidence={confidence} detail={detail}"}]),
    "generic": ("Generic Triage",
                "Insiden + enrichment untuk semua detection.",
                [("", "", "medium")],
                [{"kind": "create_incident", "severity": "medium",
                  "title": "{title} — {entity}"},
                 {"kind": "enrich"},
                 {"kind": "add_note", "note": "{enrich_summary}"}]),
}


def ensure_dlp_playbooks(actor: str = "system") -> int:
    """Seed playbook DLP/DSPM idempoten — aman dipanggil tiap startup."""
    specs = [
        ("DLP Email Containment", _KB["dlp"][1], _KB["dlp"][2], _KB["dlp"][3]),
        ("DLP Web Escalation", _KB["dlp_web"][1], _KB["dlp_web"][2], _KB["dlp_web"][3]),
        ("DLP Volume Investigation", _KB["dlp_volume"][1],
         _KB["dlp_volume"][2], _KB["dlp_volume"][3]),
        ("DLP Endpoint Containment", _KB["dlp_endpoint"][1],
         _KB["dlp_endpoint"][2], _KB["dlp_endpoint"][3]),
        ("DSPM Secret Triage", _KB["dspm"][1], _KB["dspm"][2], _KB["dspm"][3]),
    ]
    return _ensure_playbook_specs(specs, actor)


def ensure_detection_playbooks(actor: str = "system") -> int:
    """Seed playbook scan/FIM yang tidak masuk seed awal, idempoten."""
    specs = [
        ("Recon / Scan Response", _KB["scan"][1], _KB["scan"][2], _KB["scan"][3]),
        ("File Integrity Response", _KB["fim"][1], _KB["fim"][2], _KB["fim"][3]),
    ]
    return _ensure_playbook_specs(specs, actor)


def _ensure_playbook_specs(specs, actor: str = "system") -> int:
    created = 0
    existing = {p["name"]: p for p in list_playbooks()}
    for name, desc, triggers, steps in specs:
        pb = existing.get(name)
        if not pb:
            pb = create_playbook(name, desc, steps, actor=actor, enabled=True)
            created += 1
        have = {(str(t.get("rule_id") or ""), str(t.get("category") or ""))
                for t in list_triggers(pb["id"])}
        for rid, cat, sev in triggers:
            if (rid, cat) not in have:
                create_trigger(pb["id"], rule_id=rid, category=cat,
                               min_severity=sev, name=rid or cat, actor=actor)
    return created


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
    if any(k in p for k in ("dspm", "secret", "kredensial di repo", "repository")):
        return _KB["dspm"]
    if any(k in p for k in ("dlp", "email", "karantina", "quarantine", "casb")):
        return _KB["dlp"]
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
