"""SOAR core: playbook, trigger, run executor, hub konektor, indexer, builder.

Desain anti-false-positive:
  - Playbook hanya jalan dari detection yang sudah lolos dedup/cooldown SIEM.
  - Run di-dedup unik per (playbook, detection) — satu detection tidak memicu
    playbook dua kali.
  - Semua aksi perubahan sistem (block IP / disable user) masuk antrean HITL
    EDR berstatus `pending`; SOAR tidak pernah menyetujui aksinya sendiri.
  - Langkah playbook dibatasi allowlist; tidak ada eksekusi kode arbitrer.

Run status: queued, running, done, partial (a step failed or was skipped),
error (a containment step failed), interrupted (restart while running),
dropped (never started: queue full or restart).
"""
from __future__ import annotations

import hashlib
import http.client
import json
import logging
import os
import re
import socket
import sqlite3
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage

from . import edr, events, gateway, mail_quarantine, netguard, obs, secret_config, siem, \
    tenancy

_log = obs.get_logger("soar")

_HUB_SCOPE = "soar_hub"
_HUB_SECRETS = ("url",)  # webhook, Slack and Telegram URLs carry their own token

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
STEP_KINDS = {
    "create_incident", "add_note", "enrich", "block_ip", "disable_user",
    "notify_webhook", "syslog", "ack_detection", "close_incident", "delay",
    "quarantine_email", "release_email", "notify_email", "apply_label",
}
# steps that wait for another server; playbooks with one of these get their own
# pool so a slow mail server cannot hold up brute force or malware playbooks
_IO_KINDS = {"notify_webhook", "syslog", "delay", "quarantine_email",
             "release_email", "notify_email", "apply_label"}
_CONTAIN_KINDS = ("quarantine_email", "release_email", "block_ip", "disable_user")
# texts that tell the reader a step succeeded
_CLAIMS = {
    "quarantine_email": re.compile(r"karantin|quarantin", re.I),
    "release_email": re.compile(r"dilepas|dirilis|released|dikembalikan", re.I),
}


def _env_int(name: str, default: int, low: int, high: int) -> int:
    try:
        return max(low, min(high, int(os.environ.get(name) or default)))
    except ValueError:
        return default


_WORKERS = _env_int("GARUDA_SOAR_WORKERS", 8, 1, 200)
_IO_WORKERS = _env_int("GARUDA_SOAR_IO_WORKERS", 4, 1, 200)
_QUEUE_MAX = _env_int("GARUDA_SOAR_QUEUE_MAX", 500, 1, 100_000)  # waiting runs per pool
_RUN_TIMEOUT = _env_int("GARUDA_SOAR_RUN_TIMEOUT", 300, 10, 3600)
_NOTIFY_PER_MIN = _env_int("GARUDA_SOAR_NOTIFY_PER_MIN", 30, 1, 10_000)  # per hub

_log = logging.getLogger("cakra.soar")
_LOCK = threading.Lock()  # guards the module state below, never held during I/O
_POOLS: dict[str, ThreadPoolExecutor] = {}
_PENDING = {"main": 0, "io": 0}  # submitted and not finished
_ACTIVE: set[int] = set()        # run ids owned by this process
_TRIGGERS: dict = {"version": 0, "until": 0.0, "rows": []}
_NOTIFIED: dict[int, deque] = {}
_NEXT_PURGE = 0.0
_STOP = threading.Event()        # set by shutdown(), cleared by init_db()


def init_db() -> None:
    if os.environ.get("DATA_DIR"):
        os.makedirs(os.environ["DATA_DIR"], exist_ok=True)
    _STOP.clear()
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
            CREATE TABLE IF NOT EXISTS soar_hub(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, name TEXT, kind TEXT, config_json TEXT,
              enabled INTEGER DEFAULT 1, last_test REAL, last_status TEXT,
              is_default INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS soar_seeded(name TEXT PRIMARY KEY, ts REAL);
            """
        )
        for tbl in ("soar_runs",):
            tenancy.ensure_column(c, tbl)
        cols = {str(r[1]) for r in c.execute("PRAGMA table_info(soar_runs)")}
        if "skipped" not in cols:
            c.execute("ALTER TABLE soar_runs ADD COLUMN skipped INTEGER DEFAULT 0")
        if "actor" not in cols:
            c.execute("ALTER TABLE soar_runs ADD COLUMN actor TEXT DEFAULT ''")
        if "forced" not in cols:
            c.execute("ALTER TABLE soar_runs ADD COLUMN forced INTEGER NOT NULL DEFAULT 0")
        if "is_default" not in {str(r[1]) for r in c.execute("PRAGMA table_info(soar_hub)")}:
            c.execute("ALTER TABLE soar_hub ADD COLUMN is_default INTEGER NOT NULL DEFAULT 0")
        # P19: 'partial' used to include runs where a step had simply nothing to do
        c.execute("UPDATE soar_runs SET status='done_with_skips' WHERE status='partial' AND "
                  "COALESCE(error,'')='' AND detail_json NOT LIKE '%batas waktu%'")
        # One run per playbook and detection, except the ones an operator asked
        # for again. Same index name as before, so an older version still starts.
        once = c.execute("SELECT sql FROM sqlite_master WHERE name='idx_soar_run_once'").fetchone()
        if not once or "forced" not in once[0]:
            c.execute("DROP INDEX IF EXISTS idx_soar_run_once")
            c.execute("CREATE UNIQUE INDEX idx_soar_run_once ON soar_runs"
                      "(playbook_id, detection_id) WHERE detection_id > 0 AND forced = 0")
        c.executescript(
            """
            CREATE INDEX IF NOT EXISTS idx_soar_runs_ts ON soar_runs(ts, status);
            CREATE INDEX IF NOT EXISTS idx_soar_runs_status ON soar_runs(status);
            CREATE INDEX IF NOT EXISTS idx_soar_runs_det ON soar_runs(detection_id);
            CREATE INDEX IF NOT EXISTS idx_soar_runs_tenant ON soar_runs(tenant_id, id);
            """)
        secret_config.migrate(c, "soar_hub", _HUB_SCOPE, _HUB_SECRETS)
    _forget_triggers()
    _close_stale_runs()
    _seed()


def _close_stale_runs() -> None:
    """Runs left over from an earlier process. They are never started again:
    nobody knows how far an interrupted step got."""
    with _LOCK:
        mine = list(_ACTIVE)
    closed = 0
    with events.db() as c:
        for old, new, text in (
                ("running", "interrupted", "terhenti karena server restart"),
                ("queued", "dropped", "tidak dijalankan: server restart")):
            closed += c.execute(
                "UPDATE soar_runs SET status=?, error=?, finished=? WHERE status=? "
                "AND id NOT IN (SELECT value FROM json_each(?))",
                (new, text, time.time(), old, json.dumps(mine))).rowcount
    if closed:
        events.audit("soar", "SOAR_RUNS_INTERRUPTED", "%d run" % closed)


def _seed() -> None:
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
    with events.db() as c:
        started = (c.execute("SELECT COUNT(*) FROM soar_playbooks").fetchone()[0]
                   and not c.execute("SELECT COUNT(*) FROM soar_seeded").fetchone()[0])
    if started:  # made by a version without the marker: what is missing was deleted
        for spec in defaults:
            _mark_seeded(spec[0])
    _ensure_playbook_specs([spec[:4] for spec in defaults], "system")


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
        earlier = {s["kind"] for s in out}
        for need in _names(step.get("requires")):
            if need not in earlier:
                raise ValueError("requires: %s harus ada sebelum langkah %s" % (need, kind))
        out.append(step)
    if not out:
        raise ValueError("playbook butuh minimal satu langkah")
    return out[:40]


def _names(raw) -> list[str]:
    return [x.strip() for x in str(raw or "").split(",") if x.strip()]


def _needs(step: dict, earlier: list[str], later: list[str]) -> list[str]:
    """Kinds of steps that must have succeeded before this one may run. The
    step's own `requires` wins (empty = independent); without it only steps
    that build on, or report about, another step depend on it."""
    if step.get("requires") is not None:
        return _names(step["requires"])
    kind = step.get("kind")
    need = []
    if kind in ("add_note", "ack_detection", "close_incident"):
        need += [k for k in ("create_incident",) if k in earlier]
    if kind == "close_incident":
        need += [k for k in _CONTAIN_KINDS if k in earlier]
    if kind in ("notify_email", "add_note"):
        text = " ".join(str(step.get(k) or "") for k in ("subject", "body", "note"))
        need += [k for k, claim in _CLAIMS.items()
                 if claim.search(text) and k in earlier + later]
    return need


def create_playbook(name: str, description: str, steps: list,
                    actor: str = "operator", enabled: bool = True) -> dict:
    name = str(name or "").strip()[:128]
    if not name:
        raise ValueError("nama playbook wajib")
    clean = _norm_steps(steps)
    now = time.time()
    with events.db(write=True) as c:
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
    _forget_triggers()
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
        _forget_triggers()
        events.audit(actor, "SOAR_PLAYBOOK_UPDATE", "#%d" % int(playbook_id))
    return get_playbook(playbook_id) or {}


def delete_playbook(playbook_id: int, actor: str = "operator") -> dict:
    with events.db() as c:
        c.execute("DELETE FROM soar_triggers WHERE playbook_id=?", (int(playbook_id),))
        c.execute("DELETE FROM soar_playbooks WHERE id=?", (int(playbook_id),))
    _forget_triggers()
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
    _forget_triggers()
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
    _forget_triggers()
    events.audit(actor, "SOAR_TRIGGER_DELETE", "#%d" % int(trigger_id))
    return {"ok": True}


# ── executor ──────────────────────────────────────────────────────────────
def _submit(run_id: int, pb: dict, det: dict) -> bool:
    """False when the queue is full; nothing is started then."""
    io = any(s.get("kind") in _IO_KINDS for s in pb.get("steps") or [])
    pool, workers = ("io", _IO_WORKERS) if io else ("main", _WORKERS)
    with _LOCK:
        if _STOP.is_set() or _PENDING[pool] >= _QUEUE_MAX + workers:
            return False
        if pool not in _POOLS:
            _POOLS[pool] = ThreadPoolExecutor(max_workers=workers,
                                              thread_name_prefix="soar-" + pool)
        _PENDING[pool] += 1
        _ACTIVE.add(run_id)
        executor = _POOLS[pool]

    def release(_future=None) -> None:  # also called for a run cancelled in the queue
        with _LOCK:
            _PENDING[pool] -= 1
            _ACTIVE.discard(run_id)

    try:
        executor.submit(_execute_run, run_id, pb, det).add_done_callback(release)
    except RuntimeError:  # the process is stopping
        release()
        return False
    return True


def shutdown(timeout: float = 8.0) -> None:
    """Nothing new starts. A run in progress finishes the step it is in, so mail
    is not left half moved, and is closed as interrupted."""
    _STOP.set()
    with _LOCK:
        pools = list(_POOLS.values())
        _POOLS.clear()
    for pool in pools:
        pool.shutdown(wait=False, cancel_futures=True)
    deadline = time.monotonic() + timeout
    while _ACTIVE and time.monotonic() < deadline:
        time.sleep(0.05)
    _close_stale_runs()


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


def _forget_triggers() -> None:
    with _LOCK:
        _TRIGGERS.update(version=_TRIGGERS["version"] + 1, until=0.0)


def _active_triggers() -> list[tuple[dict, dict]]:
    """(playbook, trigger) pairs that are switched on. Cached: every detection
    asks for them. Read again after a change, and once a minute."""
    with _LOCK:
        if time.monotonic() < _TRIGGERS["until"]:
            return _TRIGGERS["rows"]
        version = _TRIGGERS["version"]
    with events.db() as c:
        books = {r["id"]: _playbook(dict(r)) for r in c.execute(
            "SELECT * FROM soar_playbooks WHERE enabled=1").fetchall()}
        rows = [(books[r["playbook_id"]], dict(r)) for r in c.execute(
            "SELECT * FROM soar_triggers WHERE enabled=1").fetchall()
            if r["playbook_id"] in books]
    with _LOCK:
        if version == _TRIGGERS["version"]:  # not changed while reading
            _TRIGGERS.update(until=time.monotonic() + 60, rows=rows)
    return rows


def matching_playbooks(det: dict) -> list[tuple[dict, dict]]:
    sev = SEVERITY_RANK.get(str(det.get("severity") or "medium").lower(), 2)
    out = []
    for pb, trig in _active_triggers():
        rule_ok = (not trig["rule_id"]) or trig["rule_id"] == str(det.get("rule_id") or "").upper()
        cat_ok = (not trig["category"]) or trig["category"] == str(det.get("category") or "").lower()
        sev_ok = sev >= SEVERITY_RANK.get(str(trig["min_severity"] or "medium"), 2)
        if rule_ok and cat_ok and sev_ok:
            out.append((pb, trig))
    return out


def on_detection(det: dict) -> dict:
    """Hook SIEM: antre run untuk setiap playbook yang cocok (dedup per detection)."""
    queued = 0
    for pb, trig in matching_playbooks(det):
        try:  # the SIEM ignores hook errors, so report them here
            queued += bool(_start_run(pb, det, trig["id"], async_run=True).get("queued"))
        except Exception as exc:
            _log.exception("playbook #%s was not queued", pb.get("id"))
            events.audit("soar", "SOAR_HOOK_ERROR", "playbook #%s detection #%s: %s" % (
                pb.get("id"), det.get("id"), type(exc).__name__))
    return {"queued": queued}


def run_playbook(playbook_id: int, det: dict | None = None,
                 trigger_id: int = 0, actor: str = "soar",
                 async_run: bool = True) -> dict:
    pb = get_playbook(playbook_id)
    if not pb:
        raise ValueError("playbook tidak ditemukan")
    return _start_run(pb, det or {}, trigger_id, async_run)


def run_manual(playbook_id: int, detection_id: int = 0, actor: str = "operator",
               force: bool = False, tenant: str | None = None) -> dict:
    """Queue a run for an operator. `force` repeats one that already ran."""
    pb = get_playbook(playbook_id)
    if not pb:
        raise ValueError("playbook tidak ditemukan")
    det = detection(detection_id, tenant) if detection_id else {}
    if det is None:
        raise LookupError("detection tidak ditemukan")
    out = _start_run(pb, det, 0, True, actor=actor, force=force)
    if out["queued"]:
        events.audit(actor, "SOAR_RUN_MANUAL", "#%d %s detection #%d%s" % (
            out["id"], pb["name"][:80], int(detection_id or 0),
            " (diulang)" if out.get("forced") else ""))
    return out


def detection(det_id: int, tenant: str | None = None) -> dict | None:
    """A stored detection, in the shape on_detection() gets."""
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        r = c.execute("SELECT * FROM siem_detections WHERE id=?%s" % w,
                      [int(det_id), *args]).fetchone()
    if not r:
        return None
    det = dict(r)
    for key, default in (("evidence", "{}"), ("mitre", "[]")):
        try:
            det[key] = json.loads(det.get(key + "_json") or default)
        except ValueError:
            det[key] = json.loads(default)
    det["tenant"] = det.get("tenant_id") or "default"
    return det


def _start_run(pb: dict, det: dict, trigger_id: int, async_run: bool,
               actor: str = "", force: bool = False) -> dict:
    det_id = int(det.get("id") or 0)
    status = "queued" if async_run else "running"
    forced = {}
    try:
        rid = _insert_run(pb, det, trigger_id, status, actor)
    except sqlite3.IntegrityError as exc:
        if "UNIQUE constraint failed" not in str(exc):  # a real fault, not a duplicate
            raise
        rid = 0
        if actor or not async_run:
            rid = _reuse_dropped(pb["id"], det_id, status, actor)
        if not rid and force:
            rid = _insert_run(pb, det, trigger_id, status, actor, forced=True)
            forced = {"forced": True}
        if not rid:
            return {"queued": False, "detail": "run sebelumnya masih berjalan" if force
                    else "run duplikat untuk detection ini"}
    if async_run:
        if _submit(rid, pb, det):
            return {"queued": True, "id": rid, **forced}
        error = "tidak dijalankan: " + (
            "server sedang berhenti" if _STOP.is_set() else "antrean SOAR penuh")
        _set_run(rid, status="dropped", error=error, finished=time.time())
        return {"queued": False, "id": rid, "detail": error}
    with _LOCK:
        _ACTIVE.add(rid)
    _execute_run(rid, pb, det)
    return {"queued": False, "id": rid, "run": get_run(rid)}


def _insert_run(pb: dict, det: dict, trigger_id: int, status: str, actor: str,
                forced: bool = False) -> int:
    """0 when a forced run would overlap with one that has not finished."""
    pair = int(pb["id"]), int(det.get("id") or 0)
    with events.db(write=True) as c:
        if forced and c.execute("SELECT 1 FROM soar_runs WHERE playbook_id=? AND detection_id=? "
                                "AND status IN ('queued','running')", pair).fetchone():
            return 0
        return int(c.execute(
            "INSERT INTO soar_runs(ts,playbook_id,trigger_id,detection_id,status,"
            "detail_json,error,tenant_id,actor,forced) VALUES(?,?,?,?, ?, '', '',?,?,?)",
            (time.time(), pair[0], int(trigger_id or 0), pair[1], status,
             tenancy.normalize(det.get("tenant")), actor, int(forced))).lastrowid)


def _reuse_dropped(playbook_id: int, det_id: int, status: str, actor: str) -> int:
    """An operator may still start a run of which no step was executed."""
    with events.db(write=True) as c:
        r = c.execute("SELECT id FROM soar_runs WHERE playbook_id=? AND detection_id=? "
                      "AND status='dropped'", (int(playbook_id), det_id)).fetchone()
        if r and c.execute("UPDATE soar_runs SET status=?, actor=?, error='', finished=NULL "
                           "WHERE id=? AND status='dropped'",
                           (status, actor, r["id"])).rowcount:
            return int(r["id"])
    return 0


def _context(det: dict, playbook: str) -> dict:
    """Values for the {placeholders} in a step."""
    evidence = det.get("evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    det = {**det, "evidence": evidence}
    ctx = {
        "playbook": playbook,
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
        "evidence": json.dumps(evidence, ensure_ascii=False)[:1500],
    }
    for key, val in evidence.items():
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
    return ctx


# ── simulasi (dry-run) ─────────────────────────────────────────────────────
def simulate_playbook(steps: list[dict], det: dict | None = None) -> dict:
    """Preview only: nothing is written, sent or queued, whatever the step."""
    det = det or {}
    steps = _norm_steps(steps)
    ctx = _context(det, "simulation")
    trail = []
    for i, step in enumerate(steps):
        try:
            status, detail = _preview(step, ctx)
        except Exception as e:
            status, detail = "error", "%s: %s" % (type(e).__name__, str(e)[:300])
        trail.append({"n": i + 1, "step": step["kind"], "status": status,
                      "detail": "[SIMULASI] " + detail})
    return {"ok": True, "simulated_at": time.time(), "steps_total": len(trail),
            "steps_ok": sum(1 for t in trail if t["status"] != "error"),
            "trail": trail, "ctx": {k: v for k, v in ctx.items() if k != "evidence"}}


def _preview(step: dict, ctx: dict) -> tuple[str, str]:
    kind = step["kind"]
    if kind == "enrich":  # reads only
        ctx["enrich_summary"] = _enrich_summary(ctx)
        return "ok", ctx["enrich_summary"]
    if kind == "create_incident":
        ctx["incident_id"] = "simulasi"
        return "simulated", "insiden: %s" % _incident_title(step, ctx)
    if kind in ("add_note", "close_incident") and not ctx["incident_id"]:
        raise ValueError("belum ada insiden")
    if kind == "add_note":
        return "simulated", "catatan: %s" % _fmt(step.get("note") or "{title}", ctx)[:200]
    if kind in ("block_ip", "disable_user"):
        target = _fmt(str(step.get("target") or (
            "{src_ip}" if kind == "block_ip" else "{entity}")), ctx).strip()
        return "simulated", "aksi %s target=%s host=%s, tidak dieksekusi" % (
            kind, target or "?", ctx.get("host") or "?")
    if kind == "notify_email":
        try:
            return "skipped", "tidak dikirim, tujuan: %s" % ", ".join(_notify_targets(step, ctx))
        except mail_quarantine.Skip as skip:
            return "skipped", "dilewati: %s" % skip
    if kind in _IO_KINDS and kind != "delay":
        return "skipped", "aksi eksternal dinonaktifkan"
    return "simulated", "%s, tidak dieksekusi" % kind


def _execute_run(run_id: int, pb: dict, det: dict) -> None:
    """Always leaves the run with a final status."""
    try:
        _run_steps(run_id, pb, det)
    except Exception as exc:
        _log.exception("SOAR run #%s failed", run_id)
        error = "%s: %s" % (type(exc).__name__, str(exc)[:400])
        for pause in (1, 5, 0):  # the database itself may be the problem
            try:
                _set_run(run_id, status="error", finished=time.time(), error=error)
                break
            except Exception:
                _log.exception("SOAR run #%s: status not saved", run_id)
                time.sleep(pause)
    finally:
        with _LOCK:
            _ACTIVE.discard(run_id)
    try:
        _maybe_purge()
    except Exception:
        _log.exception("SOAR retention failed")


def _run_steps(run_id: int, pb: dict, det: dict) -> None:
    started = time.time()
    deadline = time.monotonic() + _RUN_TIMEOUT
    _set_run(run_id, status="running", started=started)
    ctx = _context(det, pb.get("name", ""))
    steps = pb.get("steps") or []
    kinds = [s.get("kind") for s in steps]
    result: dict[str, str] = {}  # per kind; one success is enough
    trail = []
    errors: list[tuple[str, str]] = []
    late = ""
    for i, step in enumerate(steps):
        if _STOP.is_set():
            _set_run(run_id, status="interrupted", finished=time.time(),
                     error="terhenti karena server restart")
            return
        kind = kinds[i]
        missing = [k for k in _needs(step, kinds[:i], kinds[i + 1:]) if result.get(k) != "ok"]
        if time.monotonic() > deadline:
            late = "batas waktu run %d detik" % _RUN_TIMEOUT
            status, detail = "skipped", "dilewati: " + late
        elif missing:
            status, detail = "skipped", "dilewati: %s %s" % (
                missing[0], {"error": "gagal", "skipped": "dilewati"}.get(
                    result.get(missing[0], ""), "belum dijalankan"))
        else:
            try:
                detail = str(_run_step(kind, step, det, ctx) or "")
                status = "skipped" if detail.lower().startswith("dilewati") else "ok"
            except Exception as e:  # independent steps still run
                status, detail = "error", "%s: %s" % (type(e).__name__, str(e)[:300])
                errors.append((kind, str(e)[:500] or type(e).__name__))
        if result.get(kind) != "ok":
            result[kind] = status
        trail.append({"n": i + 1, "step": kind, "status": status, "detail": detail})
        _set_run(run_id, detail=trail)  # shows how far an interrupted run got
    skipped = sum(1 for t in trail if t["status"] == "skipped")
    if any(k in _CONTAIN_KINDS for k, _ in errors) or (errors and "ok" not in result.values()):
        status = "error"
    else:
        status = "partial" if errors or late else "done_with_skips" if skipped else "done"
    _set_run(run_id, status=status, finished=time.time(),
             error=errors[-1][1] if errors else late, skipped=skipped)
    events.audit("soar", "SOAR_RUN", "#%d %s steps=%d status=%s" %
                 (int(run_id), pb.get("name", "")[:80], len(trail), status))


def _maybe_purge() -> None:
    """Retention, off unless configured. At most once an hour."""
    global _NEXT_PURGE
    with _LOCK:
        if time.monotonic() < _NEXT_PURGE:
            return
        _NEXT_PURGE = time.monotonic() + 3600
    purge_history()


def purge_history() -> dict:
    out = {}
    for table, env, only in (
            ("soar_runs", "GARUDA_SOAR_RETENTION_DAYS",
             " AND status NOT IN ('queued','running')"),
            ("dlp_actions", "GARUDA_DLP_ACTIONS_RETENTION_DAYS", "")):
        days = _env_int(env, 0, 0, 36500)
        if not days:
            continue
        out[table] = 0
        while True:  # small batches: every other write waits for this lock
            with events.db() as c:
                n = c.execute(
                    "DELETE FROM %s WHERE id IN (SELECT id FROM %s WHERE ts<?%s LIMIT 500)"
                    % (table, table, only), (time.time() - days * 86400,)).rowcount
            out[table] += n
            if n < 500:
                break
        if out[table]:
            events.audit("soar", "SOAR_RETENTION", "%s: %d baris > %d hari" % (
                table, out[table], days))
    return out


def _incident_title(step: dict, ctx: dict) -> str:
    return _fmt(step.get("title") or "Insiden: {title}", ctx) or "Insiden"


def _run_step(kind: str, step: dict, det: dict, ctx: dict) -> str:
    if kind == "create_incident":
        sev = str(step.get("severity") or det.get("severity") or "medium").lower()
        if sev not in SEVERITY_RANK:
            sev = "medium"
        inc = siem.create_incident(_incident_title(step, ctx), sev,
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

    if kind in ("notify_webhook", "syslog") and step.get("hub_id"):
        off = _hub_disabled(int(step["hub_id"]))
        if off:
            return "dilewati: %s" % off

    if kind == "notify_webhook":
        return _notify_webhook(step, ctx, det)

    if kind == "syslog":
        return _send_syslog(step, ctx, det)

    if kind == "ack_detection":
        if not det.get("id"):
            return "dilewati: tanpa detection"
        with events.db() as c:
            r = c.execute("SELECT status FROM siem_detections WHERE id=?",
                          (int(det["id"]),)).fetchone()
        if r and r["status"] not in (None, "", "open"):  # an operator was faster
            return "detection #%s sudah %s" % (det["id"], r["status"])
        siem.set_detection_status(int(det["id"]), "ack", actor="soar")
        return "detection #%s ack" % det["id"]

    if kind == "close_incident":
        if not ctx.get("incident_id"):
            raise ValueError("belum ada insiden")
        siem.set_incident_status(int(ctx["incident_id"]), "closed", actor="soar")
        return "incident ditutup"

    if kind == "delay":
        seconds = max(0.0, min(float(step.get("seconds") or 1), 5.0))
        _STOP.wait(seconds)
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
        done = "label %s -> %s" % (label[:40], entity[:80])
        # M23: only an email has something to label at the provider
        msgid = str(ctx.get("message_id") or "").strip()
        if not msgid:
            return done
        try:
            provider = _provider_label(step, ctx, label)
        except Exception as exc:  # our own label is stored, so the step did not fail
            provider = "penyedia gagal: %s: %s" % (type(exc).__name__, str(exc)[:200])
            dlp.record_action("provider_label", entity, msgid, "error", provider,
                              tenant=ctx.get("tenant") or "default")
        return "%s (%s)" % (done, provider) if provider else done

    raise ValueError("langkah tidak dikenal: %s" % kind)


def _enrich_summary(ctx: dict) -> str:
    ip = str(ctx.get("src_ip") or "").strip()
    if not ip:
        return "tidak ada IP"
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
    return "ip=%s events_1h=%d auth_fail_1h=%d detections_1h=%d" % (
        ip, int(total), int(fails), int(dets))


def _enrich(step: dict, det: dict, ctx: dict) -> str:
    ctx["enrich_summary"] = summary = _enrich_summary(ctx)
    if ctx.get("incident_id") and ctx.get("src_ip"):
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


def _hub_row(r, mask: bool = False) -> dict:
    d = dict(r)
    cfg = secret_config.loads(d.pop("config_json", ""))
    if mask:
        d["config"] = secret_config.mask(cfg, _HUB_SCOPE, _HUB_SECRETS)
    else:
        d["config"] = secret_config.unseal(cfg, _HUB_SCOPE)
    return d


def _hub(hub_id: int) -> dict | None:
    """With usable credentials: for the steps in this module only."""
    with events.db() as c:
        r = c.execute("SELECT * FROM soar_hub WHERE id=?", (int(hub_id),)).fetchone()
    return _hub_row(r) if r else None


def _hub_disabled(hub_id: int) -> str:
    """Why this hub may not be used, or ''."""
    with events.db() as c:
        r = c.execute("SELECT name,enabled FROM soar_hub WHERE id=?",
                      (int(hub_id),)).fetchone()
    return "hub %s dinonaktifkan" % r["name"] if r and not int(r["enabled"] or 0) else ""


def _chat_text(ctx: dict) -> str:
    lines = ["[%s] %s" % (str(ctx.get("severity") or "info").upper(),
                          ctx.get("title") or ctx.get("rule_id") or "CAKRA")]
    for name, key in (("Rule", "rule_id"), ("Entity", "entity"), ("Host", "host"),
                      ("Insiden", "incident_id"), ("Playbook", "playbook"),
                      ("Info", "enrich_summary")):
        if ctx.get(key):
            lines.append("%s: %s" % (name, _header(ctx[key])[:300]))
    return "\n".join(lines)[:3500]  # Telegram refuses more than 4096


def _telegram_chat(conf: dict) -> str:
    chat = str(conf.get("chat_id") or "").strip()
    if not chat:
        raise ValueError("hub telegram butuh config.chat_id")
    return chat


def _notify_webhook(step: dict, ctx: dict, det: dict) -> str:
    url, kind, conf = str(step.get("url") or "").strip(), "webhook", {}
    if step.get("hub_id"):
        hub = _hub(int(step["hub_id"]))
        if not hub:
            raise ValueError("hub tidak ditemukan")
        kind, conf = hub["kind"], hub.get("config") or {}
        url = str(conf.get("url") or "")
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
    if kind in ("slack", "telegram"):  # M16: both refuse fields they do not know
        text = _chat_text(ctx)
        payload = {"text": text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")}
        if kind == "telegram":
            payload = {"chat_id": _telegram_chat(conf), "text": text}
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "GarudaSOAR/1.0"})

    def send() -> str:
        with netguard.urlopen(req, timeout=8) as resp:
            return "webhook %s" % resp.status

    try:
        return mail_quarantine.retry(send, _not_received)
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
    netguard.send_udp(line.encode("utf-8")[:8000], host, port)
    return "syslog %s:%d" % (host, port)


# ── provider write-back: Graph / Gmail ────────────────────────────────────
def _not_received(exc: Exception) -> bool:
    """The server certainly did not act on the request: safe to send again,
    also when the request moves or sends something."""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code == 429
    return isinstance(exc, urllib.error.URLError) and isinstance(
        exc.reason, (ConnectionRefusedError, socket.gaierror))


def _transient(exc: Exception) -> bool:
    """Worth another try, for requests that may safely arrive twice."""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in (429, 500, 502, 503, 504)
    cause = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    return isinstance(cause, (OSError, http.client.HTTPException)) and not isinstance(
        cause, ssl.SSLError)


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


_TOKENS: dict[str, tuple[str, float]] = {}  # memory only
_TOKEN_LOCKS: dict[str, threading.Lock] = {}


def _token_key(cfg: dict) -> str:
    """One entry per set of hub credentials, so changed credentials never get
    the old token."""
    parts = [str(cfg.get(k) or "") for k in (
        "tenant_id", "tenant", "client_id", "client_secret", "refresh_token")]
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def _token(cfg: dict, name: str, url: str, form: dict) -> str:
    key = _token_key(cfg)
    with _LOCK:
        lock = _TOKEN_LOCKS.setdefault(key, threading.Lock())
    with lock:  # a burst of runs asks for one token, not one each
        token, until = _TOKENS.get(key, ("", 0.0))
        if token and time.time() < until:
            return token
        out = mail_quarantine.retry(lambda: _form_post(url, form), _transient)
        token = str(out.get("access_token") or "")
        if not token:
            raise ValueError("%s tidak mengembalikan access_token" % name)
        _TOKENS[key] = (token, time.time() + int(out.get("expires_in") or 3600) - 120)
        return token


def _drop_token(cfg: dict, token: str = "") -> None:
    """Forget the cached token; with `token` only when it is still that one."""
    key = _token_key(cfg)
    if not token or _TOKENS.get(key, ("",))[0] == token:
        _TOKENS.pop(key, None)


def _api(cfg: dict, get_token, url: str, method: str = "GET",
         body: dict | None = None, repeatable: bool = False) -> dict:
    """Provider call with a cached token. `repeatable`: a second delivery of
    this write changes nothing. Reads always are."""
    again = _transient if method == "GET" or repeatable else _not_received
    for last in (False, True):
        token = get_token(cfg)
        try:
            return mail_quarantine.retry(
                lambda: _json_call(url, token, method, body), again)
        except urllib.error.HTTPError as exc:
            if exc.code != 401 or last:  # 401: refused, so nothing happened yet
                raise
            _drop_token(cfg, token)
    return {}


def _graph_token(cfg: dict) -> str:
    tenant = str(cfg.get("tenant_id") or cfg.get("tenant") or "common")
    return _token(
        cfg, "Graph", "https://login.microsoftonline.com/%s/oauth2/v2.0/token" % tenant,
        {"client_id": cfg["client_id"], "client_secret": cfg["client_secret"],
         "scope": "https://graph.microsoft.com/.default",
         "grant_type": "client_credentials"})


def _graph(cfg: dict, *args, **kw) -> dict:
    return _api(cfg, _graph_token, *args, **kw)


def _gmail(cfg: dict, *args, **kw) -> dict:
    return _api(cfg, _gmail_token, *args, **kw)


def _mail_keys(ctx: dict) -> tuple[str, str]:
    """(message-id, subject) of the alert, cleaned. The subject only counts
    when the alert has no Message-ID."""
    msgid = mail_quarantine.clean_message_id(ctx.get("message_id"))
    subject = "" if msgid else mail_quarantine.clean_subject(ctx.get("subject"))
    if not msgid and not subject:
        raise mail_quarantine.Skip("message_id/subject tidak tersedia")
    return msgid, subject


_GRAPH_USERS = "https://graph.microsoft.com/v1.0/users/"
# folder names Graph accepts in place of an id, in every mailbox
_GRAPH_FOLDERS = {"archive", "deleteditems", "inbox", "junkemail",
                  "recoverableitemsdeletions", "sentitems"}


def _graph_own(cfg: dict) -> str:
    own = str(cfg.get("user") or cfg.get("mailbox") or "").strip()
    if not own:
        raise ValueError("hub graph butuh config.user")
    return own


def _graph_mailboxes(cfg: dict, ctx: dict) -> list[str]:
    """Mailboxes that can hold the flagged email: the one of the hub, then the
    internal recipients and sender. Without a Message-ID only the first."""
    from . import dlp
    out = [_graph_own(cfg)]
    if not str(ctx.get("message_id") or "").strip():
        return out
    internal = {out[0].lower().rpartition("@")[2], *dlp.settings()["internal_domains"]}
    for key in ("recipient", "sender", "user"):
        for addr in re.split(r"[\s,;<>\"'()]+", str(ctx.get(key) or "").lower()):
            if (_ADDRESS.fullmatch(addr) and addr.rpartition("@")[2] in internal
                    and addr not in [x.lower() for x in out]):
                out.append(addr)
    return out


def _graph_user(user: str) -> str:
    return _GRAPH_USERS + urllib.parse.quote(user, safe="")


def _graph_query(**params) -> str:
    return "?" + urllib.parse.urlencode({"$" + k: v for k, v in params.items()},
                                        quote_via=urllib.parse.quote)


def _graph_find(cfg: dict, ctx: dict, user: str, folder: str = "") -> list[dict]:
    msgid, subject = _mail_keys(ctx)
    field, value = ("internetMessageId", msgid) if msgid else ("subject", subject)
    out = _graph(cfg, _graph_user(user) + (
        "/mailFolders/" + urllib.parse.quote(folder, safe="") if folder else "")
        + "/messages" + _graph_query(
            select="id,internetMessageId,subject,from", top=mail_quarantine.MAX_MATCHES,
            filter="%s eq '%s'" % (field, value.replace("'", "''"))))
    mails = {str(m["id"]): m for m in out.get("value") or [] if m.get("id")}
    ids = mail_quarantine.pick(
        [(k, m.get("internetMessageId"), m.get("subject")) for k, m in mails.items()],
        msgid, subject)
    if not ids:
        raise mail_quarantine.Skip("pesan tidak ditemukan di Graph")
    return [mails[k] for k in ids]


def _graph_url(user: str, gid: str) -> str:
    return "%s/messages/%s" % (_graph_user(user), urllib.parse.quote(gid, safe=""))


def _graph_each(cfg: dict, ctx: dict, act) -> list[str]:
    """act(mailbox) in every mailbox that can hold the email. Returns the ones
    where it was found. One failing mailbox does not stop the others."""
    _mail_keys(ctx)  # a malformed Message-ID is reported as such
    boxes = _graph_mailboxes(cfg, ctx)
    done, failed = [], []
    for user in boxes:
        try:
            act(user)
            done.append(user)
        except mail_quarantine.Skip:
            continue
        except Exception as exc:
            if len(boxes) == 1:
                raise
            # a group or an alias of another system has no mailbox here
            if not (user != boxes[0] and isinstance(exc, urllib.error.HTTPError)
                    and exc.code == 404):
                failed.append("%s (%s)" % (user, str(exc)[:80]))
    if failed:
        raise ValueError("Graph: gagal di %s; berhasil di %s" % (
            ", ".join(failed), ", ".join(done) or "-"))
    if not done:
        raise mail_quarantine.Skip("pesan tidak ditemukan di Graph (%s)" % ", ".join(boxes))
    return done


def _graph_folder(cfg: dict, user: str, folder: str, create: bool) -> str:
    """Folder to use in this mailbox. An id is only valid in the mailbox of the
    hub; another mailbox gets the folder with the same name."""
    own = _graph_own(cfg)
    if user == own or folder.lower() in _GRAPH_FOLDERS:
        return folder
    try:
        name = _graph(cfg, "%s/mailFolders/%s?$select=displayName" % (
            _graph_user(own), urllib.parse.quote(folder, safe=""))).get("displayName")
    except urllib.error.HTTPError as exc:
        if exc.code not in (400, 404):
            raise
        name = ""
    name = str(name or folder)
    base = _graph_user(user) + "/mailFolders"

    def find() -> str:
        out = _graph(cfg, base + _graph_query(
            select="id,displayName", filter="displayName eq '%s'" % name.replace("'", "''")))
        return next((str(f["id"]) for f in out.get("value") or []
                     if f.get("displayName") == name and f.get("id")), "")

    found = find()
    if found or not create:
        return found
    try:
        return str(_graph(cfg, base, "POST", {"displayName": name}).get("id") or "")
    except urllib.error.HTTPError as exc:
        if exc.code != 409:  # 409: another run just made it
            raise
        return find()


def _graph_quarantine(ctx: dict, cfg: dict, release: bool) -> str:
    folder = str(cfg.get("quarantine_folder") or "").strip()
    if not folder:
        raise ValueError("hub graph butuh quarantine_folder untuk karantina")
    own = _graph_own(cfg)

    def move(user: str) -> None:
        if not release:
            mails = _graph_find(cfg, ctx, user)
            target = _graph_folder(cfg, user, folder, create=True)
            if not target:
                raise ValueError("folder karantina tidak bisa dibuat")
            for m in mails:
                _graph(cfg, _graph_url(user, m["id"]) + "/move", "POST",
                       {"destinationId": target})
            return
        source = _graph_folder(cfg, user, folder, create=False)
        if not source:
            raise mail_quarantine.Skip("folder karantina tidak ada")
        for m in _graph_find(cfg, ctx, user, source):
            author = str(((m.get("from") or {}).get("emailAddress") or {}).get("address") or "")
            target = str(cfg.get("inbox_folder") or "inbox") if user == own else "inbox"
            if author.lower() == user.lower():  # the copy of the sender
                target = "sentitems"
            _graph(cfg, _graph_url(user, m["id"]) + "/move", "POST", {"destinationId": target})

    return "Graph: pesan %s (%s)" % (
        "dikembalikan" if release else "dipindahkan ke folder karantina",
        ", ".join(_graph_each(cfg, ctx, move)))


def _gmail_token(cfg: dict) -> str:
    return _token(cfg, "Gmail", "https://oauth2.googleapis.com/token", {
        "client_id": cfg["client_id"], "client_secret": cfg["client_secret"],
        "refresh_token": cfg["refresh_token"], "grant_type": "refresh_token"})


def _gmail_base(cfg: dict) -> str:
    return "https://gmail.googleapis.com/gmail/v1/users/%s" % urllib.parse.quote(
        str(cfg.get("user") or "me"), safe="")


def _gmail_label(cfg: dict, name: str) -> str:
    base = _gmail_base(cfg)
    out = _gmail(cfg, base + "/labels")
    for lab in out.get("labels") or []:
        if str(lab.get("name") or "").lower() == name.lower():
            return str(lab.get("id") or "")
    made = _gmail(cfg, base + "/labels", "POST", {
        "name": name, "labelListVisibility": "labelShow",
        "messageListVisibility": "show"})
    return str(made.get("id") or "")


def _gmail_find(cfg: dict, ctx: dict, label: str = "") -> list[str]:
    msgid, subject = _mail_keys(ctx)
    if msgid:
        q = "rfc822msgid:%s" % msgid[1:-1]
    else:  # words only: quotes, brackets and colons are search operators
        q = 'subject:"%s"' % " ".join(re.findall(r"\w+", subject))
    base = _gmail_base(cfg)
    out = _gmail(cfg, base + "/messages?" + urllib.parse.urlencode(
        {"q": q, "maxResults": mail_quarantine.MAX_MATCHES}))
    if not msgid and out.get("nextPageToken"):
        raise mail_quarantine.Skip("terlalu banyak email yang mirip, butuh message_id")
    found = []
    for m in out.get("messages") or []:
        meta = _gmail(
            cfg, base + "/messages/%s?format=metadata&metadataHeaders=Message-ID"
            "&metadataHeaders=Subject" % urllib.parse.quote(str(m.get("id") or ""), safe=""))
        head = {str(h.get("name") or "").lower(): h.get("value")
                for h in (meta.get("payload") or {}).get("headers") or []}
        if label and label not in (meta.get("labelIds") or []):
            continue
        found.append((str(m.get("id") or ""), head.get("message-id"), head.get("subject")))
    ids = mail_quarantine.pick(found, msgid, subject)
    if not ids:
        raise mail_quarantine.Skip("pesan tidak ditemukan di Gmail")
    return ids


def _gmail_modify(cfg: dict, ids: list[str], body: dict) -> None:
    for gid in ids:  # setting a label twice changes nothing
        _gmail(cfg, _gmail_base(cfg) + "/messages/%s/modify" %
               urllib.parse.quote(gid, safe=""), "POST", body, repeatable=True)


def _gmail_quarantine(ctx: dict, cfg: dict, release: bool) -> str:
    qname = str(cfg.get("quarantine_label") or "CAKRA-Quarantine")
    if release:
        qid = _gmail_label(cfg, qname)
        ids = _gmail_find(cfg, ctx, qid)
        _gmail_modify(cfg, ids, {"addLabelIds": ["INBOX"], "removeLabelIds": [qid]})
        return "Gmail: pesan dikembalikan ke INBOX"
    ids = _gmail_find(cfg, ctx)
    qid = _gmail_label(cfg, qname)
    _gmail_modify(cfg, ids, {"addLabelIds": [qid], "removeLabelIds": ["INBOX"]})
    return "Gmail: pesan diberi label %s dan keluar dari INBOX" % qname


def _provider_label(step: dict, ctx: dict, label: str) -> str:
    try:
        hub = next(iter(_hubs(step, ("graph", "gmail"))), None)
        if not hub:
            return ""
        hub = _hub_row(hub)
        cfg = hub.get("config") or {}
        if hub.get("kind") == "graph":
            def mark(user: str) -> None:
                for m in _graph_find(cfg, ctx, user):
                    _graph(cfg, _graph_url(user, m["id"]), "PATCH", {"categories": [label]},
                           repeatable=True)
            _graph_each(cfg, ctx, mark)
            return "Graph label %s" % label[:60]
        ids = _gmail_find(cfg, ctx)
        _gmail_modify(cfg, ids, {"addLabelIds": [_gmail_label(cfg, label[:60])]})
        return "Gmail label %s" % label[:60]
    except mail_quarantine.Skip as skip:
        return "dilewati: %s" % skip


# ── aksi DLP: karantina email / notifikasi / label ────────────────────────
def _hubs(step: dict, kinds: tuple) -> list:
    """Rows of the enabled hubs for this step, in the order of `kinds`, the default
    hub first and then the newest. Raises Skip when the only candidates are disabled."""
    ref = step.get("connector") or step.get("hub") or step.get("hub_id")
    with events.db() as c:
        rows = c.execute("SELECT * FROM soar_hub WHERE kind IN (%s) ORDER BY is_default DESC, "
                         "id DESC LIMIT 100" % ",".join("?" * len(kinds)), kinds).fetchall()
    if ref not in (None, ""):
        rows = [h for h in rows if str(ref) in (str(h["id"]), str(h["name"]))]
    usable = [h for h in rows if int(h["enabled"] or 0)]
    if rows and not usable:
        raise mail_quarantine.Skip("hub %s dinonaktifkan" % ", ".join(
            str(h["name"]) for h in rows[:5]))
    usable.sort(key=lambda h: kinds.index(h["kind"]))
    return usable[:1] if ref not in (None, "") else usable


def set_default_hub(hub_id: int, actor: str = "operator") -> dict:
    """The hub of its kind that is used when a step names none (M24)."""
    with events.db(write=True) as c:
        r = c.execute("SELECT kind,enabled FROM soar_hub WHERE id=?", (int(hub_id),)).fetchone()
        if not r:
            raise ValueError("hub tidak ditemukan")
        if not r["enabled"]:
            raise ValueError("hub dinonaktifkan")
        c.execute("UPDATE soar_hub SET is_default=(id=?) WHERE kind=?", (int(hub_id), r["kind"]))
    events.audit(actor, "SOAR_HUB_DEFAULT", "#%d %s" % (int(hub_id), r["kind"]))
    return {"ok": True}


def hub_warnings() -> list[str]:
    """Kinds where the choice between several hubs was never made."""
    with events.db() as c:
        rows = c.execute(
            "SELECT kind, COUNT(*) AS n FROM soar_hub WHERE enabled=1 AND kind IN "
            "('smtp','graph','gmail') GROUP BY kind HAVING n>1 AND MAX(is_default)=0").fetchall()
    return ["%d hub %s aktif tanpa hub utama; yang terbaru dipakai" % (r["n"], r["kind"])
            for r in rows]


def _hub_for(step: dict, kind: str) -> dict | None:
    hubs = _hubs(step, (kind,))
    return _hub_row(hubs[0]) if hubs else None


def _imap_quarantine(step: dict, ctx: dict, cfg: dict, release: bool) -> str:
    msgid, subject = _mail_keys(ctx)
    mailbox = str(step.get("mailbox") or cfg.get("mailbox") or "INBOX")
    quarantine = str(step.get("quarantine") or cfg.get("quarantine") or "Quarantine")
    source, target = (quarantine, mailbox) if release else (mailbox, quarantine)
    n, note = mail_quarantine.move_email(cfg, source, target, msgid, subject,
                                         create=not release)
    return "email %s ke %s%s%s" % ("dikembalikan" if release else "dipindahkan", target,
                                   " (%d salinan)" % n if n > 1 else "", note)


def _quarantine_email(step: dict, ctx: dict, release: bool = False) -> str:
    """Every enabled mail hub is searched: one IMAP or Gmail hub is one mailbox."""
    from . import dlp

    def record(status: str, detail: str) -> str:
        dlp.record_action("release_email" if release else "quarantine_email",
                          ctx.get("entity") or "", str(ctx.get("message_id") or "").strip(),
                          status, detail, tenant=ctx.get("tenant") or "default")
        return detail

    if not str(ctx.get("message_id") or "").strip():
        # another email can have the same subject, and the flagged one may never
        # have been delivered
        if str(ctx.get("subject") or "").strip():
            return record("skipped", "dilewati: tanpa message_id, email tidak bisa dipastikan")
        return "dilewati: message_id tidak tersedia"
    reason = "hub imap/graph/gmail belum dikonfigurasi"
    try:
        hubs = _hubs(step, ("imap", "graph", "gmail"))
    except mail_quarantine.Skip as skip:
        hubs, reason = [], str(skip)
    if not hubs:
        if dlp.mode() == "prevent":
            raise ValueError("mode prevent: karantina wajib, %s" % reason)
        return "dilewati: %s" % reason

    done, skipped, errors = [], [], []
    for row in hubs:
        try:
            cfg = _hub_row(row)["config"]
            if (len(hubs) > 1 and row["kind"] == "graph"
                    and not str(cfg.get("quarantine_folder") or "").strip()):
                # a hub that is only there for labels
                raise mail_quarantine.Skip("hub %s tanpa quarantine_folder" % row["name"])
            if row["kind"] == "imap":
                done.append(_imap_quarantine(step, ctx, cfg, release))
            elif row["kind"] == "graph":
                done.append(_graph_quarantine(ctx, cfg, release))
            else:
                done.append(_gmail_quarantine(ctx, cfg, release))
        except mail_quarantine.Skip as skip:
            skipped.append(str(skip))
        except Exception as exc:
            if len(hubs) == 1:
                record("error", "%s: %s" % (type(exc).__name__, str(exc)[:240]))
                raise
            errors.append("hub %s gagal: %s" % (row["name"], str(exc)[:200]))
    if errors:
        raise ValueError(record("error", "; ".join(errors + done)))
    if done:
        return record("ok", "; ".join(done))
    return record("skipped", "dilewati: %s" % "; ".join(dict.fromkeys(skipped)))


def _smtp_open(cfg: dict):
    import smtplib
    host = str(cfg.get("host") or "").strip()
    if not host:
        raise ValueError("config.host smtp kosong")
    port = int(cfg.get("port") or 587)
    # 465 is TLS from the first byte; another port needs "ssl": true, "tls": false
    implicit = port == 465 or (bool(cfg.get("ssl")) and not cfg.get("tls", True))
    if implicit:
        smtp = smtplib.SMTP_SSL(host, port, timeout=10,
                                context=mail_quarantine.tls_context(cfg))
    else:
        smtp = smtplib.SMTP(host, port, timeout=10)
    try:
        if implicit:
            pass
        elif bool(cfg.get("tls", True)):
            smtp.starttls(context=mail_quarantine.tls_context(cfg))
        elif cfg.get("user") and not cfg.get("allow_plaintext"):
            raise ValueError("SMTP tanpa TLS; password tidak dikirim")
        if cfg.get("user"):
            smtp.login(str(cfg["user"]), str(cfg.get("password") or ""))
    except Exception:
        smtp.close()
        raise
    return smtp


_ADDRESS = re.compile(r"[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")


def _notify_targets(step: dict, ctx: dict) -> list[str]:
    """Addresses written in the playbook are used as they are. An address from
    the event can be anybody's, so it must be inside internal_domains, and only
    one is used."""
    from . import dlp
    raw = str(step.get("to") or "{recipient}")
    to = _fmt(raw, ctx).strip()
    fixed = "{" not in raw
    if not to:
        to = str(ctx.get("user") or "")
    found = [a for a in re.split(r"[\s,;<>\"'()]+", to) if _ADDRESS.fullmatch(a)]
    if not found:
        raise mail_quarantine.Skip("alamat tujuan tidak valid")
    if fixed:
        return found[:20]
    internal = dlp.settings()["internal_domains"]
    if not internal:
        raise mail_quarantine.Skip("internal_domains belum diatur")
    found = [a for a in found if a.rsplit("@", 1)[1].lower() in internal]
    if not found:
        raise mail_quarantine.Skip("alamat tujuan di luar domain internal")
    return found[:1]


def _notify_slot(hub_id: int) -> bool:
    now = time.monotonic()
    with _LOCK:
        sent = _NOTIFIED.setdefault(hub_id, deque())
        while sent and sent[0] < now - 60:
            sent.popleft()
        if len(sent) >= _NOTIFY_PER_MIN:
            return False
        sent.append(now)
        return True


def _header(value) -> str:
    """One line: a value with a line break would make the whole mail fail (M12)."""
    return " ".join("".join(ch if ch.isprintable() else " " for ch in str(value)).split())


def _notify_email(step: dict, ctx: dict) -> str:
    from . import dlp
    try:
        hub = _hub_for(step, "smtp")
    except mail_quarantine.Skip as skip:
        return "dilewati: %s" % skip
    if not hub:
        return "dilewati: hub smtp belum dikonfigurasi"
    cfg = hub.get("config") or {}

    def record(status: str, detail: str) -> str:
        dlp.record_action("notify_email", ctx.get("entity") or "", "", status, detail,
                          tenant=ctx.get("tenant") or "default")
        return detail

    try:
        to = _notify_targets(step, ctx)
        if not _notify_slot(int(hub["id"])):
            raise mail_quarantine.Skip("batas %d notifikasi per menit" % _NOTIFY_PER_MIN)
    except mail_quarantine.Skip as skip:
        return record("skipped", "dilewati: %s" % skip)
    msg = EmailMessage()
    msg["Subject"] = _header(_fmt(step.get("subject") or
                                  "[CAKRA] Peringatan DLP: {rule_id}", ctx))[:500]
    msg["From"] = _header(cfg.get("from") or cfg.get("user") or "cakra@localhost")
    msg["To"] = ", ".join(to)
    msg.set_content(_fmt(step.get("body") or
                         "Deteksi {rule_id} pada {entity}. Severity: {severity}.", ctx))
    try:
        smtp = mail_quarantine.retry(lambda: _smtp_open(cfg), _smtp_transient)
        try:
            smtp.send_message(msg)  # never repeated: it may have been delivered
        finally:
            try:
                smtp.quit()
            except Exception:  # the mail is already accepted or refused
                smtp.close()
    except Exception as exc:
        record("error", "%s: %s" % (type(exc).__name__, str(exc)[:240]))
        raise
    record("ok", "notifikasi ke %s" % msg["To"])
    return "email terkirim ke %s" % msg["To"]


def _smtp_transient(exc: Exception) -> bool:
    import smtplib
    if isinstance(exc, smtplib.SMTPConnectError):
        return 400 <= exc.smtp_code < 500
    if isinstance(exc, smtplib.SMTPException):  # a refused login is final
        return isinstance(exc, smtplib.SMTPServerDisconnected)
    return _transient(exc)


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


def get_run(run_id: int, tenant: str | None = None) -> dict | None:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        r = c.execute("SELECT * FROM soar_runs WHERE id=?%s" % w,
                      [int(run_id), *args]).fetchone()
        if not r:
            return None
        out = dict(r)
        try:
            out["detail"] = json.loads(out.pop("detail_json", "[]") or "[]")
        except ValueError:
            out["detail"] = []
        return out


def list_runs(limit: int = 100, tenant: str | None = None,
              playbook_ids: list[int] | None = None) -> list[dict]:
    w, args = tenancy.tenant_where("r.tenant_id", tenant)
    if playbook_ids is not None:
        w += " AND r.playbook_id IN (%s)" % ",".join(str(int(i)) for i in playbook_ids)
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
def _check_hub_target(kind: str, config: dict) -> None:
    """M15: webhook and syslog hubs may not point into our own network."""
    try:
        if kind in ("webhook", "slack", "telegram"):
            url = urllib.parse.urlsplit(str(config["url"]).strip())
            host, port = url.hostname, url.port or (443 if url.scheme == "https" else 80)
        elif kind == "syslog":
            host, port = str(config["host"]).strip(), int(config.get("port") or 514)
        else:
            return
        if not host or not 0 < port < 65536:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError("alamat hub tidak valid")
    netguard.check_target(host, port)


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
    if kind == "telegram":
        _telegram_chat(config)
    if kind == "syslog" and not str(config.get("host") or "").strip():
        raise ValueError("config.host wajib")
    _check_hub_target(kind, config)
    if kind in ("imap", "smtp"):
        if not str(config.get("host") or "").strip():
            raise ValueError("config.host wajib")
        if not str(config.get("user") or "").strip():
            raise ValueError("config.user wajib")
        mail_quarantine.tls_context(config)  # reject a broken ca_pem now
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
             secret_config.dumps(secret_config.seal(config, _HUB_SCOPE, _HUB_SECRETS)),
             1 if enabled else 0))
        hid = int(cur.lastrowid)
    events.audit(actor, "SOAR_HUB_CREATE", "#%d %s %s" % (hid, name, kind))
    return {"ok": True, "id": hid}


def list_hubs() -> list[dict]:
    """For the dashboard: secrets are masked."""
    with events.db() as c:
        rows = c.execute("SELECT * FROM soar_hub ORDER BY id DESC LIMIT 100").fetchall()
    return [_hub_row(r, mask=True) for r in rows]


def delete_hub(hub_id: int, actor: str = "operator") -> dict:
    try:
        _drop_token((_hub(hub_id) or {}).get("config") or {})
    except ValueError:  # unreadable credentials never got a token
        pass
    with _LOCK:
        _NOTIFIED.pop(int(hub_id), None)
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
            cli = mail_quarantine.open_imap(cfg)
            try:
                mail_quarantine.select(cli, str(cfg.get("mailbox") or "INBOX"),
                                       readonly=True)
                detail = "imap login + select OK"
            finally:
                mail_quarantine.close(cli)
        elif hub["kind"] == "graph":
            cfg = hub.get("config") or {}
            _graph(cfg, "https://graph.microsoft.com/v1.0/users/%s/messages?$top=1" %
                   urllib.parse.quote(str(cfg.get("user") or "")))
            detail = "graph mail read OK"
        elif hub["kind"] == "gmail":
            cfg = hub.get("config") or {}
            _gmail(cfg, "https://gmail.googleapis.com/gmail/v1/users/me/profile")
            detail = "gmail profile OK"
        elif hub["kind"] == "smtp":
            with _smtp_open(hub.get("config") or {}):
                detail = "smtp login OK"
    except Exception as e:
        status = "error"
        # M15: the raw error would tell which internal hosts and ports answer
        detail = str(e) if type(e) is ValueError or isinstance(e, netguard.Blocked) else (
            "Hub gagal dihubungi, lihat log server")
        obs.log(_log, "soar_hub_test_failed", level="warning", hub_id=int(hub_id),
                kind=hub["kind"], error="%s: %s" % (type(e).__name__, str(e)[:300]))
    with events.db() as c:
        c.execute("UPDATE soar_hub SET last_test=?, last_status=? WHERE id=?",
                  (time.time(), status, int(hub_id)))
    return {"ok": status == "ok", "status": status, "detail": detail}


# ── indexer & builder ─────────────────────────────────────────────────────
def indexer_search(q: str = "", kind: str = "all", limit: int = 100,
                   tenant: str | None = None) -> dict:
    q = str(q or "").strip()[:200]
    limit = max(1, min(int(limit or 100), 500))
    out = {"events": [], "detections": [], "runs": []}
    if kind in ("all", "events"):
        out["events"] = siem.search_events(q=q, limit=limit, tenant=tenant)
    if kind in ("all", "detections"):
        out["detections"] = siem.list_detections(limit=limit, tenant=tenant)
        if q:
            ql = q.lower()
            out["detections"] = [d for d in out["detections"]
                                 if ql in json.dumps(d, ensure_ascii=False).lower()]
    if kind in ("all", "runs"):
        out["runs"] = list_runs(limit=limit, tenant=tenant)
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
             {"kind": "notify_email", "to": "{sender}", "requires": "quarantine_email",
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
                [],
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


def _mark_seeded(name: str) -> None:
    with events.db() as c:
        c.execute("INSERT OR IGNORE INTO soar_seeded(name,ts) VALUES(?,?)", (name, time.time()))


def _ensure_playbook_specs(specs, actor: str = "system") -> int:
    """Create each built-in playbook once (P18). One that an operator deleted, or
    whose trigger was removed, stays that way."""
    created = 0
    with events.db() as c:
        done = {r["name"] for r in c.execute("SELECT name FROM soar_seeded")}
        existing = {r["name"]: r["id"] for r in c.execute("SELECT id,name FROM soar_playbooks")}
    for name, desc, triggers, steps in specs:
        if name in done:
            continue
        pid = existing.get(name)
        if not pid:
            pid = create_playbook(name, desc, steps, actor=actor, enabled=True)["id"]
            created += 1
        if not list_triggers(pid):  # also after a crash between the two
            for rid, cat, sev in triggers:
                create_trigger(pid, rule_id=rid, category=cat,
                               min_severity=sev, name=rid or cat, actor=actor)
        _mark_seeded(name)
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


_LLM_MAX = 200_000
_LLM_REST = {"until": 0.0}
_NO_TRIGGER = "Belum ada trigger: playbook tidak akan jalan sendiri"


def generate_playbook(prompt: str) -> dict:
    prompt = str(prompt or "").strip()
    if not prompt:
        raise ValueError("prompt kosong")
    name, desc, triggers, steps = _pick_template(prompt)
    source = "heuristic"
    llm = os.environ.get("GARUDA_LLM_URL", "").strip()
    if llm and time.monotonic() >= _LLM_REST["until"]:
        try:
            body = json.dumps({"prompt": prompt,
                               "schema": {"name": "str", "description": "str",
                                          "triggers": [{"rule_id": "str",
                                                        "min_severity": "str"}],
                                          "steps": [{"kind": "str"}]}}).encode()
            req = urllib.request.Request(llm, data=body, method="POST",
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                raw = resp.read(_LLM_MAX + 1)
            if len(raw) > _LLM_MAX:
                raise ValueError("jawaban terlalu besar")
            obj = json.loads(raw.decode() or "{}")
            if isinstance(obj, dict) and obj.get("steps"):
                made = _norm_steps(obj["steps"])
                first = next((t for t in obj.get("triggers") or []
                              if isinstance(t, dict) and (t.get("rule_id") or t.get("category"))), None)
                triggers = [(str(first.get("rule_id") or ""), str(first.get("category") or ""),
                             str(first.get("min_severity") or "medium"))] if first else []
                name = str(obj.get("name") or name)[:128]
                desc = str(obj.get("description") or desc)[:1000]
                steps, source = made, "llm"
        except Exception as exc:  # P21: leave a broken service alone for a while
            _LLM_REST["until"] = time.monotonic() + gateway.COOLDOWN
            obs.log(_log, "soar_llm_failed", level="warning", error=str(exc)[:200])
            source = "heuristic-fallback"
    return {
        "name": name[:128],
        "description": desc[:1000],
        # somebody has to read what a language model wrote before it may run
        "enabled": source != "llm",
        "triggers": [{"rule_id": r, "category": c, "min_severity": s,
                      "name": r or c} for r, c, s in triggers],
        "steps": steps,
        "source": source,
        "prompt": prompt[:500],
        "warnings": ([] if triggers else [_NO_TRIGGER]) + (
            ["Dibuat LLM: nonaktif sampai diperiksa"] if source == "llm" else []),
    }


def create_from_generated(gen: dict, actor: str = "operator") -> dict:
    pb = create_playbook(gen.get("name") or "Playbook", gen.get("description") or "",
                         gen.get("steps") or [], actor=actor,
                         enabled=bool(gen.get("enabled", True)))
    warnings = [w for w in gen.get("warnings") or [] if w != _NO_TRIGGER]
    for trig in gen.get("triggers") or []:
        try:
            create_trigger(pb["id"], rule_id=trig.get("rule_id", ""),
                           category=trig.get("category", ""),
                           min_severity=trig.get("min_severity", "medium"),
                           name=trig.get("name", ""), actor=actor)
        except ValueError as exc:
            warnings.append("Trigger tidak dibuat: %s" % exc)
    if not list_triggers(pb["id"]):
        warnings.append(_NO_TRIGGER)
    return {**pb, "warnings": warnings}


def stats(tenant: str | None = None) -> dict:
    """Playbooks and triggers are shared; runs belong to a tenant."""
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        def count(sql: str, *values) -> int:
            return int(c.execute(sql, values).fetchone()[0] or 0)
        out = {
            "playbooks": count("SELECT COUNT(*) FROM soar_playbooks"),
            "enabled": count("SELECT COUNT(*) FROM soar_playbooks WHERE enabled=1"),
            "triggers": count("SELECT COUNT(*) FROM soar_triggers WHERE enabled=1"),
            "runs": count("SELECT COUNT(*) FROM soar_runs WHERE 1=1" + w, *args),
            "errors": count("SELECT COUNT(*) FROM soar_runs WHERE status IN "
                            "('error','partial','interrupted','dropped')" + w, *args),
            "dropped": count("SELECT COUNT(*) FROM soar_runs WHERE status='dropped'" + w, *args),
        }
    with _LOCK:
        pending = dict(_PENDING)
    return {**out, "workers": _WORKERS, "io_workers": _IO_WORKERS,
            "pending": pending["main"], "io_pending": pending["io"],
            "queue_max": _QUEUE_MAX}


def state(tenant: str | None = None) -> dict:
    return {
        "stats": stats(tenant),
        "playbooks": list_playbooks(),
        "triggers": list_triggers(),
        "runs": list_runs(120, tenant),
        "hubs": list_hubs(),
        "warnings": hub_warnings(),
    }
