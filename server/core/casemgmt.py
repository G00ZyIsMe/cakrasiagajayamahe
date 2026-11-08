"""Case management: observables terstruktur, timeline, dan evidence locker.

Evidence disimpan sebagai BLOB base64 di SQLite demo (maks 2 MB) dengan SHA-256
saat masuk; unduhan mengembalikan byte asli. Untuk produksi, ganti ke object
storage — kontrak API tetap sama.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import time

from . import events

_OBS_TYPES = {"ip", "domain", "hash", "url", "user", "file", "email", "process", "other"}
_MAX_EVIDENCE = 2 * 1024 * 1024


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS case_observables(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, incident_id INTEGER,
              otype TEXT, value TEXT, note TEXT, actor TEXT);
            CREATE INDEX IF NOT EXISTS idx_case_obs ON case_observables(incident_id, id);
            CREATE TABLE IF NOT EXISTS case_evidence(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, incident_id INTEGER,
              name TEXT, sha256 TEXT, size INTEGER, content_b64 TEXT,
              note TEXT, actor TEXT);
            CREATE INDEX IF NOT EXISTS idx_case_ev ON case_evidence(incident_id, id);
            """
        )


def _incident_exists(incident_id: int) -> bool:
    with events.db() as c:
        return bool(c.execute("SELECT 1 FROM siem_incidents WHERE id=?",
                              (int(incident_id),)).fetchone())


def add_observable(incident_id: int, otype: str, value: str, note: str = "",
                   actor: str = "operator") -> dict:
    if not _incident_exists(incident_id):
        raise ValueError("insiden tidak ditemukan")
    otype = str(otype or "").strip().lower()
    if otype not in _OBS_TYPES:
        raise ValueError("tipe observable tidak valid")
    value = str(value or "").strip()
    if not value or len(value) > 512:
        raise ValueError("nilai observable kosong/terlalu panjang")
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO case_observables(ts,incident_id,otype,value,note,actor) "
            "VALUES(?,?,?,?,?,?)",
            (time.time(), int(incident_id), otype, value, str(note or "")[:300], actor))
        oid = int(cur.lastrowid)
    events.audit(actor, "CASE_OBSERVABLE", "#%d %s=%s" % (int(incident_id), otype, value[:80]))
    return {"ok": True, "id": oid}


def list_observables(incident_id: int) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM case_observables WHERE incident_id=? ORDER BY id ASC",
            (int(incident_id),)).fetchall()]


def delete_observable(obs_id: int, actor: str = "operator") -> dict:
    with events.db() as c:
        c.execute("DELETE FROM case_observables WHERE id=?", (int(obs_id),))
    events.audit(actor, "CASE_OBSERVABLE_DEL", "#%d" % int(obs_id))
    return {"ok": True}


def _decode_payload(content_b64: str = "", content: str = "") -> bytes:
    if content_b64:
        try:
            raw = base64.b64decode(str(content_b64), validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("content_b64 bukan base64 valid")
    else:
        raw = str(content or "").encode("utf-8", "replace")
    if len(raw) > _MAX_EVIDENCE:
        raise ValueError("evidence melebihi 2 MB")
    return raw


def add_evidence(incident_id: int, name: str, content_b64: str = "",
                 content: str = "", note: str = "",
                 actor: str = "operator") -> dict:
    if not _incident_exists(incident_id):
        raise ValueError("insiden tidak ditemukan")
    raw = _decode_payload(content_b64, content)
    if not raw:
        raise ValueError("evidence kosong")
    digest = hashlib.sha256(raw).hexdigest()
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO case_evidence(ts,incident_id,name,sha256,size,content_b64,note,actor) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (time.time(), int(incident_id), str(name or "evidence")[:160], digest,
             len(raw), base64.b64encode(raw).decode("ascii"), str(note or "")[:300], actor))
        eid = int(cur.lastrowid)
    events.audit(actor, "CASE_EVIDENCE", "#%d %s sha256=%s size=%d" % (
        int(incident_id), str(name)[:80], digest[:16], len(raw)))
    return {"ok": True, "id": eid, "sha256": digest, "size": len(raw)}


def list_evidence(incident_id: int) -> list[dict]:
    with events.db() as c:
        rows = c.execute(
            "SELECT id,ts,incident_id,name,sha256,size,note,actor FROM case_evidence "
            "WHERE incident_id=? ORDER BY id ASC", (int(incident_id),)).fetchall()
        return [dict(r) for r in rows]


def get_evidence(evidence_id: int) -> dict | None:
    with events.db() as c:
        r = c.execute("SELECT * FROM case_evidence WHERE id=?", (int(evidence_id),)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["bytes"] = base64.b64decode(d.pop("content_b64") or "")
        return d


def timeline(incident_id: int) -> list[dict]:
    """Gabungan catatan, observable, evidence, dan detection terkait."""
    items: list[dict] = []
    with events.db() as c:
        inc = c.execute("SELECT * FROM siem_incidents WHERE id=?", (int(incident_id),)).fetchone()
        if not inc:
            raise ValueError("insiden tidak ditemukan")
        items.append({"ts": float(inc["ts"] or 0), "kind": "incident",
                      "label": "Insiden dibuka", "detail": inc["title"],
                      "actor": inc["assignee"] or "system"})
        for r in c.execute("SELECT * FROM siem_incident_notes WHERE incident_id=?",
                           (int(incident_id),)).fetchall():
            items.append({"ts": float(r["ts"] or 0), "kind": "note",
                          "label": r["kind"] or "note", "detail": r["note"],
                          "actor": r["actor"] or ""})
        for r in c.execute("SELECT * FROM case_observables WHERE incident_id=?",
                           (int(incident_id),)).fetchall():
            items.append({"ts": float(r["ts"] or 0), "kind": "observable",
                          "label": "%s: %s" % (r["otype"], r["value"]),
                          "detail": r["note"] or "", "actor": r["actor"] or ""})
        for r in c.execute("SELECT * FROM case_evidence WHERE incident_id=?",
                           (int(incident_id),)).fetchall():
            items.append({"ts": float(r["ts"] or 0), "kind": "evidence",
                          "label": r["name"],
                          "detail": "sha256=%s size=%s" % (r["sha256"], r["size"]),
                          "actor": r["actor"] or ""})
        for r in c.execute("SELECT * FROM siem_detections WHERE incident_id=?",
                           (int(incident_id),)).fetchall():
            items.append({"ts": float(r["ts"] or 0), "kind": "detection",
                          "label": r["rule_id"], "detail": r["title"],
                          "actor": r["source"] or ""})
    items.sort(key=lambda x: x["ts"])
    return items


def state(incident_id: int) -> dict:
    return {"ok": True,
            "observables": list_observables(incident_id),
            "evidence": list_evidence(incident_id),
            "timeline": timeline(incident_id)}
