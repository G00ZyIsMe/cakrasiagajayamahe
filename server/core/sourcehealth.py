"""Kesehatan sumber telemetri.

Sumber aktif yang tidak mengirim event >15 menit dianggap silent dan menjadi
detection SOURCE-SILENT-001: satu alert per masa diam, ditutup otomatis saat sumber
mengirim lagi (L27). Sumber nonaktif tidak diperingatkan karena memang sengaja
dimatikan. Sumber tanpa token ditulis panel sendiri (login panel, DLP, DSPM) dan
hanya berisi event saat ada kejadian, jadi diam di sana berarti idle.
"""
from __future__ import annotations

import time

from . import detect, events, siem

SILENT_SEC = 900
RULE = "SOURCE-SILENT-001"


def state(now: float | None = None, limit: int = 200) -> dict:
    now = time.time() if now is None else float(now)
    out = []
    with events.db() as c:
        rows = c.execute("SELECT * FROM siem_sources ORDER BY id DESC LIMIT ?",
                         (int(limit),)).fetchall()
    for r in rows:
        d = siem.public_source(r)
        last = float(d.get("last_event") or d.get("ts") or 0)
        age = max(0.0, now - last) if last else None
        enabled = bool(d.get("enabled"))
        if not enabled:
            status = "disabled"
        elif age is None or age > SILENT_SEC:
            status = "silent" if d.get("has_token") else "idle"
        elif age > 300:
            status = "idle"
        else:
            status = "active"
        d.update({"age_sec": round(age, 1) if age is not None else None,
                  "status": status, "enabled": enabled})
        out.append(d)
    counts = {k: sum(1 for x in out if x["status"] == k)
              for k in ("active", "idle", "silent", "disabled")}
    return {"sources": out, "counts": counts, "silent_sec": SILENT_SEC}


def check(actor: str = "scheduler") -> list[dict]:
    now = time.time()
    created, recovered = [], 0
    for src in state(now, limit=-1)["sources"]:
        if src["status"] in ("active", "idle"):
            recovered += _close_alerts(src)
            continue
        if src["status"] != "silent":
            continue
        # Sumber yang hanya pernah mengirim 1-4 event adalah feed uji/sekali pakai,
        # bukan feed produksi yang mati; jangan banjiri alert untuk itu.
        if int(src.get("event_count") or 0) < 5:
            continue
        if _reported(src):
            continue
        det = detect._det(
            RULE, src["name"],
            {"source": src["name"], "kind": src.get("kind"),
             "last_event": src.get("last_event"), "age_sec": src.get("age_sec"),
             "event_count": src.get("event_count")},
            ts=now, severity="medium", confidence=0.95)
        stored = siem.store_detection(det, source="telemetry-health",
                                      tenant=str(src.get("tenant_id") or "default"))
        if stored:
            created.append(stored)
    if created:
        events.audit(actor, "SOURCE_HEALTH_ALERT", "%d sumber diam" % len(created))
    if recovered:
        events.audit(actor, "SOURCE_HEALTH_RECOVERED", "%d alert ditutup" % recovered)
    return created


def _reported(src: dict) -> bool:
    """Is there already an alert for this silence, i.e. one newer than the last event?"""
    with events.db() as c:
        return c.execute(
            "SELECT 1 FROM siem_detections WHERE rule_id=? AND entity=? AND ts>? LIMIT 1",
            (RULE, src["name"], float(src.get("last_event") or 0))).fetchone() is not None


def _close_alerts(src: dict) -> int:
    """The source sends again: close its open alerts, except those in an incident."""
    last = float(src.get("last_event") or 0)
    where = ("rule_id=? AND entity=? AND ts<=? AND status='open' "
             "AND (incident_id IS NULL OR incident_id=0)")
    args = (RULE, src["name"], last)
    with events.db() as c:
        if not c.execute("SELECT 1 FROM siem_detections WHERE %s LIMIT 1" % where,
                         args).fetchone():
            return 0
    with events.db() as c:
        n = c.execute("UPDATE siem_detections SET status='closed' WHERE %s" % where,
                      args).rowcount
    siem._invalidate_stats()
    return n
