"""Kesehatan sumber telemetri.

Sumber aktif yang tidak mengirim event >15 menit dianggap silent dan menjadi
detection SOURCE-SILENT-001 (sekali per jam per sumber). Sumber nonaktif tidak
diperingatkan karena memang sengaja dimatikan.
"""
from __future__ import annotations

import time

from . import detect, events, siem

SILENT_SEC = 900


def state(now: float | None = None) -> dict:
    now = time.time() if now is None else float(now)
    out = []
    with events.db() as c:
        rows = c.execute("SELECT * FROM siem_sources ORDER BY id DESC LIMIT 200").fetchall()
    for r in rows:
        d = siem.public_source(r)
        last = float(d.get("last_event") or d.get("ts") or 0)
        age = max(0.0, now - last) if last else None
        enabled = bool(d.get("enabled"))
        if not enabled:
            status = "disabled"
        elif age is None or age > SILENT_SEC:
            status = "silent"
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
    created = []
    for src in state(now)["sources"]:
        if src["status"] != "silent":
            continue
        # Sumber yang hanya pernah mengirim 1-4 event adalah feed uji/sekali pakai,
        # bukan feed produksi yang mati; jangan banjiri alert untuk itu.
        if int(src.get("event_count") or 0) < 5:
            continue
        det = detect._det(
            "SOURCE-SILENT-001", src["name"],
            {"source": src["name"], "kind": src.get("kind"),
             "last_event": src.get("last_event"), "age_sec": src.get("age_sec"),
             "event_count": src.get("event_count")},
            ts=now, severity="medium", confidence=0.95)
        stored = siem.store_detection(det, source="telemetry-health")
        if stored:
            created.append(stored)
    if created:
        events.audit(actor, "SOURCE_HEALTH_ALERT", "%d sumber diam" % len(created))
    return created
