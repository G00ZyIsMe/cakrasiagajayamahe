"""UEBA ringan: baseline jam login, IP, dan frekuensi per user.

Skor hanya dibuat bila baseline cukup (>=20 event auth). User baru tidak
diskoring agar tidak menghasilkan false positive saat data historis tipis.
"""
from __future__ import annotations

import json
import time

from . import detect, events, siem

_MIN_BASELINE = 20
_WINDOW = 30 * 86400
_RECENT = 86400


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS ueba_scores(
              user TEXT PRIMARY KEY, score REAL, reasons TEXT, baseline_json TEXT,
              samples INTEGER, updated REAL);
            """
        )


def _hour(ts: float) -> int:
    try:
        return time.localtime(float(ts)).tm_hour
    except (TypeError, ValueError, OSError):
        return 0


def recompute(actor: str = "scheduler") -> dict:
    now = time.time()
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT ts,user,src_ip,action,host FROM siem_events "
            "WHERE type='auth' AND ts>=? ORDER BY ts ASC LIMIT 50000",
            (now - _WINDOW,)).fetchall()]
    base: dict[str, dict] = {}
    for ev in rows:
        user = str(ev.get("user") or "").strip()
        if not user:
            continue
        b = base.setdefault(user, {"hours": {}, "ips": set(), "days": {},
                                   "total": 0, "fails": 0})
        b["hours"][_hour(ev["ts"])] = b["hours"].get(_hour(ev["ts"]), 0) + 1
        b["days"][time.strftime("%Y-%m-%d", time.localtime(float(ev["ts"])))] = 1
        if ev.get("src_ip"):
            b["ips"].add(str(ev["src_ip"]))
        b["total"] += 1
        if str(ev.get("action") or "").lower() in ("fail", "failed", "failure"):
            b["fails"] += 1

    scored = 0
    alerts = 0
    with events.db() as c:
        for user, b in base.items():
            if b["total"] < _MIN_BASELINE:
                continue
            recent = [ev for ev in rows
                      if str(ev.get("user") or "").strip() == user
                      and float(ev["ts"]) >= now - _RECENT]
            if not recent:
                continue
            avg_daily = max(1.0, b["total"] / 30.0)
            best = 0.0
            reasons: list[str] = []
            for ev in recent:
                score = 0.0
                rs: list[str] = []
                h = _hour(ev["ts"])
                share = b["hours"].get(h, 0) / float(b["total"])
                if share < 0.02:
                    score += 30
                    rs.append("jam login langka (%02d:00)" % h)
                ip = str(ev.get("src_ip") or "").strip()
                if ip and ip not in b["ips"]:
                    score += 40
                    rs.append("IP baru %s" % ip)
                day = time.strftime("%Y-%m-%d", time.localtime(float(ev["ts"])))
                today = sum(1 for e in rows
                            if str(e.get("user") or "").strip() == user
                            and time.strftime("%Y-%m-%d", time.localtime(float(e["ts"]))) == day)
                if today > max(6, avg_daily * 3):
                    score += 20
                    rs.append("lonjakan frekuensi %d/hari" % today)
                if score > best:
                    best = score
                    reasons = rs
            best = min(100.0, best)
            scored += 1
            baseline = {"hours": b["hours"], "ips": sorted(b["ips"])[:20],
                        "total": b["total"], "avg_daily": round(avg_daily, 2)}
            c.execute(
                "INSERT INTO ueba_scores(user,score,reasons,baseline_json,samples,updated) "
                "VALUES(?,?,?,?,?,?) ON CONFLICT(user) DO UPDATE SET "
                "score=excluded.score, reasons=excluded.reasons, "
                "baseline_json=excluded.baseline_json, samples=excluded.samples, "
                "updated=excluded.updated",
                (user, best, "; ".join(reasons)[:400],
                 json.dumps(baseline, ensure_ascii=False)[:4000], len(recent), now))
            if best >= 70:
                det = detect._det(
                    "UEBA-ANOMALY-001", user,
                    {"user": user, "risk_score": round(best, 1),
                     "reasons": "; ".join(reasons)[:300],
                     "baseline_events": b["total"], "recent_events": len(recent)},
                    ts=now, severity="high" if best >= 85 else "medium",
                    confidence=0.85)
                if siem.store_detection(det, source="ueba"):
                    alerts += 1
    events.audit(actor, "UEBA_RECOMPUTE", "%d user, %d alert" % (scored, alerts))
    return {"ok": True, "users": scored, "alerts": alerts}


def users(limit: int = 100) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute(
            "SELECT user,score,reasons,samples,updated FROM ueba_scores "
            "ORDER BY score DESC, user ASC LIMIT ?", (int(limit),)).fetchall()]


def state() -> dict:
    rows = users()
    return {"users": rows, "high": sum(1 for r in rows if float(r["score"] or 0) >= 70),
            "scored": len(rows)}
