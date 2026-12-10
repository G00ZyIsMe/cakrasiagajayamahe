"""UEBA ringan: baseline jam login, IP, dan frekuensi per user.

Skor hanya dibuat bila baseline cukup (>=20 event auth). User baru tidak
diskoring agar tidak menghasilkan false positive saat data historis tipis.
"""
from __future__ import annotations

import json
import time

from . import detect, events, siem, tenancy

_MIN_BASELINE = 20
_WINDOW = 30 * 86400
_RECENT = 86400


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS ueba_scores(
              user TEXT PRIMARY KEY, score REAL, reasons TEXT, baseline_json TEXT,
              samples INTEGER, updated REAL, tenant_id TEXT NOT NULL DEFAULT 'default');
            """
        )
        tenancy.ensure_column(c, "ueba_scores")


def _hour(ts: float) -> int:
    try:
        return time.localtime(float(ts)).tm_hour
    except (TypeError, ValueError, OSError):
        return 0


def recompute(actor: str = "scheduler", tenant: str | None = None) -> dict:
    now = time.time()
    tw = " AND tenant_id=?" if tenant else ""
    targs = [tenant] if tenant else []
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT ts,user,src_ip,action,host FROM siem_events "
            "WHERE type='auth' AND ts>=?%s ORDER BY ts ASC LIMIT 50000" % tw,
            [now - _WINDOW, *targs]).fetchall()]
        dlp_rows = [dict(r) for r in c.execute(
            "SELECT ts,user,action,signals_json FROM siem_events "
            "WHERE type IN ('dlp_email','dlp_web','dlp_endpoint') AND ts>=?%s "
            "ORDER BY ts ASC LIMIT 50000" % tw,
            [now - _WINDOW, *targs]).fetchall()]
    base: dict[str, dict] = {}
    for ev in rows:
        user = str(ev.get("user") or "").strip()
        if not user:
            continue
        b = base.setdefault(user, {"hours": {}, "ips": set(), "days": {},
                                   "total": 0, "fails": 0,
                                   "dlp_total": 0, "dlp_bytes": 0,
                                   "dlp_days": set(), "dlp_sensitive": 0})
        b["hours"][_hour(ev["ts"])] = b["hours"].get(_hour(ev["ts"]), 0) + 1
        b["days"][time.strftime("%Y-%m-%d", time.localtime(float(ev["ts"])))] = 1
        if ev.get("src_ip"):
            b["ips"].add(str(ev["src_ip"]))
        b["total"] += 1
        if str(ev.get("action") or "").lower() in ("fail", "failed", "failure"):
            b["fails"] += 1
    for ev in dlp_rows:
        user = str(ev.get("user") or "").strip()
        if not user:
            continue
        if user not in base and "@" in user:
            local = user.split("@", 1)[0]
            if local in base:
                user = local
                ev["user"] = user
        b = base.setdefault(user, {"hours": {}, "ips": set(), "days": {},
                                   "total": 0, "fails": 0,
                                   "dlp_total": 0, "dlp_bytes": 0,
                                   "dlp_days": set(), "dlp_sensitive": 0})
        try:
            sig = json.loads(ev.get("signals_json") or "{}")
        except ValueError:
            sig = {}
        b["dlp_total"] += 1
        b["dlp_days"].add(time.strftime("%Y-%m-%d",
                                       time.localtime(float(ev["ts"]))))
        try:
            b["dlp_bytes"] += int(sig.get("bytes") or 0)
        except (TypeError, ValueError):
            pass
        if sig.get("sensitive"):
            b["dlp_sensitive"] += 1

    scored = 0
    alerts = 0
    pending: list[dict] = []
    with events.db() as c:
        for user, b in base.items():
            if b["total"] < _MIN_BASELINE and b["dlp_total"] < 5:
                continue
            recent = [ev for ev in rows
                      if str(ev.get("user") or "").strip() == user
                      and float(ev["ts"]) >= now - _RECENT]
            dlp_recent = [ev for ev in dlp_rows
                          if str(ev.get("user") or "").strip() == user
                          and float(ev["ts"]) >= now - _RECENT]
            if not recent and not dlp_recent:
                continue
            avg_daily = max(1.0, b["total"] / 30.0)
            best = 0.0
            reasons: list[str] = []
            for ev in recent:
                score = 0.0
                rs: list[str] = []
                h = _hour(ev["ts"])
                share = b["hours"].get(h, 0) / float(max(1, b["total"]))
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

            dlp_score = 0.0
            dlp_reasons: list[str] = []
            dlp_hits = len(dlp_recent)
            dlp_bytes = 0
            dlp_sensitive = 0
            dlp_blocked = 0
            for ev in dlp_recent:
                try:
                    sig = json.loads(ev.get("signals_json") or "{}")
                except ValueError:
                    sig = {}
                try:
                    dlp_bytes += int(sig.get("bytes") or 0)
                except (TypeError, ValueError):
                    pass
                if sig.get("sensitive"):
                    dlp_sensitive += 1
                if str(ev.get("action") or "").lower() in ("block", "quarantine"):
                    dlp_blocked += 1
            if dlp_hits >= 3:
                dlp_score += 25
                dlp_reasons.append("%d pelanggaran DLP/24j" % dlp_hits)
            if dlp_sensitive >= 2:
                dlp_score += 25
                dlp_reasons.append("%d event data sensitif" % dlp_sensitive)
            if dlp_blocked >= 1:
                dlp_score += 15
                dlp_reasons.append("%d aksi diblokir gateway" % dlp_blocked)
            avg_dlp_daily = b["dlp_bytes"] / max(1, len(b["dlp_days"]))
            if dlp_bytes > max(avg_dlp_daily * 3, 50 * 1024 * 1024) and dlp_hits >= 2:
                dlp_score += 20
                dlp_reasons.append("volume DLP %d MB" % (dlp_bytes // (1024 * 1024)))
            if dlp_reasons:
                best = min(100.0, best + dlp_score)
                reasons = reasons + dlp_reasons

            best = min(100.0, best)
            scored += 1
            baseline = {"hours": b["hours"], "ips": sorted(b["ips"])[:20],
                        "total": b["total"], "avg_daily": round(avg_daily, 2),
                        "dlp_total": b["dlp_total"],
                        "dlp_days": len(b["dlp_days"]),
                        "avg_dlp_daily_bytes": int(avg_dlp_daily)}
            c.execute(
                "INSERT INTO ueba_scores(user,score,reasons,baseline_json,samples,"
                "updated,tenant_id) VALUES(?,?,?,?,?,?,?) ON CONFLICT(user) DO UPDATE SET "
                "score=excluded.score, reasons=excluded.reasons, "
                "baseline_json=excluded.baseline_json, samples=excluded.samples, "
                "updated=excluded.updated, tenant_id=excluded.tenant_id",
                (user, best, "; ".join(reasons)[:400],
                 json.dumps(baseline, ensure_ascii=False)[:4000],
                 len(recent) + dlp_hits, now,
                 tenancy.normalize(tenant)))
            if best >= 70 and len(reasons) >= 2:
                det = detect._det(
                    "UEBA-ANOMALY-001", user,
                    {"user": user, "risk_score": round(best, 1),
                     "reasons": "; ".join(reasons)[:300],
                     "baseline_events": b["total"], "recent_events": len(recent),
                     "dlp_hits": dlp_hits, "dlp_bytes": dlp_bytes,
                     "dlp_sensitive": dlp_sensitive, "dlp_blocked": dlp_blocked},
                    ts=now, severity="high" if best >= 85 else "medium",
                    confidence=0.85)
                pending.append(det)
    for det in pending:
        if siem.store_detection(det, source="ueba"):
            alerts += 1
    events.audit(actor, "UEBA_RECOMPUTE", "%d user, %d alert" % (scored, alerts))
    return {"ok": True, "users": scored, "alerts": alerts}


def users(limit: int = 100, tenant: str | None = None) -> list[dict]:
    tw = " WHERE tenant_id=?" if tenant else ""
    targs = [tenant] if tenant else []
    with events.db() as c:
        return [dict(r) for r in c.execute(
            "SELECT user,score,reasons,samples,updated FROM ueba_scores%s "
            "ORDER BY score DESC, user ASC LIMIT ?" % tw,
            [*targs, siem.clamp_limit(limit, 100, 1000)]).fetchall()]


def state(tenant: str | None = None) -> dict:
    rows = users(tenant=tenant)
    return {"users": rows, "high": sum(1 for r in rows if float(r["score"] or 0) >= 70),
            "scored": len(rows)}
