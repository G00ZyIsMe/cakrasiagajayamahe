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


def recompute(actor: str = "scheduler", tenant: str | None = None) -> dict:
    now = time.time()
    base: dict[str, dict] = {}

    def entry(user: str) -> dict:
        return base.setdefault(user, {
            "hours": {}, "ips": set(), "days": {}, "total": 0, "recent": {},
            "dlp_total": 0, "dlp_bytes": 0, "dlp_days": set(), "dlp_last": 0.0,
            "dlp_recent": {"hits": 0, "bytes": 0, "sensitive": 0, "blocked": 0}})

    auth, dlp_rows = _activity(now, tenant)
    for r in auth:
        b = entry(r["user"])
        b["hours"][r["hour"]] = b["hours"].get(r["hour"], 0) + r["n"]
        b["days"][r["day"]] = b["days"].get(r["day"], 0) + r["n"]
        if r["src_ip"]:
            b["ips"].add(r["src_ip"])
        b["total"] += r["n"]
        if r["recent"]:
            key = (r["hour"], r["day"], r["src_ip"].strip())
            b["recent"][key] = b["recent"].get(key, 0) + r["recent"]
    for r in dlp_rows:
        user = r["user"]
        if user not in base and "@" in user and user.split("@", 1)[0] in base:
            user = user.split("@", 1)[0]
        b = entry(user)
        b["dlp_total"] += r["n"]
        b["dlp_days"].add(r["day"])
        b["dlp_last"] = max(b["dlp_last"], r["last"])
        b["dlp_bytes"] += r["bytes"]
        for key in b["dlp_recent"]:
            b["dlp_recent"][key] += r["recent_" + key]

    scored = 0
    alerts = 0
    pending: list[tuple[dict, float]] = []
    with events.db() as c:
        for user, b in base.items():
            if b["total"] < _MIN_BASELINE and b["dlp_total"] < 5:
                continue
            recent_n = sum(b["recent"].values())
            if not recent_n and not b["dlp_recent"]["hits"]:
                continue
            avg_daily = max(1.0, b["total"] / 30.0)
            best = 0.0
            reasons: list[str] = []
            for h, day, ip in b["recent"]:
                score = 0.0
                rs: list[str] = []
                share = b["hours"].get(h, 0) / float(max(1, b["total"]))
                if share < 0.02:
                    score += 30
                    rs.append("jam login langka (%02d:00)" % h)
                if ip and ip not in b["ips"]:
                    score += 40
                    rs.append("IP baru %s" % ip)
                today = b["days"].get(day, 0)
                if today > max(6, avg_daily * 3):
                    score += 20
                    rs.append("lonjakan frekuensi %d/hari" % today)
                if score > best:
                    best = score
                    reasons = rs

            dlp_score = 0.0
            dlp_reasons: list[str] = []
            dlp_hits = b["dlp_recent"]["hits"]
            dlp_bytes = b["dlp_recent"]["bytes"]
            dlp_sensitive = b["dlp_recent"]["sensitive"]
            dlp_blocked = b["dlp_recent"]["blocked"]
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
                 recent_n + dlp_hits, now,
                 tenancy.normalize(tenant)))
            if best >= 70 and len(reasons) >= 2:
                det = detect._det(
                    "UEBA-ANOMALY-001", user,
                    {"user": user, "risk_score": round(best, 1),
                     "reasons": "; ".join(reasons)[:300],
                     "baseline_events": b["total"], "recent_events": recent_n,
                     "dlp_hits": dlp_hits, "dlp_bytes": dlp_bytes,
                     "dlp_sensitive": dlp_sensitive, "dlp_blocked": dlp_blocked},
                    ts=now, severity="high" if best >= 85 else "medium",
                    confidence=0.85)
                pending.append((det, b["dlp_last"]))
    for det, newest in pending:
        if _already_reported(det, newest, now):
            continue
        if siem.store_detection(det, source="ueba"):
            alerts += 1
    if alerts or actor != "scheduler":  # L28: no row for a scheduled run without result
        events.audit(actor, "UEBA_RECOMPUTE", "%d user, %d alert" % (scored, alerts))
    return {"ok": True, "users": scored, "alerts": alerts}


def _activity(now: float, tenant: str | None) -> tuple[list[dict], list[dict]]:
    """Login and DLP activity of the last 30 days, grouped by SQLite (L15): every row
    counts, and only one line per user/day/hour/IP is loaded."""
    tw = " AND tenant_id=?" if tenant else ""
    args = [now - _RECENT, now - _WINDOW, *([tenant] if tenant else [])]
    with events.db() as c:
        auth = [dict(r) for r in c.execute(
            "SELECT TRIM(user) AS user, COALESCE(src_ip,'') AS src_ip, "
            "CAST(strftime('%%H',ts,'unixepoch','localtime') AS INTEGER) AS hour, "
            "date(ts,'unixepoch','localtime') AS day, COUNT(*) AS n, SUM(ts>=?) AS recent "
            "FROM siem_events WHERE type='auth' AND ts>=?%s AND TRIM(COALESCE(user,''))<>'' "
            "GROUP BY 1,2,3,4" % tw, args).fetchall()]
        dlp_rows = [dict(r) for r in c.execute(
            "SELECT user, day, COUNT(*) AS n, MAX(ts) AS last, SUM(bytes) AS bytes, "
            "SUM(recent) AS recent_hits, SUM(recent*bytes) AS recent_bytes, "
            "SUM(recent*sensitive) AS recent_sensitive, SUM(recent*blocked) AS recent_blocked "
            "FROM (SELECT ts, TRIM(user) AS user, date(ts,'unixepoch','localtime') AS day, "
            "ts>=? AS recent, LOWER(COALESCE(action,'')) IN ('block','quarantine') AS blocked, "
            "CASE WHEN json_valid(signals_json) THEN "
            "COALESCE(CAST(json_extract(signals_json,'$.bytes') AS INTEGER),0) ELSE 0 END AS bytes, "
            "CASE WHEN json_valid(signals_json) THEN "
            "COALESCE(json_extract(signals_json,'$.sensitive'),0) NOT IN (0,'') ELSE 0 END AS sensitive "
            "FROM siem_events WHERE type IN ('dlp_email','dlp_web','dlp_endpoint') AND ts>=?%s "
            "AND TRIM(COALESCE(user,''))<>'') GROUP BY user, day" % tw, args).fetchall()]
    return auth, dlp_rows


def _already_reported(det: dict, newest: float, now: float) -> bool:
    """The score looks back 24 hours, so one burst stays high for a whole day. Alert
    again only after a new DLP event of this user, or when the score went up."""
    with events.db() as c:
        r = c.execute("SELECT ts, evidence_json FROM siem_detections WHERE rule_id=? AND "
                      "entity=? AND source='ueba' AND ts>=? ORDER BY ts DESC LIMIT 1",
                      (det["rule_id"], det["entity"], now - _RECENT)).fetchone()
    if not r or newest > float(r["ts"]):
        return False
    try:
        last = float(json.loads(r["evidence_json"] or "{}").get("risk_score") or 0)
    except (ValueError, TypeError):
        return False
    return float(det["evidence"]["risk_score"]) <= last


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
