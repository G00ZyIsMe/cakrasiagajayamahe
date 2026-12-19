"""CAKRA-41 (U2): one definition per headline number, shared by every page.

Dashboard, DLP, Admin and Remote used to count "open alerts" and "PCs" each in
their own way (DLP rules only vs every SIEM rule; Remote Assist agents vs Remote
Assist + EDR), so the same card showed 53 on one page and 1.203 on another.
Every page now reads these numbers from GET /api/summary, and each number says
which time range it covers.

Definitions:
  events_24h    DLP events (email, web, PC) in the last 24 hours
  blocked_24h   of those, blocked, quarantined or encrypted (CAKRA-81: a file
                replaced by <name>.cakra did not leave in clear either)
  encrypted_24h of those, encrypted
  reported_24h  of those, reported only (not blocked)
  alerts_open   DLP alerts (DLP-* and DSPM-* rules) still open, any age
  alerts_24h    DLP alerts raised in the last 24 hours, any status
  malware_24h   files an agent judged malicious or suspicious in the last 24 hours (CAKRA-79)
  malware_quarantined_24h   of those, moved to quarantine
  pcs_total     PCs whose DLP agent has reported to the panel (the fleet)
  pcs_online    of those, seen within dlp_policy.STALE_SECONDS
  remote_active / remote_pending   Remote Assist sessions right now
"""
from __future__ import annotations

import time

from . import events

DAY = 86400
DLP_TYPES = ("dlp_email", "dlp_web", "dlp_endpoint")
DLP_RULES_SQL = "(rule_id LIKE 'DLP-%' OR rule_id LIKE 'DSPM-%')"
RANGES = {
    "events_24h": "24 jam terakhir", "blocked_24h": "24 jam terakhir",
    "reported_24h": "24 jam terakhir", "alerts_24h": "24 jam terakhir",
    "malware_24h": "24 jam terakhir", "malware_quarantined_24h": "24 jam terakhir",
    "encrypted_24h": "24 jam terakhir",
    "alerts_open": "semua", "pcs_total": "semua", "pcs_online": "terlihat 24 jam terakhir",
    "remote_active": "sekarang", "remote_pending": "sekarang",
}


def dlp_counts(c, tenant: str | None, now: float | None = None) -> dict:
    """Event and alert counts on an open connection (dlp.stats uses this too)."""
    now = time.time() if now is None else now
    w = " AND tenant_id=?" if tenant else ""
    args = [tenant] if tenant else []
    types = "type IN (%s)" % ",".join("?" * len(DLP_TYPES))
    row = c.execute(
        "SELECT COUNT(*) AS n, "
        "COALESCE(SUM(CASE WHEN action IN ('block','quarantine','encrypt') THEN 1 ELSE 0 END),0) AS b, "
        "COALESCE(SUM(CASE WHEN action='report' THEN 1 ELSE 0 END),0) AS r, "
        "COALESCE(SUM(CASE WHEN action='encrypt' THEN 1 ELSE 0 END),0) AS e "
        "FROM siem_events WHERE %s AND ts>=?%s" % (types, w),
        [*DLP_TYPES, now - DAY, *args]).fetchone()
    det_open = c.execute("SELECT COUNT(*) FROM siem_detections WHERE %s AND status='open'%s"
                         % (DLP_RULES_SQL, w), args).fetchone()[0]
    det_24h = c.execute("SELECT COUNT(*) FROM siem_detections WHERE %s AND ts>=?%s"
                        % (DLP_RULES_SQL, w), [now - DAY, *args]).fetchone()[0]
    mal = c.execute(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN json_extract(signals_json,"
        "'$.malware_quarantined')=1 THEN 1 ELSE 0 END),0) FROM siem_events "
        "WHERE type='dlp_endpoint' AND ts>=? AND json_valid(signals_json) "
        "AND json_extract(signals_json,'$.malware_verdict') IN ('malicious','suspicious')%s"
        % w, [now - DAY, *args]).fetchone()
    return {"events_24h": int(row[0] or 0), "blocked_24h": int(row[1] or 0),
            "reported_24h": int(row[2] or 0), "encrypted_24h": int(row[3] or 0),
            "alerts_open": int(det_open or 0),
            "alerts_24h": int(det_24h or 0), "malware_24h": int(mal[0] or 0),
            "malware_quarantined_24h": int(mal[1] or 0)}


def pc_counts(tenant: str | None) -> dict:
    from . import dlp_policy, tenancy
    fl = dlp_policy.fleet(tenant or tenancy.DEFAULT_TENANT)
    hosts = fl.get("hosts") or []
    return {"pcs_total": len(hosts), "pcs_online": sum(1 for h in hosts if h.get("online"))}


def remote_counts(tenant: str | None) -> dict:
    from . import remote_assist
    if not remote_assist.enabled():
        return {"remote_enabled": False, "remote_active": 0, "remote_pending": 0}
    where, args = (" WHERE tenant_id=?", [tenant]) if tenant else ("", [])
    with events.db() as c:
        counts = {r["status"]: r["n"] for r in c.execute(
            "SELECT status,COUNT(*) n FROM remote_sessions%s GROUP BY status" % where,
            args).fetchall()}
    return {"remote_enabled": True, "remote_active": int(counts.get("active") or 0),
            "remote_pending": int(counts.get("pending_consent") or 0)}


def counts(tenant: str | None) -> dict:
    now = time.time()
    with events.db() as c:
        out = dlp_counts(c, tenant, now)
    out.update(pc_counts(tenant))
    out.update(remote_counts(tenant))
    out.update(ok=True, ts=now, tenant=tenant, ranges=RANGES)
    return out
