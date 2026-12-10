"""Metrik operasional: MTTD, MTTR, false-positive rate, efektivitas automasi.

Definisi (didokumentasikan untuk audit):
  - MTTD   : median(deteksi.ts - min(event.ts window rule)) per detection yang
             punya event pendukung; proxy latensi deteksi sejak sinyal pertama.
  - MTTR   : median(waktu buka → tutup insiden) untuk insiden status resolved/closed.
  - FP rate: detection status='false_positive' / semua detection yang telah
             ditriage (status != 'open').
  - Automasi: rasio action SOAR/AUTO yang selesai tanpa eskalasi manual terhadap
             total aksi respons.
"""
from __future__ import annotations

import statistics
import time

from . import events, tenancy


def _rows(sql: str, args: list | tuple = ()) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def _w(col: str, tenant: str | None, args: list) -> str:
    w, wargs = tenancy.tenant_where(col, tenant)
    args.extend(wargs)
    return w


def _mttd(tenant: str | None, days: float) -> dict:
    args: list = [time.time() - days * 86400]
    w = _w("d.tenant_id", tenant, args)
    dets = _rows(
        "SELECT d.id, d.ts, d.rule_id, d.entity, d.source, d.tenant_id FROM siem_detections d "
        "WHERE d.ts>=?%s ORDER BY d.id DESC LIMIT 500" % w, args)
    lats = []
    for d in dets:
        args2: list = [d["ts"] - 900, d["ts"] + 1]
        evs = _rows(
            "SELECT MIN(ts) AS first_ts FROM siem_events WHERE ts BETWEEN ? AND ? "
            "AND tenant_id=? AND (src_ip=? OR host=? OR user=? OR process=?)",
            [*args2, d["tenant_id"], d["entity"], d["entity"], d["entity"], d["entity"]])
        first = (evs[0].get("first_ts") if evs else None)
        if first:
            lats.append(max(0.0, d["ts"] - float(first)))
    return {"n": len(lats),
            "median_s": round(statistics.median(lats), 2) if lats else None,
            "p90_s": round(statistics.quantiles(lats, n=10)[8], 2) if len(lats) > 9 else None,
            "mean_s": round(statistics.mean(lats), 2) if lats else None}


def _mttr(tenant: str | None, days: float) -> dict:
    args: list = [time.time() - days * 86400]
    w = _w("tenant_id", tenant, args)
    rows = _rows(
        "SELECT ts, updated FROM siem_incidents "
        "WHERE ts>=? AND status IN ('resolved','closed') AND updated IS NOT NULL%s" % w,
        args)
    durs = [max(0.0, float(r["updated"]) - float(r["ts"])) for r in rows
            if r.get("updated")]
    return {"n": len(durs),
            "median_s": round(statistics.median(durs), 2) if durs else None,
            "p90_s": round(statistics.quantiles(durs, n=10)[8], 2) if len(durs) > 9 else None,
            "mean_s": round(statistics.mean(durs), 2) if durs else None}


def _fp_rate(tenant: str | None, days: float) -> dict:
    args: list = [time.time() - days * 86400]
    w = _w("tenant_id", tenant, args)
    rows = _rows(
        "SELECT status, COUNT(*) AS n FROM siem_detections "
        "WHERE ts>=?%s GROUP BY status" % w, args)
    total = sum(int(r["n"]) for r in rows)
    fp = next((int(r["n"]) for r in rows if r["status"] == "false_positive"), 0)
    triaged = sum(int(r["n"]) for r in rows if r["status"] != "open")
    return {"total": total, "triaged": triaged, "fp": fp,
            "rate": round(fp / triaged, 4) if triaged else None,
            "by_status": {r["status"]: int(r["n"]) for r in rows}}


def hitl_pending(tenant: str | None) -> int:
    """Actions waiting for a person (P23). EDR belongs to the platform, so a single
    tenant has none."""
    if tenant:
        return 0
    try:
        return int(_rows("SELECT COUNT(*) AS n FROM edr_actions WHERE status='pending'")[0]["n"])
    except Exception:
        return 0


def _automation(tenant: str | None, days: float) -> dict:
    args: list = [time.time() - days * 86400]
    w = _w("tenant_id", tenant, args)
    empty = {"runs": 0, "success": 0, "with_skips": 0, "failed": 0, "success_rate": None,
             "hitl_queued": 0, "auto_runs": 0}
    try:
        runs = _rows(
            "SELECT status, COUNT(*) AS n FROM soar_runs WHERE ts>=?%s GROUP BY status" % w, args)
    except Exception:
        return empty
    total = sum(int(r["n"]) for r in runs)
    skips = sum(int(r["n"]) for r in runs if r["status"] == "done_with_skips")
    ok = sum(int(r["n"]) for r in runs if r["status"] == "done") + skips
    err = sum(int(r["n"]) for r in runs if r["status"] in (
        "error", "partial", "interrupted", "dropped"))
    auto = _rows(
        "SELECT COUNT(*) AS n FROM soar_runs r JOIN soar_playbooks p ON p.id=r.playbook_id "
        "WHERE r.ts>=?%s AND p.name NOT LIKE '%%HITL%%'" % w.replace("tenant_id", "r.tenant_id"), args)
    return {"runs": total, "success": ok, "with_skips": skips, "failed": err,
            "success_rate": round(ok / total, 4) if total else None,
            "hitl_queued": hitl_pending(tenant),
            "auto_runs": int(auto[0]["n"]) if auto else 0}


def _detect_volume(tenant: str | None, days: float) -> list[dict]:
    args: list = [time.time() - days * 86400]
    w = _w("tenant_id", tenant, args)
    return _rows(
        "SELECT date(ts,'unixepoch') AS day, COUNT(*) AS n FROM siem_detections "
        "WHERE ts>=?%s GROUP BY day ORDER BY day" % w, args)


def summary(tenant: str | None = None, days: float = 7) -> dict:
    tenant = tenancy.normalize(tenant) if tenant else None
    days = max(1.0, min(days, 90.0))
    return {
        "tenant": tenant or "all",
        "window_days": days,
        "mttd": _mttd(tenant, days),
        "mttr": _mttr(tenant, days),
        "fp_rate": _fp_rate(tenant, days),
        "automation": _automation(tenant, days),
        "detect_volume_daily": _detect_volume(tenant, days),
    }
