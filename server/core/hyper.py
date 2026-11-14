"""Hyperautomation assessment — seberapa jauh SOC berjalan tanpa manusia.

Mengukur coverage (rule yang punya trigger otomatis), efisiensi respons,
dan memberi rekomendasi konkret berikutnya. Bukan sekadar label — semua angka
dari data nyata.
"""
from __future__ import annotations

import time

from . import events, siem, soar, tenancy


def _rows(sql: str, args: list | tuple = ()) -> list[dict]:
    with events.db() as c:
        try:
            return [dict(r) for r in c.execute(sql, args).fetchall()]
        except Exception:
            return []


def assess(tenant: str | None = None, days: float = 7) -> dict:
    tenant = tenancy.normalize(tenant) if tenant else None
    cutoff = time.time() - max(1.0, min(days, 90.0)) * 86400

    rules = list(siem.detect.RULES.keys()) if hasattr(siem.detect, "RULES") else []
    triggers = soar.list_triggers()
    trig_rules = {t.get("rule_id") for t in triggers if t.get("rule_id")}
    trig_cats = {t.get("category") for t in triggers if t.get("category")}
    covered = [r for r in rules if r in trig_rules]
    uncovered = [r for r in rules if r not in trig_rules]

    args: list = [cutoff]
    w, wargs = tenancy.tenant_where("tenant_id", tenant)
    args.extend(wargs)
    dets = _rows(
        "SELECT rule_id, status, COUNT(*) AS n FROM siem_detections "
        "WHERE ts>=?%s GROUP BY rule_id, status" % w, args)
    det_by_rule: dict[str, int] = {}
    fp_by_rule: dict[str, int] = {}
    for r in dets:
        det_by_rule[r["rule_id"]] = det_by_rule.get(r["rule_id"], 0) + int(r["n"])
        if r["status"] == "false_positive":
            fp_by_rule[r["rule_id"]] = fp_by_rule.get(r["rule_id"], 0) + int(r["n"])

    runs = _rows("SELECT status, COUNT(*) AS n FROM soar_runs WHERE ts>=? GROUP BY status",
                 (cutoff,))
    run_total = sum(int(r["n"]) for r in runs)
    run_ok = sum(int(r["n"]) for r in runs if r["status"] == "done")
    hitl = _rows("SELECT COUNT(*) AS n FROM soar_hub WHERE ts>=?", (cutoff,))
    hitl_n = int(hitl[0]["n"]) if hitl else 0

    # rekomendasi deterministik
    recs = []
    noisy = [r for r, n in fp_by_rule.items() if n >= 3 and n / max(det_by_rule.get(r, 1), 1) > 0.5]
    if noisy:
        recs.append("Rule %s: FP tinggi — pertimbangkan allowlist / naikkan ambang." % ", ".join(noisy))
    hot = [r for r, n in sorted(det_by_rule.items(), key=lambda kv: -kv[1])[:2] if n >= 5 and r not in trig_rules]
    if hot:
        recs.append("Rule aktif tanpa trigger (%s) — tambahkan trigger SOAR agar respons otomatis." % ", ".join(hot))
    if uncovered:
        recs.append("%d rule belum punya trigger otomatis: %s" % (len(uncovered), ", ".join(uncovered[:5])))
    if run_total and run_ok / run_total < 0.8:
        recs.append("Success rate playbook %.0f%% — periksa run error dan perbaiki langkah gagal." % (100 * run_ok / run_total))
    if hitl_n > 10:
        recs.append("Antrean HITL menumpuk (%d) — tambah reviewer atau persempit kriteria HITL." % hitl_n)
    if not recs:
        recs.append("Coverage dan kualitas baik — pertahankan, pantau metrik mingguan.")

    coverage = round(len(covered) / len(rules), 3) if rules else None
    auto_ratio = round((run_total - hitl_n) / run_total, 3) if run_total else None
    return {
        "tenant": tenant or "all",
        "window_days": days,
        "rules_total": len(rules),
        "rules_with_trigger": len(covered),
        "automation_coverage": coverage,
        "run_total": run_total,
        "run_success": run_ok,
        "hitl_queued": hitl_n,
        "auto_ratio": auto_ratio,
        "detections": sum(det_by_rule.values()),
        "fp_total": sum(fp_by_rule.values()),
        "recommendations": recs,
    }
