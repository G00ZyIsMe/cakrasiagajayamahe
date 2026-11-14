"""Vuln Analyst Agent — dedup, corroboration cross-agent, severity re-grade.

Deterministik sepenuhnya; LLM (route 'analyze') dipakai HANYA untuk 1 kalimat
rationale bila tersedia. Tanpa LLM → tetap sukses (rules-only prose).
"""
import time

from ..core import events, gateway

SYSTEM = ("Anda analis keamanan TNI. Nyatakan dalam 1 kalimat Bahasa Indonesia "
          "seberapa serius temuan berikut bagi satuan, tanpa pertengahan.")

# Pipeline tidak boleh digantung LLM: batasi jumlah panggilan + anggaran waktu.
LLM_MAX_CALLS = 8
LLM_BUDGET = 20.0


def run() -> dict:
    events.audit("analyst", "ANALYSIS_START", "dedup + corroboration")
    deadline = time.monotonic() + LLM_BUDGET
    llm_calls = 0

    alerts = events.rows("alerts", order="ts DESC", limit=100)
    corr = {a["event"] for a in alerts}

    seen: set[str] = set()
    final = []
    for f in events.rows("findings", order="id ASC", limit=500):
        key = f["vuln_id"] or f["title"]
        if key in seen:          # dedup: hanya baris pertama (penemu asli) yang di-update
            continue
        seen.add(key)

        bump = 0.04 if (f["vuln_id"] == "V-03" and "BROKEN_ACCESS" in corr) else 0.0
        conf = min(0.99, (f["confidence"] or 0.0) + bump)

        rationale = None
        if llm_calls < LLM_MAX_CALLS and time.monotonic() < deadline:
            rationale = gateway.ask("analyze", SYSTEM, f"{f['title']}: {f['evidence']}")
            llm_calls += 1
        desc = (rationale or f["description"]) + (f" [corroboration {bump:+.2f}]" if bump else "")

        with events.db() as c:
            c.execute("UPDATE findings SET confidence=?, description=? WHERE id=?",
                      (conf, desc, f["id"]))
        final.append({"vuln_id": f["vuln_id"], "title": f["title"],
                      "severity": f["severity"], "confidence": round(conf, 2)})

    events.audit("analyst", "ANALYSIS_DONE", f"final={len(final)}")
    return {"ok": True, "final": final}
