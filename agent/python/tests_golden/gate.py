#!/usr/bin/env python3
"""CAKRA-39 detection gate: precision, recall and FP per 1000 docs on the
golden set (samples/ + manifest.json, synthetic data only).

    python -m agent.python.tests_golden.gate                    (from the repo root)
    python -m agent.python.tests_golden.gate --record-baseline  (legacy 2.5 detector)

Fails (exit 1) when precision < 0.95, FP per 1000 docs >= 5, or recall is
below the recall recorded in baseline.json. The baseline is the detector the
agent had before the gated pipeline (ContentInspector.inspect_rich, any
validator = event), measured on the same set.
"""
from __future__ import annotations

import argparse
import atexit
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
AGENT_DIR = HERE.parent
SAMPLES = HERE / "samples"
MANIFEST = HERE / "manifest.json"
BASELINE = HERE / "baseline.json"
PRECISION_MIN = 0.95
FP_PER_1000_MAX = 5.0

sys.path.insert(0, str(AGENT_DIR))


def _agent():
    """A DLPAgent with the shipped dlp_config.json, state in a temp dir."""
    import dlp_agent
    tmp = tempfile.mkdtemp(prefix="cakra-gate-")
    if os.environ.get("CAKRA_KEEP_TEST_DATA", "") not in ("1", "true", "yes"):  # CAKRA-57
        atexit.register(shutil.rmtree, tmp, True)
    cfg = json.loads((AGENT_DIR / "dlp_config.json").read_text("utf-8-sig"))
    cfg["agent_state_dir"] = os.path.join(tmp, "state")
    cfg["actions_config"] = {k: os.path.join(tmp, k) for k in
                             ("quarantine_dir", "encrypted_dir", "report_dir")}
    cfg["actions_config"]["log_db_path"] = os.path.join(tmp, "a.db")
    cfg["panel_url"] = ""
    path = os.path.join(tmp, "dlp_config.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    return dlp_agent.DLPAgent(config_path=path)


def judge_new(agent, path):
    """(event?, reason codes) through the 2.6 pipeline: scope, extraction,
    validation, context, score."""
    import dlp_detect
    hit = dlp_detect.scope_check(agent.config, str(path))
    if hit:
        return False, [hit[0]]
    finding = agent._inspect({"path": str(path), "text": None, "dest_type": "local"})
    decision = (finding or {}).get("decision") or {"passed": False, "reason_codes": ["NO_MATCH"]}
    return bool(decision["passed"]), list(decision["reason_codes"])


def judge_legacy(agent, path):
    """The 2.5 detector: files the scanners pick up (file_extensions_to_scan),
    legacy reader, any validator = event."""
    exts = {e.lower() for e in agent.config.get("file_extensions_to_scan") or []}
    if exts and path.suffix.lower() not in exts:
        return False, ["EXT_NOT_IN_SCOPE"]
    text = agent.inspector.extract_text(str(path))
    if not text:
        return False, ["NO_MATCH"]
    found = agent.inspector.inspect_rich(text)
    return bool(found["verdict"]), found["validators"]


def evaluate(legacy=False, verbose=True):
    manifest = json.loads(MANIFEST.read_text("utf-8"))
    agent = _agent()
    tp = fp = fn = tn = 0
    rows = []
    try:
        for item in manifest:
            path = SAMPLES / item["file"]
            event, codes = (judge_legacy if legacy else judge_new)(agent, path)
            positive = item["label"] == "pos"
            if event and positive:
                tp += 1
                verdict = "TP"
            elif event:
                fp += 1
                verdict = "FP"
            elif positive:
                fn += 1
                verdict = "FN"
            else:
                tn += 1
                verdict = "TN"
            note = ""
            if not legacy and item.get("expect") and verdict == "TN" \
                    and item["expect"] not in codes:
                note = "  (expected %s)" % item["expect"]
            rows.append((verdict, item["case"], item["file"], ",".join(codes), note))
    finally:
        agent.close()
    total = len(manifest)
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    fp_1000 = fp * 1000.0 / total if total else 0.0
    if verbose:
        for r in rows:
            print("%-2s %-18s %-24s %s%s" % r)
    return {"docs": total, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(precision, 4), "recall": round(recall, 4),
            "fp_per_1000": round(fp_1000, 2)}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--record-baseline", action="store_true",
                    help="measure the legacy (2.5) detector and write baseline.json")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    if args.record_baseline:
        m = evaluate(legacy=True, verbose=not args.quiet)
        m["detector"] = "agent 2.5.0 ContentInspector.inspect_rich (pre CAKRA-39)"
        BASELINE.write_text(json.dumps(m, indent=1) + "\n", "utf-8")
        print("baseline:", json.dumps(m))
        return 0
    m = evaluate(verbose=not args.quiet)
    base = json.loads(BASELINE.read_text("utf-8"))
    print("baseline:", json.dumps({k: base[k] for k in ("precision", "recall", "fp_per_1000")}))
    print("current: ", json.dumps(m))
    failures = []
    if m["precision"] < PRECISION_MIN:
        failures.append("precision %.4f < %.2f" % (m["precision"], PRECISION_MIN))
    if m["fp_per_1000"] >= FP_PER_1000_MAX:
        failures.append("FP per 1000 docs %.2f >= %.1f" % (m["fp_per_1000"], FP_PER_1000_MAX))
    if m["recall"] < float(base["recall"]):
        failures.append("recall %.4f < baseline %.4f" % (m["recall"], float(base["recall"])))
    if failures:
        print("GATE FAILED: " + "; ".join(failures))
        return 1
    print("GATE PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
