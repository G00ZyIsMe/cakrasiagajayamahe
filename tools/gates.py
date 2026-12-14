#!/usr/bin/env python3
"""CAKRA-55: the two DLP detection gates, run locally (no CI).

    python3 tools/gates.py gate1            every commit / before merge (blocks merge)
    python3 tools/gates.py gate2            nightly + before release (blocks release)
    python3 tools/gates.py labels DIR       write labels JSON for a test dataset
    python3 tools/gates.py freeze-baseline  re-freeze recall after an intended change
                                            of the golden set (review the diff first)

Gate 1 = component gate. Runs the per-stage tests (extraction, validation,
context, scoring, dedup, path exclusion, reason-code coverage). No precision or
recall here.

Gate 2 = end-to-end gate. Runs the full pipeline on the locked golden set plus an
optional real test dataset (--dataset or CAKRA_GATE_DATASET) and checks:
precision >= 0.95, FP < 5 per 1000 docs, every passed score >= 0.90 (strong >= 0.97
recorded), golden recall not below the frozen baseline, golden set unchanged
(sha256 in recall_baseline.json), known production FPs stay negative, and every
reason code the agent produced shows up in /api/dlp/reasons (the "Alasan
keputusan" card).

Both gates write gateN.json + gateN.txt to --out, CAKRA_GATE_OUT, or
reports/gates/<timestamp>-gateN/ (git-ignored). Exit code 0 = passed, 1 = failed,
2 = usage error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GOLDEN = ROOT / "agent" / "python" / "tests_golden"
SAMPLES = GOLDEN / "samples"
MANIFEST = GOLDEN / "manifest.json"
# CAKRA_GATE_BASELINE: another baseline file (tests of the gate itself)
RECALL_BASELINE = Path(os.environ.get("CAKRA_GATE_BASELINE") or GOLDEN / "recall_baseline.json")
KNOWN_FPS = GOLDEN / "known_fps.json"
LABELS_NAME = "cakra-gate-labels.json"

PRECISION_MIN = 0.95
FP_PER_1000_MAX = 5.0          # strictly below
CONFIDENCE_MIN = 0.90
CONFIDENCE_STRONG = 0.97

GATE1_MODULES = ("server.core.tests.test_dlp_stages",
                 "server.core.tests.test_dlp_pipeline",
                 "server.core.tests.test_dlp_precision")
STAGES = ("extraction", "validation", "context", "scoring", "dedup", "exclusion",
          "reason")


# ── shared ──────────────────────────────────────────────────────────────────
def _now_stamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S")


def out_dir(arg: str | None, gate: str) -> Path:
    base = arg or os.environ.get("CAKRA_GATE_OUT") or ""
    if base:
        p = Path(base)
        # a parent dir gets a timestamped run folder, like the default
        p = p / ("%s-%s" % (_now_stamp(), gate)) if not arg else p
    else:
        p = ROOT / "reports" / "gates" / ("%s-%s" % (_now_stamp(), gate))
    p.mkdir(parents=True, exist_ok=True)
    return p


def _sha_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def golden_hash() -> dict:
    """sha256 over manifest.json and every file in samples/ (name + content).
    Any added, removed or edited sample changes it."""
    files = sorted(p for p in SAMPLES.iterdir() if p.is_file())
    h = hashlib.sha256()
    h.update(b"manifest.json\0" + _sha_file(MANIFEST).encode() + b"\n")
    for p in files:
        h.update(p.name.encode("utf-8") + b"\0" + _sha_file(p).encode() + b"\n")
    return {"sha256": h.hexdigest(), "files": len(files) + 1}


def _write(out: Path, gate: str, result: dict, summary: list[str]) -> None:
    (out / ("%s.json" % gate)).write_text(json.dumps(result, indent=1, ensure_ascii=False)
                                          + "\n", "utf-8")
    (out / ("%s.txt" % gate)).write_text("\n".join(summary) + "\n", "utf-8")


def _git_rev() -> str:
    try:
        return subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
                              capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception:  # noqa: BLE001
        return ""


# ── Gate 1 ──────────────────────────────────────────────────────────────────
LINE = re.compile(r"^(PASS|FAIL|ERROR|SKIP) (test_\w+)(.*)$")


def _stage_of(module: str, test: str) -> str:
    if module.endswith("test_dlp_stages"):
        part = test[len("test_"):].split("_", 1)[0]
        if part in STAGES:
            return part
        return "reason" if "reason" in test else "other"
    if module.endswith("test_dlp_precision"):
        return "server"
    return "pipeline"


def gate1(args) -> int:
    out = out_dir(args.out, "gate1")
    py = args.python or sys.executable
    env = dict(os.environ, PYTHONPATH=str(ROOT), CAKRA_GATE1="1")
    started = time.time()
    modules, tests = [], []
    for mod in GATE1_MODULES:
        log = out / (mod.rsplit(".", 1)[-1] + ".log")
        t0 = time.time()
        try:
            proc = subprocess.run([py, "-m", mod], cwd=str(ROOT), env=env,
                                  capture_output=True, text=True, timeout=args.timeout)
            text, code = proc.stdout + proc.stderr, proc.returncode
        except subprocess.TimeoutExpired as e:
            text = (e.stdout or "") if isinstance(e.stdout, str) else ""
            text, code = text + "\nTIMEOUT after %ss" % args.timeout, 124
        log.write_text(text, "utf-8")
        counts = {"PASS": 0, "FAIL": 0, "ERROR": 0, "SKIP": 0}
        for line in text.splitlines():
            m = LINE.match(line)
            if m:
                counts[m.group(1)] += 1
                tests.append({"module": mod.rsplit(".", 1)[-1], "test": m.group(2),
                              "stage": _stage_of(mod, m.group(2)), "result": m.group(1),
                              "detail": m.group(3).strip()[:300]})
        ok = code == 0 and counts["FAIL"] == 0 and counts["ERROR"] == 0 and counts["PASS"] > 0
        modules.append({"module": mod, "exit": code, "ok": ok, "seconds":
                        round(time.time() - t0, 1), **{k.lower(): v for k, v in counts.items()},
                        "log": log.name})
    by_stage: dict[str, dict] = {}
    for t in tests:
        s = by_stage.setdefault(t["stage"], {"pass": 0, "fail": 0, "skip": 0})
        key = {"PASS": "pass", "SKIP": "skip"}.get(t["result"], "fail")
        s[key] += 1
    missing = [s for s in STAGES if not by_stage.get(s, {}).get("pass")]
    failures = ["%s exit %s (%d fail)" % (m["module"], m["exit"], m["fail"] + m["error"])
                for m in modules if not m["ok"]]
    if missing:
        failures.append("stages without a passing test: " + ", ".join(missing))
    skips = [t for t in tests if t["result"] == "SKIP"]
    # test_golden_gate_passes skips on purpose in Gate 1 (it is Gate 2's job)
    env_skips = [t for t in skips if "Gate 2" not in t["detail"]]
    if args.strict and env_skips:
        failures.append("%d skipped tests (--strict)" % len(env_skips))
    passed = not failures
    result = {"gate": "gate1", "passed": passed, "failures": failures,
              "git": _git_rev(), "started": time.strftime("%Y-%m-%dT%H:%M:%S%z",
                                                          time.localtime(started)),
              "seconds": round(time.time() - started, 1), "python": py,
              "modules": modules, "stages": by_stage,
              "skipped": [{"test": t["test"], "detail": t["detail"]} for t in skips],
              "failed_tests": [t for t in tests if t["result"] in ("FAIL", "ERROR")]}
    summary = ["CAKRA Gate 1 (component) — %s" % ("PASSED" if passed else "FAILED"),
               "git %s · %s · %.1fs" % (result["git"], result["started"], result["seconds"])]
    for m in modules:
        summary.append("  %-40s %s  pass %d  fail %d  skip %d  (%.1fs)" % (
            m["module"].rsplit(".", 1)[-1], "OK  " if m["ok"] else "FAIL", m["pass"],
            m["fail"] + m["error"], m["skip"], m["seconds"]))
    summary.append("  stages: " + ", ".join("%s %d/%d" % (s, by_stage.get(s, {}).get("pass", 0),
                                                          sum(by_stage.get(s, {}).values()))
                                            for s in STAGES))
    for t in result["failed_tests"]:
        summary.append("  FAIL %s.%s %s" % (t["module"], t["test"], t["detail"]))
    for t in skips:
        summary.append("  SKIP %s %s" % (t["test"], t["detail"]))
    for f in failures:
        summary.append("  ✗ " + f)
    summary.append("artifact: %s" % out)
    _write(out, "gate1", result, summary)
    print("\n".join(summary))
    return 0 if passed else 1


# ── dataset labels ──────────────────────────────────────────────────────────
def dataset_files(root: Path) -> list[Path]:
    """Documents of a test dataset: regular files, not hidden, not starting with
    "_" (generators, notes), not the labels file, no scripts."""
    out = []
    for p in sorted(root.iterdir()):
        if not p.is_file() or p.is_symlink() or p.name.startswith((".", "_")):
            continue
        if p.name == LABELS_NAME or p.suffix.lower() in (".py", ".sh", ".ps1", ".bat"):
            continue
        out.append(p)
    return out


def derive_label(name: str) -> str:
    return "neg" if name.lower().startswith("negative") else "pos"


def write_labels(root: Path, keep_baseline: dict | None = None) -> dict:
    files = [{"file": p.name, "label": derive_label(p.name), "sha256": _sha_file(p)}
             for p in dataset_files(root)]
    labels = {"version": 1, "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
              "rule": "file name starts with 'negative' = neg (no detection), else pos",
              "files": files}
    if keep_baseline:
        labels["baseline"] = keep_baseline
    (root / LABELS_NAME).write_text(json.dumps(labels, indent=1) + "\n", "utf-8")
    return labels


def load_labels(root: Path) -> tuple[dict, list[str]]:
    """Labels next to the dataset; written from file names on the first run."""
    notes = []
    path = root / LABELS_NAME
    if not path.exists():
        labels = write_labels(root)
        notes.append("labels written from file names: %s" % path)
        return labels, notes
    labels = json.loads(path.read_text("utf-8"))
    known = {f["file"]: f for f in labels.get("files") or []}
    for p in dataset_files(root):
        f = known.get(p.name)
        if not f:
            notes.append("unlabelled file ignored: %s (run: tools/gates.py labels %s)"
                         % (p.name, root))
        elif f.get("sha256") and f["sha256"] != _sha_file(p):
            notes.append("file changed since labelling: %s" % p.name)
    return labels, notes


def cmd_labels(args) -> int:
    root = Path(args.dir).expanduser().resolve()
    if not root.is_dir():
        print("not a directory: %s" % root)
        return 2
    old = {}
    if (root / LABELS_NAME).exists():
        old = json.loads((root / LABELS_NAME).read_text("utf-8")).get("baseline") or {}
    labels = write_labels(root, old or None)
    for f in labels["files"]:
        print("%-4s %s" % (f["label"], f["file"]))
    print("written: %s" % (root / LABELS_NAME))
    return 0


# ── Gate 2 ──────────────────────────────────────────────────────────────────
def _setup_env() -> Path:
    """Gate 2 runs the panel in-process on a throw-away DATA_DIR."""
    data = Path(tempfile.mkdtemp(prefix="cakra-gate2-"))
    os.environ["DATA_DIR"] = str(data / "panel")
    os.environ.setdefault("GARUDA_ADMIN_PASSWORD", "Gate2-" + hashlib.sha256(
        str(data).encode()).hexdigest()[:16] + "#a")
    os.environ.setdefault("GARUDA_DEMO_MODE", "1")
    sys.path.insert(0, str(ROOT))
    sys.path.insert(0, str(ROOT / "agent" / "python"))
    return data


def _judge(agent, path: Path) -> dict:
    """One document through scope, extraction, validation, context and score
    with the shipped agent config."""
    import dlp_detect
    hit = dlp_detect.scope_check(agent.config, str(path))
    if hit:
        return {"passed": False, "score": None, "reason_codes": [hit[0]], "strength": ""}
    finding = agent._inspect({"path": str(path), "text": None, "dest_type": "local"})
    d = (finding or {}).get("decision") or {"passed": False, "reason_codes": ["NO_MATCH"]}
    return {"passed": bool(d.get("passed")), "score": d.get("score"),
            "reason_codes": list(d.get("reason_codes") or []),
            "strength": d.get("strength") or ""}


def _metrics(rows: list[dict]) -> dict:
    tp = sum(1 for r in rows if r["verdict"] == "TP")
    fp = sum(1 for r in rows if r["verdict"] == "FP")
    fn = sum(1 for r in rows if r["verdict"] == "FN")
    tn = sum(1 for r in rows if r["verdict"] == "TN")
    n = len(rows)
    return {"docs": n, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(tp / (tp + fp), 4) if tp + fp else 1.0,
            "recall": round(tp / (tp + fn), 4) if tp + fn else 1.0,
            "fp_per_1000": round(fp * 1000.0 / n, 2) if n else 0.0}


def _verdict(passed: bool, label: str) -> str:
    if passed:
        return "TP" if label == "pos" else "FP"
    return "FN" if label == "pos" else "TN"


def evaluate_sets(dataset: Path | None) -> tuple[list[dict], dict]:
    """Rows for every golden + dataset document, plus the config thresholds."""
    from agent.python.tests_golden import gate as golden_gate
    agent = golden_gate._agent()
    rows = []
    try:
        cfg = {"confidence_min": float(agent.detector.min),
               "confidence_strong": float(agent.detector.strong)}
        for item in json.loads(MANIFEST.read_text("utf-8")):
            d = _judge(agent, SAMPLES / item["file"])
            rows.append({"set": "golden", "file": item["file"], "case": item["case"],
                         "label": item["label"], "verdict": _verdict(d["passed"], item["label"]),
                         **d})
        if dataset is not None:
            labels, _notes = load_labels(dataset)
            for f in labels.get("files") or []:
                p = dataset / f["file"]
                if not p.is_file():
                    continue
                d = _judge(agent, p)
                rows.append({"set": "dataset", "file": f["file"], "case": f.get("case", ""),
                             "label": f["label"], "known_fp": bool(f.get("known_fp")),
                             "verdict": _verdict(d["passed"], f["label"]), **d})
    finally:
        agent.close()
    return rows, cfg


def dashboard_proof(docs: list[Path]) -> dict:
    """Scan the documents with the real agent (local vector), capture the exact
    payloads the shipper sends, replay them to POST /api/dlp/ingest, then read
    GET /api/dlp/reasons (the "Alasan keputusan" card) and compare."""
    from server.core.tests import test_python_agent_flow as flow  # sets DATA_DIR
    from server.core import auth, dlp, dlp_playbooks, events, secure_audit, siem, soar
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    siem.init_db()
    soar.init_db()
    dlp.init_db()
    dlp_playbooks.init_db()
    from starlette.testclient import TestClient
    from server import app as appmod
    client = TestClient(appmod.app)

    box = flow.Box({"decision_stats_interval": 0})
    payloads = []
    _CLEANUP.extend([flow.TMP, Path(os.environ["DATA_DIR"])])
    try:
        box.agent.shipper._request = (
            lambda method, path, payload=None, timeout=None:
            (payloads.append(json.loads(json.dumps(payload))) if payload else None,
             (True, 200, "{}"))[1])
        for i, src in enumerate(docs):
            # unique names: golden and dataset may both have e.g. data.xlsx
            shutil.copy2(src, box.docs / ("%02d-%s" % (i, src.name)))
        box.scan(vectors=["local"])
    finally:
        box.close()
    local_events: dict[str, int] = {}
    local_drops: dict[str, int] = {}
    sent_paths = []
    for p in payloads:
        for ev in p.get("events") or []:
            sent_paths.append(Path(ev.get("path", "")).name.split("-", 1)[-1])
            for c in ev.get("reason_codes") or []:
                local_events[c] = local_events.get(c, 0) + 1
        for c, n in ((p.get("decision_stats") or {}).get("counts") or {}).items():
            local_drops[c] = local_drops.get(c, 0) + int(n)

    # CAKRA-53: an endpoint token belongs to one PC, so bind it to the PC name
    # the real agent wrote into its payloads (this box's host name).
    from server.core import dlp_token_bind
    pc = next((h for p in payloads for h in dlp_token_bind.claims(
        "", p.get("events"), p.get("decision_stats"))), "") or "GATE2-PC"
    tok = dlp.create_ingest_token("endpoint", "gate2", actor="gate2", host=pc)["token"]
    accepted = 0
    ingest_errors = []
    for p in payloads:
        r = client.post("/api/dlp/ingest", json=p,
                        headers={"X-DLP-Token": tok, "X-Cakra-Host": pc})
        if r.status_code != 200:
            ingest_errors.append("HTTP %s" % r.status_code)
            continue
        accepted += int(r.json().get("accepted") or 0)
    name = "gate2-auditor"
    if not auth.get_user_by_username(name):
        auth.create_user(name, "Gate2#" + hashlib.sha256(os.urandom(16)).hexdigest()[:20],
                         "auditor", actor="gate2")
    head = {"Authorization": "Bearer "
            + auth.create_session(auth.get_user_by_username(name))["token"]}
    r = client.get("/api/dlp/reasons?period=24h", headers=head)
    shown = {x["code"]: x for x in (r.json().get("reasons") or [])} if r.status_code == 200 \
        else {}
    missing = []
    for c, n in local_events.items():
        if shown.get(c, {}).get("events", 0) < n:
            missing.append("%s events %d, API %d" % (c, n, shown.get(c, {}).get("events", 0)))
    for c, n in local_drops.items():
        if shown.get(c, {}).get("drops", 0) < n:
            missing.append("%s drops %d, API %d" % (c, n, shown.get(c, {}).get("drops", 0)))
    sent = sum(len(p.get("events") or []) for p in payloads)
    return {"api_status": r.status_code, "payloads": len(payloads), "events_sent": sent,
            "events_accepted": accepted, "ingest_errors": ingest_errors,
            "codes_local_events": local_events, "codes_local_drops": local_drops,
            "codes_api": {c: {"events": v["events"], "drops": v["drops"]}
                          for c, v in sorted(shown.items())},
            "missing_in_api": missing, "sent_files": sorted(sent_paths)}


_CLEANUP: list[Path] = []


def gate2(args) -> int:
    started = time.time()
    tmp = _setup_env()
    out = out_dir(args.out, "gate2")
    failures, warnings = [], []
    dataset = args.dataset or os.environ.get("CAKRA_GATE_DATASET") or ""
    ds_path = Path(dataset).expanduser().resolve() if dataset else None
    ds_info = None
    if ds_path is not None:
        if not ds_path.is_dir():
            print("dataset not found: %s" % ds_path)
            return 2
        labels, notes = load_labels(ds_path)
        warnings.extend(notes)
        h = hashlib.sha256()
        for f in labels.get("files") or []:
            h.update(("%s\0%s\0%s\n" % (f["file"], f["label"], f.get("sha256", ""))).encode())
        ds_info = {"path": str(ds_path), "labels": str(ds_path / LABELS_NAME),
                   "files": len(labels.get("files") or []), "sha256": h.hexdigest(),
                   "baseline": labels.get("baseline") or None}
    elif args.require_dataset:
        failures.append("no test dataset (--dataset or CAKRA_GATE_DATASET)")
    else:
        warnings.append("no test dataset given: golden set only")

    # 1. golden set locked
    gh = golden_hash()
    base = json.loads(RECALL_BASELINE.read_text("utf-8")) if RECALL_BASELINE.exists() else {}
    if not base:
        failures.append("no frozen baseline (%s): run tools/gates.py freeze-baseline"
                        % RECALL_BASELINE.name)
    elif base.get("golden_sha256") != gh["sha256"]:
        failures.append("golden set changed (sha256 %s, baseline frozen on %s); review it, "
                        "then run tools/gates.py freeze-baseline"
                        % (gh["sha256"][:12], str(base.get("golden_sha256", ""))[:12]))

    # 2. full pipeline per document
    rows, cfg = evaluate_sets(ds_path)
    golden = [r for r in rows if r["set"] == "golden"]
    data_rows = [r for r in rows if r["set"] == "dataset"]
    m_all, m_golden = _metrics(rows), _metrics(golden)
    m_data = _metrics(data_rows) if data_rows else None
    if m_all["precision"] < PRECISION_MIN:
        failures.append("precision %.4f < %.2f" % (m_all["precision"], PRECISION_MIN))
    if m_all["fp_per_1000"] >= FP_PER_1000_MAX:
        failures.append("FP per 1000 docs %.2f >= %.1f" % (m_all["fp_per_1000"],
                                                            FP_PER_1000_MAX))
    if base and m_golden["recall"] < float(base.get("recall", 1.0)):
        failures.append("golden recall %.4f < frozen baseline %.4f"
                        % (m_golden["recall"], float(base["recall"])))
    ds_base = (ds_info or {}).get("baseline") or {}
    if m_data and ds_base.get("recall") is not None and m_data["recall"] < float(ds_base["recall"]):
        failures.append("dataset recall %.4f < dataset baseline %.4f"
                        % (m_data["recall"], float(ds_base["recall"])))
    if m_data and m_data["fn"]:
        warnings.append("dataset misses (FN): " + ", ".join(
            "%s %s" % (r["file"], ",".join(r["reason_codes"])) for r in data_rows
            if r["verdict"] == "FN"))

    # 3. confidence
    scores = [float(r["score"]) for r in rows if r["passed"] and r["score"] is not None]
    low = [r["file"] for r in rows if r["passed"] and (r["score"] is None
                                                       or float(r["score"]) < CONFIDENCE_MIN)]
    if cfg["confidence_min"] < CONFIDENCE_MIN:
        failures.append("shipped confidence_min %.2f < %.2f" % (cfg["confidence_min"],
                                                                 CONFIDENCE_MIN))
    if low:
        failures.append("passed below confidence %.2f: %s" % (CONFIDENCE_MIN, ", ".join(low)))
    conf = {"config": cfg, "passed_docs": len(scores),
            "min_score": min(scores) if scores else None,
            "strong": sum(1 for s in scores if s >= CONFIDENCE_STRONG),
            "normal": sum(1 for s in scores if s < CONFIDENCE_STRONG)}

    # 4. known production FPs
    known = json.loads(KNOWN_FPS.read_text("utf-8")) if KNOWN_FPS.exists() else []
    by_file = {(r["set"], r["file"]): r for r in rows}
    kfp = []
    for k in known:
        r = by_file.get(("golden", k["file"]))
        kfp.append({"file": k["file"], "case": k.get("case", ""), "set": "golden",
                    "ok": bool(r) and not r["passed"],
                    "codes": r["reason_codes"] if r else ["MISSING"]})
    for r in data_rows:
        if r.get("known_fp") or r["label"] == "neg":
            kfp.append({"file": r["file"], "case": r.get("case", ""), "set": "dataset",
                        "ok": not r["passed"], "codes": r["reason_codes"]})
    bad = [k for k in kfp if not k["ok"]]
    if not known:
        failures.append("no known production FPs listed (%s)" % KNOWN_FPS.name)
    if bad:
        failures.append("known FPs detected again: " + ", ".join(
            "%s/%s" % (k["set"], k["file"]) for k in bad))

    # 5. reason codes reach the dashboard API
    docs = [SAMPLES / r["file"] for r in golden] + [ds_path / r["file"] for r in data_rows]
    try:
        dash = dashboard_proof(docs)
    except Exception as e:  # noqa: BLE001
        dash = {"error": "%s: %s" % (type(e).__name__, e)}
    if dash.get("error"):
        failures.append("dashboard proof crashed: " + dash["error"])
    else:
        if dash["api_status"] != 200:
            failures.append("/api/dlp/reasons HTTP %s" % dash["api_status"])
        if dash["ingest_errors"]:
            failures.append("ingest refused: " + ", ".join(dash["ingest_errors"]))
        if dash["events_accepted"] != dash["events_sent"]:
            failures.append("ingest accepted %d of %d events" % (dash["events_accepted"],
                                                                 dash["events_sent"]))
        if dash["missing_in_api"]:
            failures.append("reason codes missing in 'Alasan keputusan' API: "
                            + "; ".join(dash["missing_in_api"]))
        if not dash["codes_local_events"] and not dash["codes_local_drops"]:
            failures.append("agent produced no reason codes")
        want = sorted(r["file"] for r in rows if r["passed"])
        if dash["sent_files"] != want:
            failures.append("agent scan and pipeline disagree: scan sent %s, pipeline "
                            "passed %s" % (dash["sent_files"], want))

    passed = not failures
    result = {
        "gate": "gate2", "passed": passed, "failures": failures, "warnings": warnings,
        "git": _git_rev(),
        "started": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(started)),
        "seconds": round(time.time() - started, 1),
        "thresholds": {"precision_min": PRECISION_MIN, "fp_per_1000_max_exclusive":
                       FP_PER_1000_MAX, "confidence_min": CONFIDENCE_MIN,
                       "confidence_strong": CONFIDENCE_STRONG},
        "golden_set": {"version_sha256": gh["sha256"], "files": gh["files"],
                       "baseline_sha256": base.get("golden_sha256"),
                       "baseline_recall": base.get("recall"), "locked": bool(base) and
                       base.get("golden_sha256") == gh["sha256"]},
        "dataset": ds_info,
        "metrics": {"all": m_all, "golden": m_golden, "dataset": m_data},
        "confidence": conf, "known_fps": kfp, "dashboard": dash,
        "documents": [{k: r.get(k) for k in ("set", "file", "case", "label", "verdict",
                                             "reason_codes", "score", "strength")}
                      for r in rows],
    }
    summary = [
        "CAKRA Gate 2 (end-to-end) — %s" % ("PASSED" if passed else "FAILED"),
        "git %s · %s · %.1fs" % (result["git"], result["started"], result["seconds"]),
        "golden set %s (%d files) %s" % (gh["sha256"][:16], gh["files"],
                                         "locked" if result["golden_set"]["locked"]
                                         else "NOT MATCHING BASELINE"),
        "dataset    %s" % (("%s (%d files, labels %s)" % (ds_info["path"], ds_info["files"],
                                                          ds_info["sha256"][:12]))
                            if ds_info else "none"),
        "all        docs %(docs)d  TP %(tp)d  FP %(fp)d  FN %(fn)d  TN %(tn)d  "
        "precision %(precision).4f  recall %(recall).4f  FP/1000 %(fp_per_1000).2f" % m_all,
        "golden     recall %.4f (frozen baseline %s)" % (m_golden["recall"],
                                                         base.get("recall", "—")),
    ]
    if m_data:
        summary.append("dataset    docs %(docs)d  TP %(tp)d  FP %(fp)d  FN %(fn)d  TN %(tn)d  "
                       "precision %(precision).4f  recall %(recall).4f" % m_data)
    summary.append("confidence min score %s · strong (>=0.97) %d · normal %d · config %.2f/%.2f"
                   % (conf["min_score"], conf["strong"], conf["normal"],
                      cfg["confidence_min"], cfg["confidence_strong"]))
    summary.append("known FPs  %d/%d stay negative" % (len(kfp) - len(bad), len(kfp)))
    if not dash.get("error"):
        summary.append("dashboard  %d events sent, %d accepted; codes in API: %s"
                       % (dash["events_sent"], dash["events_accepted"],
                          ", ".join(sorted(dash["codes_api"])) or "—"))
    for r in rows:
        if r["verdict"] in ("FP", "FN"):
            summary.append("  %s %s/%s %s" % (r["verdict"], r["set"], r["file"],
                                             ",".join(r["reason_codes"])))
    for w in warnings:
        summary.append("  ! " + w)
    for f in failures:
        summary.append("  ✗ " + f)
    summary.append("artifact: %s" % out)
    _write(out, "gate2", result, summary)
    print("\n".join(summary))
    for p in [tmp, *_CLEANUP]:
        if str(p).startswith(tempfile.gettempdir()):
            shutil.rmtree(p, ignore_errors=True)
    _CLEANUP.clear()
    return 0 if passed else 1


def freeze_baseline(args) -> int:
    """Measure the current detector on the golden set and freeze recall + hash.
    With --dataset, also freeze the dataset recall into its labels file."""
    _setup_env()
    ds = args.dataset or os.environ.get("CAKRA_GATE_DATASET") or ""
    ds_path = Path(ds).expanduser().resolve() if ds else None
    rows, _cfg = evaluate_sets(ds_path)
    m = _metrics([r for r in rows if r["set"] == "golden"])
    gh = golden_hash()
    old = json.loads(RECALL_BASELINE.read_text("utf-8")) if RECALL_BASELINE.exists() else {}
    base = {"golden_sha256": gh["sha256"], "golden_files": gh["files"],
            "recall": m["recall"], "precision": m["precision"], "docs": m["docs"],
            "tp": m["tp"], "fn": m["fn"], "frozen": time.strftime("%Y-%m-%d"),
            "git": _git_rev(), "note": args.note or old.get("note") or ""}
    RECALL_BASELINE.write_text(json.dumps(base, indent=1) + "\n", "utf-8")
    print("golden baseline:", json.dumps(base))
    if ds_path is not None:
        md = _metrics([r for r in rows if r["set"] == "dataset"])
        labels = json.loads((ds_path / LABELS_NAME).read_text("utf-8"))
        labels["baseline"] = {"recall": md["recall"], "frozen": time.strftime("%Y-%m-%d"),
                              "git": _git_rev()}
        (ds_path / LABELS_NAME).write_text(json.dumps(labels, indent=1) + "\n", "utf-8")
        print("dataset baseline:", json.dumps(labels["baseline"]))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="CAKRA DLP gates (CAKRA-55)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g1 = sub.add_parser("gate1", help="component gate, before merge")
    g1.add_argument("--out", help="artifact dir (default reports/gates/<ts>-gate1)")
    g1.add_argument("--python", help="Python for the test modules (default: this one)")
    g1.add_argument("--timeout", type=int, default=900, help="seconds per module")
    g1.add_argument("--strict", action="store_true", help="skipped tests fail the gate")
    g2 = sub.add_parser("gate2", help="end-to-end gate, nightly and before release")
    g2.add_argument("--out", help="artifact dir (default reports/gates/<ts>-gate2)")
    g2.add_argument("--dataset", help="real test dataset dir (or CAKRA_GATE_DATASET)")
    g2.add_argument("--require-dataset", action="store_true",
                    help="fail when no dataset is given (use on the nightly server)")
    lb = sub.add_parser("labels", help="write labels JSON next to a dataset")
    lb.add_argument("dir")
    fb = sub.add_parser("freeze-baseline", help="re-freeze golden recall + hash")
    fb.add_argument("--dataset", help="also freeze this dataset's recall")
    fb.add_argument("--note", help="why the baseline changed")
    args = ap.parse_args(argv)
    return {"gate1": gate1, "gate2": gate2, "labels": cmd_labels,
            "freeze-baseline": freeze_baseline}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
