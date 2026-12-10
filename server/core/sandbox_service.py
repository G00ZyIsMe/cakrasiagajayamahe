"""Sandbox service — submit sample, run isolated disposable worker, store custody.

Isolation (cipher design): disposable container per job, network_mode=none, non-root,
read-only, cap_drop=ALL, no mounts/secrets, mem/cpu limits, 30s timeout. Sample in via
stdin, result out via stdout. Worker never touches vault/SQLite/SSH/network.
"""
from __future__ import annotations
import hashlib
import io
import json
import os
import subprocess
import tempfile
import time
import uuid

from . import events
from .sandbox_models import SandboxJob, SandboxResult

WORKER_IMAGE = "garuda-sandbox-worker:latest"
MAX_SAMPLE = 32 * 1024 * 1024
JOB_TIMEOUT = int(os.environ.get("JOB_TIMEOUT", "120"))
MAX_RESULT = 2 * 1024 * 1024


def _custody_hash(payload: dict) -> str:
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canon).hexdigest()


def _result_hash(result: dict) -> str:
    return "v2:" + _custody_hash({key: value for key, value in result.items()
                                 if key != "custody_hash"})


def submit_sample(data: bytes, filename: str, source: str = "ui",
                  submitted_by: str = "operator") -> dict:
    return submit_file(io.BytesIO(data or b""), filename, source, submitted_by)


def submit_file(fh, filename: str, source: str = "ui",
                submitted_by: str = "operator") -> dict:
    """Store sample + metadata, read in pieces. Returns job_id. Never executes."""
    # sample bytes live in a custody dir keyed by sha256 (content-addressed)
    cdir = os.path.join(events.DATA_DIR, "sandbox_samples")
    os.makedirs(cdir, mode=0o700, exist_ok=True)
    h256, h512, size = hashlib.sha256(), hashlib.sha512(), 0
    fd, tmp = tempfile.mkstemp(prefix=".upload-", dir=cdir)
    try:
        with os.fdopen(fd, "wb") as out:
            while chunk := fh.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_SAMPLE:
                    return {"ok": False, "error": f"sample exceeds {MAX_SAMPLE} bytes"}
                h256.update(chunk)
                h512.update(chunk)
                out.write(chunk)
        if not size:
            return {"ok": False, "error": "empty sample"}
        sha256 = h256.hexdigest()
        spath = os.path.join(cdir, sha256)
        if not os.path.exists(spath):
            os.chmod(tmp, 0o400)
            os.replace(tmp, spath)  # complete or not there at all
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    job_id = str(uuid.uuid4())
    job = SandboxJob(job_id=job_id, filename=filename[:256], size=size,
                     sha256=sha256, sha512=h512.hexdigest(), source=source,
                     submitted_by=submitted_by)
    events.insert("sandbox_jobs", **job.model_dump())
    events.audit("sandbox", "SANDBOX_SUBMIT", f"{filename} sha256={sha256[:16]} job={job_id[:8]} src={source}")
    return {"ok": True, "job_id": job_id, "sha256": sha256}


def run_analysis(job_id: str) -> dict:
    """Run isolated worker over the sample. Blocking (bounded by timeout)."""
    rows = events.rows("sandbox_jobs", order="ts DESC", limit=1, job_id=job_id)
    if not rows:
        return {"ok": False, "error": "job not found"}
    job = rows[0]
    sha256 = job["sha256"]
    import os
    spath = os.path.join(events.DATA_DIR, "sandbox_samples", sha256)
    if not os.path.exists(spath):
        return {"ok": False, "error": "sample artifact missing"}
    with open(spath, "rb") as f:
        data = f.read()
    with events.db() as c:
        # Re-analyze admission via ONE conditional UPDATE (atomic even without
        # the db() lock): the row only flips to 'running' if it wasn't already.
        cur = c.execute("UPDATE sandbox_jobs SET status='running' WHERE job_id=? AND status <> 'running'",
                        (job_id,))
        if cur.rowcount != 1:
            return {"ok": False, "error": "analysis already in progress"}

    cname = f"garuda-worker-{job_id[:12]}"
    cmd = ["docker", "run", "--rm", "-i",
           "--name", cname,
           "-e", f"GARUDA_WATCHDOG={JOB_TIMEOUT - 10}",
           "--network", "none", "--read-only",
           "--tmpfs", "/tmp:rw,noexec,nosuid,size=256m",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
           "--memory", "1g", "--cpus", "2", "--pids-limit", "64",
           "--user", "10001:10001",
           WORKER_IMAGE]
    try:
        proc = subprocess.run(cmd, input=data, capture_output=True, timeout=JOB_TIMEOUT)
        out = proc.stdout.decode("utf-8", "replace")[:MAX_RESULT]
        res = json.loads(out.strip().splitlines()[-1]) if out.strip() else {"status": "error", "detail": "no output"}
        if proc.returncode != 0 and res.get("status") != "error":
            res = {"status": "error", "detail": f"worker rc={proc.returncode}: {proc.stderr.decode('utf-8','replace')[:200]}"}
    except subprocess.TimeoutExpired:
        # TimeoutExpired kills only the `docker run` client, NOT the worker
        # container — a hung/DoS-ing sample would otherwise leak a 256MB/0.5-CPU
        # container per attempt. Force-remove the named worker. This cleanup can
        # itself raise (docker missing, nested timeout) and MUST NOT escape this
        # handler, or the job would be left stuck in 'running' below.
        try:
            subprocess.run(["docker", "rm", "-f", cname], capture_output=True, timeout=10, check=False)
        except Exception:
            pass
        res = {"status": "error", "detail": f"timeout {JOB_TIMEOUT}s"}
    except FileNotFoundError:
        res = {"status": "error", "detail": "docker not available on orchestrator host"}
    except Exception as e:
        res = {"status": "error", "detail": f"{type(e).__name__}: {e}"}

    from .sandbox_dynamic import analyze_dynamic
    res.setdefault("stages", {})["dynamic"] = analyze_dynamic(data, job_id, WORKER_IMAGE)
    ok = res.get("status") != "error"
    try:
        indicators = res.get("indicators", [])
        # VirusTotal cross-check (orchestrator-side, hash-only, no upload by default)
        from . import sandbox_vt
        vt = sandbox_vt.hash_lookup(sha256)
        beh_risk = res.get("stages", {}).get("behavior", {}).get("behavioral_risk", "low")
        merged = sandbox_vt.merge_verdict(vt, beh_risk, len(indicators))
        res.setdefault("stages", {})["virustotal"] = vt
        # static_verdict is a top-level key in the worker output but SandboxResult only
        # persists stages_json/indicators_json — fold it into stages so it survives to
        # get_result(). The v2 custody hash below covers these stored stages too.
        if isinstance(res.get("static_verdict"), dict):
            res["stages"]["static_verdict"] = res["static_verdict"]
        # AI enrichment is ASYNC (see _enrich_async): the LLM provider can take 30-45s,
        # so it must never block the deterministic verdict or trip on the worker path.
        # Persist the fast verdict now; the narrative is merged into stages_json later.
        from . import sandbox_ai
        res["final_verdict"] = merged["final_verdict"]
        res["verdict_confidence"] = merged["confidence"]
        payload = {"job_id": job_id, "sha256": sha256, "verdict": merged["final_verdict"],
                   "indicators": indicators, "filetype": res.get("file", {}).get("type", "DATA"),
                   "vt_positives": vt.get("positives", 0)}
        sres = SandboxResult(
            job_id=job_id, sha256=sha256,
            analyzer=res.get("analyzer", "garuda-static"), profile=res.get("profile", "static-v1"),
            verdict=merged["final_verdict"],
            indicators_json=json.dumps(indicators), stages_json=json.dumps(res.get("stages", {})),
            filetype=res.get("file", {}).get("type", "DATA"),
            elapsed_ms=res.get("elapsed_ms", 0), custody_hash=_custody_hash(payload),
            status="ok" if ok else "error", error="" if ok else res.get("detail", "")[:300])
        sres.custody_hash = _result_hash(sres.model_dump())
        events.insert("sandbox_results", **sres.model_dump())
        with events.db() as c:
            c.execute("UPDATE sandbox_jobs SET status=? WHERE job_id=?",
                      ("done" if ok else "error", job_id))
        events.audit("sandbox", "SANDBOX_ANALYZED",
                     f"job={job_id[:8]} sha256={sha256[:16]} verdict={sres.verdict} ind={len(indicators)}")
        try:
            sandbox_ai.enrich_async(job_id, res.get("stages", {}), indicators, sres.filetype, vt)
            print(f"[sandbox] enrich_async spawned job={job_id[:8]}")
        except Exception as e:
            print(f"[sandbox] enrich_async RAISED job={job_id[:8]}: {type(e).__name__}: {e}")
        return {"ok": True, "job_id": job_id, "verdict": sres.verdict,
                "indicators": len(indicators), "filetype": sres.filetype,
                "elapsed_ms": sres.elapsed_ms, "custody_hash": sres.custody_hash}
    except Exception as e:
        # Any failure above (VT lookup, verdict merge, DB insert) would otherwise
        # leave the job stuck in 'running', which the admission guard then treats
        # as "in progress" forever. Mark it error so the job is retryable.
        err = f"{type(e).__name__}: {e}"[:300]
        try:
            with events.db() as c:
                c.execute("UPDATE sandbox_jobs SET status='error' WHERE job_id=?", (job_id,))
        except Exception:
            pass
        return {"ok": False, "error": err}


def _merge_stage_into_result(job_id: str, stage_name: str, stage_value: dict) -> bool:
    """Atomically fold a late-arriving stage (ai_enrichment) into stored stages_json.

    Verify existing evidence before atomically updating its hash with the stage.
    """
    try:
        with events.db() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute(
                "SELECT * FROM sandbox_results WHERE job_id=? ORDER BY ts DESC LIMIT 1",
                (job_id,)).fetchone()
            if not row:
                return False
            result = dict(row)
            if not result["custody_hash"].startswith("v2:") or _result_hash(result) != result["custody_hash"]:
                return False
            stages = json.loads(result["stages_json"] or "{}")
            stages[stage_name] = stage_value
            result["stages_json"] = json.dumps(stages)
            c.execute("UPDATE sandbox_results SET stages_json=?, custody_hash=? WHERE job_id=?",
                      (result["stages_json"], _result_hash(result), job_id))
        return True
    except Exception as e:
        print(f"[sandbox] merge stage {stage_name} failed: {type(e).__name__}: {e}")
        return False


def get_result(job_id: str) -> dict:
    rows = events.rows("sandbox_results", order="ts DESC", limit=1, job_id=job_id)
    if not rows:
        return {"ok": False, "error": "result not found"}
    r = rows[0]
    r["indicators"] = json.loads(r.pop("indicators_json") or "[]")
    r["stages"] = json.loads(r.pop("stages_json") or "{}")
    return {"ok": True, "result": r}


def verify_custody(job_id: str) -> dict:
    """Recompute custody hash — prove result hasn't been tampered."""
    rows = events.rows("sandbox_results", order="ts DESC", limit=1, job_id=job_id)
    if not rows:
        return {"ok": False, "error": "result not found"}
    r = rows[0]
    vt_p = 0
    if r["custody_hash"].startswith("v2:"):
        recomputed = _result_hash(r)
        return {"ok": True, "job_id": job_id, "custody_match": recomputed == r["custody_hash"],
                "stored": r["custody_hash"], "recomputed": recomputed, "evidence_protected": True}
    try:
        vt_p = json.loads(r["stages_json"] or "{}").get("virustotal", {}).get("positives", 0)
    except Exception:
        vt_p = 0
    payload = {"job_id": r["job_id"], "sha256": r["sha256"], "verdict": r["verdict"],
               "indicators": json.loads(r["indicators_json"] or "[]"),
               "filetype": r["filetype"], "vt_positives": vt_p}
    recomputed = _custody_hash(payload)
    match = recomputed == r["custody_hash"]
    return {"ok": True, "job_id": job_id, "custody_match": match,
            "stored": r["custody_hash"], "recomputed": recomputed, "evidence_protected": False}


def list_jobs(limit: int = 30) -> dict:
    jobs = events.rows("sandbox_jobs", order="ts DESC", limit=limit)
    return {"ok": True, "jobs": jobs, "count": len(jobs)}
