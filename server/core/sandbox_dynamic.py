"""Failure-isolated second container; never execute submitted bytes on host."""
import json
import os
import subprocess


def analyze_dynamic(data: bytes, job_id: str, image: str) -> dict:
    if os.getenv("SANDBOX_DYNAMIC", "0") != "1":
        return {"status": "skipped", "reason": "SANDBOX_DYNAMIC is disabled"}
    if data[:4] != b"\x7fELF":
        return {"status": "skipped", "reason": "only native executable ELF is supported"}
    name = f"garuda-dynamic-{job_id[:12]}"
    command = ["docker", "run", "--rm", "-i", "--name", name,
               "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=64m",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "--memory", "256m", "--cpus", "0.5", "--pids-limit", "64",
               "--user", "10001:10001", "--env", "GARUDA_DYNAMIC_CONTAINER=1",
               "--entrypoint", "python3", image, "-m", "garuda_dynamic.main"]
    try:
        proc = subprocess.run(command, input=data, capture_output=True, timeout=22, check=False)
        if len(proc.stdout) > 2 * 1024 * 1024:
            return {"status": "error", "reason": "dynamic output exceeds limit"}
        if proc.returncode:
            return {"status": "error", "reason": f"dynamic worker exited {proc.returncode}"}
        return json.loads(proc.stdout.decode("utf-8").strip().splitlines()[-1])["stages"]["dynamic"]
    except Exception as exc:  # Independent stage must never discard static findings.
        return {"status": "error", "reason": f"{type(exc).__name__}: {exc}"[:300]}
    finally:
        try:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=5, check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass
