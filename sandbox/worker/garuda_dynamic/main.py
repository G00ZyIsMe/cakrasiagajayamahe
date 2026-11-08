"""Never invoke on the host: requires the isolated dynamic container marker."""
import json
import os
import platform
import resource
import signal
import subprocess
import sys
import time
from pathlib import Path

from garuda_static.limits import DEFAULT
from .trace import DynamicStage, empty_stage, parse_trace


def execution_guard(data: bytes) -> str:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return "only native executable ELF files are supported"
    if data[4:6] != b"\x02\x01":
        return "only 64-bit little-endian ELF is supported; emulation is not enabled"
    machine = int.from_bytes(data[18:20], "little")
    expected = {"x86_64": 62, "aarch64": 183}.get(platform.machine())
    if machine != expected:
        return f"foreign/unsupported architecture {machine}; host={platform.machine()}; no emulation"
    if int.from_bytes(data[16:18], "little") not in {2, 3} or int.from_bytes(data[24:32], "little") == 0:
        return "ELF has no executable entry point"
    return ""


def run_sample(data: bytes) -> DynamicStage:
    reason = execution_guard(data)
    if reason:
        return empty_stage("skipped", reason)
    if os.getuid() == 0 or os.environ.get("GARUDA_DYNAMIC_CONTAINER") != "1" or not Path("/.dockerenv").exists():
        return empty_stage("error", "refusing execution outside non-root disposable worker")
    mounts = Path("/proc/mounts").read_text().splitlines()
    if not any(parts[1] == "/tmp" and parts[2] == "tmpfs" and "noexec" not in parts[3].split(",")
               for line in mounts if len(parts := line.split()) >= 4):
        return empty_stage("error", "sample execution requires executable /tmp tmpfs")
    sample = Path("/tmp/sample")
    sample.write_bytes(data)
    sample.chmod(0o700)
    resource.setrlimit(resource.RLIMIT_FSIZE, (2 * 1024 * 1024, 2 * 1024 * 1024))
    started = time.monotonic()
    # No shell, no fallback execution, no egress. The external container deadline
    # also removes descendants that escape the timeout process group.
    proc = subprocess.run(["timeout", "-k", "1", "10", "strace", "-f", "-qq",
                           "-e", "trace=all", "-s", "256", "-o", "/tmp/trace.log", str(sample)],
                          cwd="/tmp", stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=13, check=False,
                          env={"PATH": "/usr/bin:/bin", "HOME": "/tmp", "LANG": "C"})
    trace = Path("/tmp/trace.log")
    with trace.open("rb") as stream:
        raw = stream.read(2 * 1024 * 1024)
    stage = parse_trace(raw.decode("utf-8", "replace"))
    stage["truncated"] |= len(raw) >= 2 * 1024 * 1024
    stage["exit_code"] = proc.returncode
    stage["elapsed_ms"] = int((time.monotonic() - started) * 1000)
    if proc.returncode in {124, 137}:
        stage["status"], stage["reason"] = "timeout", "execution reached hard deadline"
    if not stage["parsed_syscalls"]:
        stage["status"], stage["reason"] = "error", "no syscall evidence; tracing unavailable or trace lost"
    return stage


def main() -> int:
    signal.alarm(18)
    try:
        data = sys.stdin.buffer.read(DEFAULT.max_sample + 1)
        stage = empty_stage("skipped", "sample too large") if len(data) > DEFAULT.max_sample else run_sample(data)
    except Exception as exc:  # Worker stage boundary: static result must survive.
        stage = empty_stage("error", f"{type(exc).__name__}: {exc}"[:300])
    print(json.dumps({"status": "ok", "analyzer": "garuda-dynamic", "profile": "dynamic-v1", "stages": {"dynamic": stage}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
