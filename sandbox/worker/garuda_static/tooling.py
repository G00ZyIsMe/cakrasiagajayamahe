from __future__ import annotations

import os
import signal
import selectors
import shutil
import subprocess
import time
from pathlib import Path
from typing import Literal, TypedDict


class ToolResult(TypedDict):
    status: Literal["ok", "timeout", "error", "unavailable"]
    rc: int | None
    stdout: str
    stderr: str
    elapsed_ms: int
    truncated: bool

_counter = 0


def available(tool: str) -> bool:
    return bool(tool) and shutil.which(tool) is not None


def materialize(data: bytes) -> str:
    global _counter
    _counter += 1
    path = f"/tmp/garuda_sample_{os.getpid()}_{_counter}"
    with open(path, "xb") as handle:
        handle.write(data)
    return path


def cleanup(path: str) -> None:
    try:
        Path(path).unlink(missing_ok=True)
    except OSError:
        pass


def run_tool(argv: list[str], timeout_s: float = 30, max_out: int = 2_000_000) -> ToolResult:
    started = time.monotonic()
    base: ToolResult = {"status": "error", "rc": None, "stdout": "", "stderr": "",
            "elapsed_ms": 0, "truncated": False}
    if not argv or not available(argv[0]):
        base["status"] = "unavailable"
        base["elapsed_ms"] = int((time.monotonic() - started) * 1000)
        return base
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
           "HOME": "/tmp", "LANG": "C.UTF-8"}
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=env, start_new_session=True)
        buffers = {"stdout": bytearray(), "stderr": bytearray()}
        remaining = max(0, max_out)
        deadline = time.monotonic() + max(0, timeout_s)
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
            selector.register(proc.stderr, selectors.EVENT_READ, "stderr")
            while selector.get_map():
                if time.monotonic() >= deadline:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    base["status"] = "timeout"
                    break
                for key, _ in selector.select(min(0.1, max(0, deadline - time.monotonic()))):
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    base["truncated"] |= len(chunk) > remaining
                    buffers[key.data].extend(chunk[:remaining])
                    remaining -= min(remaining, len(chunk))
            if base["status"] != "timeout":
                try:
                    proc.wait(timeout=max(0.001, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    base["status"] = "timeout"
            proc.wait()
        proc.stdout.close()
        proc.stderr.close()
        base["rc"] = proc.returncode
        if base["status"] != "timeout":
            base["status"] = "ok" if proc.returncode == 0 else "error"
        for stream, content in buffers.items():
            base[stream] = content.decode("utf-8", "replace")
    except (OSError, ValueError):
        base["status"] = "error"
    base["elapsed_ms"] = int((time.monotonic() - started) * 1000)
    return base
