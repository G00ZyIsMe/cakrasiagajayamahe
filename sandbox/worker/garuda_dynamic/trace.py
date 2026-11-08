"""Bounded best-effort strace parsing; attempts are not successful actions."""
import re
from collections import Counter
from typing import TypedDict


class NetworkAttempt(TypedDict):
    addr: str
    port: int
    proto: str
    syscall: str
    result: str


class Process(TypedDict):
    pid: int
    parent_pid: int | None


class DynamicStage(TypedDict):
    status: str
    reason: str
    syscalls: dict[str, int]
    files_opened: list[str]
    files_written: list[str]
    network_attempts: list[NetworkAttempt]
    dns_attempts: list[NetworkAttempt]
    execve: list[str]
    persistence_paths: list[str]
    processes: list[Process]
    parsed_syscalls: int
    truncated: bool
    exit_code: int | None
    elapsed_ms: int


def empty_stage(status: str, reason: str = "") -> DynamicStage:
    return DynamicStage(status=status, reason=reason, syscalls={}, files_opened=[],
                        files_written=[], network_attempts=[], dns_attempts=[],
                        execve=[], persistence_paths=[], processes=[],
                        parsed_syscalls=0, truncated=False, exit_code=None, elapsed_ms=0)


def parse_trace(text: str) -> DynamicStage:
    stage = empty_stage("ok")
    counts: Counter[str] = Counter()
    processes: dict[int, int | None] = {}
    sockets: dict[tuple[int, int], str] = {}
    pending: dict[int, str] = {}
    for line in text.splitlines():
        match = re.match(r"\s*(\d+)\s+(.*)", line)
        if not match:
            continue
        pid, call = int(match[1]), match[2]
        if "<unfinished ...>" in call:
            pending[pid] = call.split("<unfinished ...>")[0]
            continue
        if call.startswith("<... "):
            prefix = pending.pop(pid, "")
            call = prefix + call.split("resumed>", 1)[-1]
        parsed = re.match(r"(\w+)\((.*)\)\s+=\s+(.*)", call)
        if not parsed:
            continue
        if stage["parsed_syscalls"] >= 5000:
            stage["truncated"] = True
            break
        name, args, result = parsed.groups()
        counts[name] += 1
        stage["parsed_syscalls"] += 1
        if len(processes) < 64:
            processes.setdefault(pid, None)
        quoted = re.search(r'"((?:\\.|[^"\\])*)"', args)
        path = quoted[1] if quoted else ""
        if name in {"open", "openat", "openat2", "creat"} and path:
            if len(stage["files_opened"]) < 512 and path not in stage["files_opened"]:
                stage["files_opened"].append(path)
            writing = name == "creat" or any(flag in args for flag in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC"))
            if writing and len(stage["files_written"]) < 512 and path not in stage["files_written"]:
                stage["files_written"].append(path)
                if any(marker in path for marker in ("/cron", "/systemd/", "/init.d/", "/.ssh/", "/.config/autostart", "/ld.so.preload")):
                    stage["persistence_paths"].append(path)
        if name in {"execve", "execveat"} and len(stage["execve"]) < 256:
            stage["execve"].append(args[:1024])
        if name == "socket" and result.isdigit():
            sockets[(pid, int(result))] = "udp" if "SOCK_DGRAM" in args else "tcp" if "SOCK_STREAM" in args else "unknown"
        if name in {"connect", "sendto", "sendmsg"} and len(stage["network_attempts"]) < 256:
            address = re.search(r'(?:inet_addr\("|inet_pton\(AF_INET6, ")([^" ]+)', args)
            port = re.search(r'sin6?_port=htons\((\d+)\)', args)
            fd = re.match(r"(\d+)", args)
            if address and port:
                attempt = NetworkAttempt(addr=address[1], port=int(port[1]),
                                         proto=sockets.get((pid, int(fd[1])), "unknown") if fd else "unknown",
                                         syscall=name, result=result[:160])
                stage["network_attempts"].append(attempt)
                if attempt["port"] == 53:
                    stage["dns_attempts"].append(attempt)
        if name in {"clone", "clone3", "fork", "vfork"} and result.isdigit() and len(processes) < 64:
            processes[int(result)] = pid
    stage["syscalls"] = dict(counts)
    stage["processes"] = [Process(pid=pid, parent_pid=parent) for pid, parent in processes.items()]
    return stage
