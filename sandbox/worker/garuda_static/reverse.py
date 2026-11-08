"""Reverse engineering — disassembly + symbol/syscall analysis via host binutils.

Runs objdump/readelf/nm on a COPY of the sample in an isolated temp dir. Bounded
output, timeout-guarded. Extracts: dynamic symbols, imported functions (network/
file/exec/persistence), PLT calls. Never executes the sample.

Two deeper passes beyond plain import listing:
  - Syscall RESOLUTION: pairs `mov eax,imm` with the following `syscall` to name
    WHICH syscalls are used (connect/execve/ptrace), not just how many. Statically-
    linked binaries (Go, musl) bypass libc imports — raw syscalls are their only
    fingerprint.
  - Embedded-payload scan (binwalk-style): magic-byte scan past the outer header
    finds appended/dropped payloads — ZIP/GZIP/XZ archives, nested ELF/PE, scripts.
"""
import os
import re
import struct
import subprocess
import tempfile
from .limits import AnalysisLimits, DEFAULT

_NET_FUNCS = {"socket", "connect", "send", "recv", "bind", "listen", "accept",
              "getaddrinfo", "gethostbyname", "curl_easy_perform", "http_connect"}
_EXEC_FUNCS = {"execve", "execvp", "system", "popen", "fork", "vfork", "clone"}
_FILE_FUNCS = {"open", "fopen", "read", "write", "unlink", "rename", "chmod"}
_PRIV_FUNCS = {"setuid", "setgid", "seteuid", "capset", "ptrace"}
_PERSIST = {"crontab", "systemctl", "atexit"}

# x86_64 syscall table — the security-relevant subset. Static Go/musl binaries
# issue these directly (mov eax,NR; syscall) with no import table to read.
_SYSCALL64 = {
    0: "read", 1: "write", 2: "open", 3: "close", 9: "mmap", 10: "mprotect",
    12: "brk", 16: "ioctl", 39: "getpid", 41: "socket", 42: "connect",
    43: "accept", 44: "sendto", 45: "recvfrom", 49: "bind", 50: "listen",
    56: "clone", 57: "fork", 59: "execve", 60: "exit", 62: "kill",
    82: "rename", 84: "rmdir", 87: "unlink", 90: "chmod", 92: "chown",
    97: "getrlimit", 101: "ptrace", 102: "getuid", 104: "getgid",
    105: "setuid", 106: "setgid", 107: "geteuid", 110: "getppid",
    157: "prctl", 158: "arch_prctl", 165: "mount", 166: "umount2",
    186: "gettid", 200: "tkill", 202: "futex", 218: "set_tid_address",
    231: "exit_group", 257: "openat", 262: "newfstatat", 263: "unlinkat",
    273: "set_robust_list", 302: "prlimit64", 318: "getrandom",
    322: "execveat", 332: "statx", 435: "clone3",
}
_SYSCALLS_OF_INTEREST = {"socket", "connect", "accept", "bind", "listen",
                         "execve", "execveat", "fork", "clone", "clone3",
                         "ptrace", "setuid", "setgid", "mount", "kill",
                         "prctl", "mprotect", "getrandom", "unlink", "unlinkat"}

_MOV_EAX_IMM = re.compile(r"mov\s+e?ax,0x([0-9a-f]{1,8})")
_MOV_RAX_IMM = re.compile(r"mov\s+rax,0x([0-9a-f]{1,8})")
_SYSCALL_INSN = re.compile(r"\b(?:syscall|sysenter|int\s+0x80)\b")
_NET_CALLSITE = re.compile(r"call.*<(socket|connect|send|recv)>")

# binwalk-style magic table for embedded payloads. Offset > outer header so the
# sample's own magic never self-matches; every hit means something was APPENDED.
_EMBEDDED_MAGICS = [
    (b"\x7fELF", "embedded ELF binary"),
    (b"MZ", "embedded PE/Windows binary"),
    (b"PK\x03\x04", "embedded ZIP archive (apk/jar/dropped bundle)"),
    (b"\x1f\x8b\x08", "embedded GZIP data"),
    (b"\xfd7zXZ\x00", "embedded XZ archive"),
    (b"BZh", "embedded BZIP2 archive"),
    (b"7z\xbc\xaf\x27\x1c", "embedded 7z archive"),
    (b"Rar!\x1a\x07", "embedded RAR archive"),
    (b"\x28\xb5\x2f\xfd", "embedded Zstandard data"),
    (b"ustar", "embedded TAR archive"),
    (b"%PDF-", "embedded PDF document"),
    (b"#!/bin/sh", "embedded shell script"),
    (b"#!/bin/bash", "embedded bash script"),
    (b"SQLite format 3\x00", "embedded SQLite database"),
    (b"MSCF", "embedded CAB archive"),
]
_EMBED_MIN_OFFSET = 0x200  # skip the outer file's own header region
_EMBED_MAX_HITS = 24


def _run(cmd: list, timeout: int = 15, maxout: int = 512 * 1024) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout)
        return (p.stdout or p.stderr).decode("utf-8", "replace")[:maxout]
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return ""


def _disasm_scan(spath: str, cap: int = 600000, preview_chars: int = 1200) -> dict:
    """Single streaming pass over `objdump -d`. Per line, simultaneously:
      - pair `mov eax/rax,imm` with the next syscall/sysenter/int 0x80 to resolve
        WHICH syscalls run (connect/execve/ptrace), not just how many
      - count network call sites (call <socket/connect/send/recv>)
      - keep a small head preview for display
    Full disassembly of a Go binary spans the whole file — streaming a sliding
    window resolves every syscall without a multi-MB buffer. A cheap substring
    prefilter skips regex on the ~99% of lines that cannot match, and on early
    exit we KILL objdump immediately: it may be blocked writing to a full pipe,
    and waiting on it (wait timeout) is what used to burn the whole job budget."""
    resolved, unresolved, pending = {}, 0, None
    call_sites = 0
    preview: list = []
    preview_len = 0
    scanned = 0
    try:
        proc = subprocess.Popen(
            ["objdump", "-d", "-M", "intel", "--no-show-raw-insn", spath],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            errors="replace")
    except FileNotFoundError:
        return {"resolved": {}, "unresolved": 0, "call_sites": 0, "preview": ""}
    try:
        for line in proc.stdout:
            scanned += 1
            if scanned > cap:
                break
            if preview_len < preview_chars:
                preview.append(line)
                preview_len += len(line)
            # cheap substring prefilter — a line must contain one of these
            # substrings to be relevant, so regex runs on a tiny minority only.
            if ("eax,0x" in line) or ("rax,0x" in line):
                m = _MOV_EAX_IMM.search(line) or _MOV_RAX_IMM.search(line)
                if m:
                    pending = int(m.group(1), 16)
                    continue
            if ("sys" in line) or ("int 0x80" in line):
                if _SYSCALL_INSN.search(line):
                    if pending is not None:
                        name = _SYSCALL64.get(pending, f"sys_{pending}")
                        resolved[name] = resolved.get(name, 0) + 1
                        pending = None
                    else:
                        unresolved += 1
            if ("call" in line) and ("<" in line):
                if _NET_CALLSITE.search(line):
                    call_sites += 1
    finally:
        # kill promptly — never wait on a full pipe after an early break.
        if proc.poll() is None:
            proc.kill()
        if proc.stdout:
            proc.stdout.close()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    return {"resolved": resolved, "unresolved": unresolved,
            "call_sites": call_sites, "preview": "".join(preview)[:preview_chars]}


def _is_pe_at(data: bytes, pos: int) -> bool:
    """MZ alone is a 2-byte magic that false-positives all over a large binary.
    Confirm by checking the PE header: e_lfanew (MZ+0x3C) points to a PE\0\0 sig."""
    if pos + 0x40 > len(data):
        return False
    try:
        e_lfanew = struct.unpack_from("<I", data, pos + 0x3C)[0]
        return 0 < e_lfanew < len(data) and data[pos + e_lfanew:pos + e_lfanew + 4] == b"PE\x00\x00"
    except struct.error:
        return False


def _scan_embedded(data: bytes) -> list:
    """binwalk-style magic scan past the outer header. TAR 'ustar' is matched at
    archive offset 257; everything else at offset 0 of the embedded blob. The MZ
    magic additionally requires a valid PE header to avoid 2-byte false positives."""
    hits = []
    for magic, desc in _EMBEDDED_MAGICS:
        start = _EMBED_MIN_OFFSET if magic != b"ustar" else _EMBED_MIN_OFFSET + 257
        pos = data.find(magic, start)
        while pos >= 0 and len(hits) < _EMBED_MAX_HITS:
            offset = pos - 257 if magic == b"ustar" else pos
            if magic != b"MZ" or _is_pe_at(data, pos):
                hits.append({"offset": hex(offset), "type": desc})
            pos = data.find(magic, pos + 1)
    return hits


def analyze(data: bytes, limits: AnalysisLimits = DEFAULT) -> dict:
    # only meaningful for ELF/PE — write to temp copy
    if not (data[:4] == b"\x7fELF" or data[:2] == b"MZ"):
        return {"status": "skipped", "detail": "not ELF/PE — reverse applies to binaries"}
    with tempfile.TemporaryDirectory() as td:
        spath = os.path.join(td, "sample.bin")
        with open(spath, "wb") as f:
            f.write(data)
        os.chmod(spath, 0o400)

        dynsym = _run(["nm", "-D", "--defined-only", spath])
        imports = _run(["objdump", "-T", spath])
        relocs = _run(["readelf", "-r", spath])
        headers = _run(["readelf", "-h", "-l", spath])
        scan = _disasm_scan(spath)

    funcs = set()
    for line in (imports + "\n" + relocs).splitlines():
        for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", line):
            funcs.add(tok)
        if len(funcs) >= limits.max_imports:
            break

    net = sorted(f for f in funcs if f in _NET_FUNCS)
    exe = sorted(f for f in funcs if f in _EXEC_FUNCS)
    fil = sorted(f for f in funcs if f in _FILE_FUNCS)
    priv = sorted(f for f in funcs if f in _PRIV_FUNCS)
    persist = sorted(f for f in funcs if f in _PERSIST)

    syscall_names = scan["resolved"]
    syscall_count = sum(syscall_names.values()) + scan["unresolved"]
    notable_syscalls = sorted(set(syscall_names) & _SYSCALLS_OF_INTEREST)
    net_call_sites = scan["call_sites"]
    embedded = _scan_embedded(data)

    traits = []
    if net:
        traits.append(f"network imports: {', '.join(net[:6])}")
    if exe:
        traits.append(f"process-exec imports: {', '.join(exe[:6])}")
    if priv:
        traits.append(f"privilege imports: {', '.join(priv[:6])}")
    if persist:
        traits.append(f"persistence imports: {', '.join(persist[:6])}")
    if notable_syscalls:
        traits.append(f"raw syscalls: {', '.join(notable_syscalls[:8])} — "
                      f"static/Go binary or libc bypass")
    if "ptrace" in syscall_names:
        traits.append("ptrace syscall resolved — anti-debug/anti-analysis")
    if "execve" in syscall_names or "execveat" in syscall_names:
        traits.append("execve syscall resolved — spawns processes without libc")
    for h in embedded:
        traits.append(f"{h['type']} @ {h['offset']} — dropped/staged payload")

    return {
        "status": "ok",
        "imported_functions": sorted(funcs)[:256],
        "network_funcs": net, "exec_funcs": exe, "file_funcs": fil,
        "privilege_funcs": priv, "persistence_funcs": persist,
        "syscall_count": syscall_count,
        "syscall_names": syscall_names, "notable_syscalls": notable_syscalls,
        "unresolved_syscalls": scan["unresolved"],
        "network_call_sites": net_call_sites,
        "embedded_payloads": embedded,
        "elf_headers": headers[:800], "dynamic_symbols_count": len(dynsym.splitlines()),
        "suspicious_traits": traits,
        "disasm_preview": scan["preview"],
        "note": "static disassembly — imports + resolved syscalls reveal intended capabilities",
    }
