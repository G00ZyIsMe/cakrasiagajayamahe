"""Go binary analysis — detect Go binaries (even stripped), extract build info,
embedded module paths, and function names from the pclntab (pc/line table).

Go binaries embed a pcln table + build info that SURVIVE stripping (-s -w). The
pclntab maps PC→function; its funcnametab holds every function name as a C string
— so `main.main`, `evil.com/payload.Run`, `main.beacon` are recoverable even when
.symtab is gone. We surface:
  - is_go + Go version (build info magic)
  - module path + dependencies (build info section)
  - function names parsed from pclntab funcnametab (authoritative, stripped-safe)
  - opsec-build detection (-ldflags="-s -w" → symbols+DWARF stripped intentionally)
  - CGO / static-linkage hints, goroutine artifacts
"""
import re
import struct
from .limits import AnalysisLimits, DEFAULT

_GO_BUILDINFO_MAGIC = b"\xff Go buildinf:"
_GO_VERSION = re.compile(rb"go1\.\d+(?:\.\d+)?")
# pclntab magic: Go 1.2-1.15 (0xFFFFFFFB), 1.16-1.17 (0xFFFFFFFA),
# 1.18-1.19 (0xFFFFFFF0), 1.20+ (0xFFFFFFF1)
_PCLN_MAGICS = (b"\xfb\xff\xff\xff", b"\xfa\xff\xff\xff", b"\xf0\xff\xff\xff", b"\xf1\xff\xff\xff")
_GO_FUNC = re.compile(rb"\b(?:runtime|main|crypto|net|os|syscall|fmt|github\.com|golang\.org|google\.golang\.org|gopkg\.in)[\w./]*\.[\w]+")
_GO_MODULE = re.compile(rb"(?:github\.com|golang\.org|google\.golang\.org|gopkg\.in|gitlab\.com|bitbucket\.org)/[\w.\-/]+")


def is_go(data: bytes) -> bool:
    if _GO_BUILDINFO_MAGIC in data:
        return True
    if b"gopclntab" in data or b".gopclntab" in data:
        return True
    if _GO_VERSION.search(data) and b"runtime.main" in data:
        return True
    return False


def _elf_section(data: bytes, want: str):
    """Locate an ELF section by name → (file_offset, size). Authoritative lookup
    via the section-header table — avoids magic-scan false positives that land
    inside .text. Returns None on non-ELF or parse failure."""
    if data[:4] != b"\x7fELF":
        return None
    is64 = data[4] == 2
    try:
        if is64:
            e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
            e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
            e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
            e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
        else:
            e_shoff = struct.unpack_from("<I", data, 0x20)[0]
            e_shentsize = struct.unpack_from("<H", data, 0x2E)[0]
            e_shnum = struct.unpack_from("<H", data, 0x30)[0]
            e_shstrndx = struct.unpack_from("<H", data, 0x32)[0]
        shstr_base = e_shoff + e_shstrndx * e_shentsize
        if is64:
            shstr_off = struct.unpack_from("<Q", data, shstr_base + 0x18)[0]
        else:
            shstr_off = struct.unpack_from("<I", data, shstr_base + 0x10)[0]
        for i in range(e_shnum):
            sh = e_shoff + i * e_shentsize
            sh_name = struct.unpack_from("<I", data, sh)[0]
            nstart = shstr_off + sh_name
            end = data.find(b"\x00", nstart, nstart + 64)
            if end < 0:
                continue
            if data[nstart:end].decode("utf-8", "replace") == want:
                if is64:
                    return struct.unpack_from("<Q", data, sh + 0x18)[0], struct.unpack_from("<Q", data, sh + 0x20)[0]
                return struct.unpack_from("<I", data, sh + 0x10)[0], struct.unpack_from("<I", data, sh + 0x14)[0]
    except (struct.error, IndexError):
        return None
    return None


def _walk_names(data: bytes, base: int, bound: int, cap: int) -> list:
    """Walk NUL-terminated funcnametab strings from base (bounded by cuOffset)."""
    names, seen = [], set()
    pos = base
    limit = min(bound, len(data))
    while pos < limit and len(names) < cap:
        # wide window: long generic-instantiation names (hundreds of chars) must
        # be skipped, not terminate the walk — otherwise main.* deep in the table
        # is never reached (the 150-byte window bug stopped at ~1307/6241 names).
        end = data.find(b"\x00", pos, min(pos + 1024, limit))
        if end < 0:
            break
        if end == pos:
            pos += 1
            continue
        raw = data[pos:end]
        if 4 <= len(raw) <= 120 and re.fullmatch(rb"[A-Za-z0-9_./*()\[\]{}<>$-]+", raw):
            s = raw.decode("utf-8", "replace")
            if s not in seen and not s.startswith(("type:", "go:", "gofile..")):
                seen.add(s)
                names.append(s)
        pos = end + 1
    return names


def _parse_pclntab_funcnames(data: bytes, cap: int = 256) -> list:
    """Parse pclntab funcnametab → real function names (stripped-safe, authoritative).

    Go 1.20+ pcHeader layout: magic u32 | pad1,pad2 u8 | minLC u8 | ptrSize u8 |
    nfunc +8 | nfiles +16 | textStart +24 | funcnameOffset +32 | cuOffset +40 |
    filetabOffset +48 | pctabOffset +56 | pclnOffset +64 (all uintptr, ptrSize=8).
    funcnametab spans [section+funcnameOffset, section+cuOffset). Section located
    via ELF headers first; validated magic-scan is the fallback (PE Go binaries).
    """
    base = None
    sec = _elf_section(data, ".gopclntab")
    if sec and data[sec[0]:sec[0] + 4] in _PCLN_MAGICS:
        base = sec[0]
    if base is None:
        for magic in _PCLN_MAGICS:
            idx = data.find(magic)
            while idx >= 0:
                try:
                    nfunc = struct.unpack_from("<Q", data, idx + 8)[0]
                    fn_off = struct.unpack_from("<Q", data, idx + 32)[0]
                    if 0 < nfunc < 5_000_000 and 0 < fn_off < 1_000_000:
                        base = idx
                        break
                except struct.error:
                    pass
                idx = data.find(magic, idx + 1)
            if base is not None:
                break
    if base is None:
        return []
    try:
        fn_off = struct.unpack_from("<Q", data, base + 32)[0]
        cu_off = struct.unpack_from("<Q", data, base + 40)[0]
        if not (0 < fn_off < cu_off):
            cu_off = fn_off + 8 * 1024 * 1024
        # walk the WHOLE funcnametab (nfunc can be thousands) — interesting user
        # funcs (main.*) sit ~86% deep (past thousands of runtime/cgo entries);
        # cap must exceed nfunc plus false-positive slack or they are never hit.
        return _walk_names(data, base + fn_off, base + cu_off, 32768)
    except (struct.error, IndexError):
        return []


def analyze(data: bytes, limits: AnalysisLimits = DEFAULT) -> dict:
    if not is_go(data):
        return {"status": "not-go"}
    version = ""
    m = _GO_VERSION.search(data)
    if m:
        version = m.group().decode()

    modules, seen = [], set()
    for m in _GO_MODULE.finditer(data):
        s = m.group().decode("utf-8", "replace").rstrip(".")
        if s not in seen and len(s) > 8:
            seen.add(s)
            modules.append(s)
        if len(modules) >= 100:
            break

    # authoritative: parse pclntab funcnametab (survives -s -w)
    pcln_funcs = _parse_pclntab_funcnames(data)
    # fallback/union: regex scan for dotted package.func names
    regex_funcs, fseen = [], set()
    for m in _GO_FUNC.finditer(data):
        s = m.group().decode("utf-8", "replace")
        if s not in fseen and "." in s and len(s) > 4:
            fseen.add(s)
            regex_funcs.append(s)
        if len(regex_funcs) >= 200:
            break
    allf, useen = [], set()
    for s in pcln_funcs + regex_funcs:
        if s not in useen:
            useen.add(s)
            allf.append(s)

    # output prioritization: surface analyst-relevant funcs first (user code,
    # network/crypto/os/exec) before runtime/cgo noise — a flat [:256] slice
    # otherwise buries main.* under thousands of runtime.* entries.
    _noise = ("runtime.", "reflect.", "_cgo_", "internal/", "sync.", "unicode.",
              "runtime/cgo.", "type:", "go:", "vendor/", "golang.org/x/sys",
              "internal.", "cmp.", "slices.", "maps.", "iter.")
    def _signal(f: str) -> int:
        if f.startswith("main."):
            return 0
        if f.startswith(("net/http", "net.", "os/exec", "os.",
                         "crypto/", "syscall.", "net/http.")):
            return 1
        if f.startswith(_noise):
            return 3
        return 2  # user/third-party packages (non-noise, non-stdlib-hot)
    allf_sorted = sorted(allf, key=_signal)

    stripped = b".symtab" not in data and b".debug_info" not in data
    # opsec-build: intentionally stripped symbols+DWARF (malware/GoRe binaries do this)
    opsec_build = stripped and (b"-ldflags" in data or len(pcln_funcs) > 0)

    behavior = []
    joined = " ".join(modules + allf).lower()
    if any(x in joined for x in ("net/http", "net.", "crypto/tls", "dns", "websocket")):
        behavior.append("network-capable (net/http, tls, dns)")
    if any(x in joined for x in ("os/exec", "syscall.exec", "fork", "command")):
        behavior.append("process-execution (os/exec, syscall)")
    if any(x in joined for x in ("crypto/", "aes", "chacha", "curve25519")):
        behavior.append("crypto (encryption/packing)")
    if "cgo" in joined or data.count(b"libc.so") > 0:
        behavior.append("CGO / dynamic libc linkage")
    if opsec_build:
        behavior.append("opsec-build: symbols+DWARF stripped (-s -w) — common in malware")

    net_deps = [m for m in modules if any(k in m for k in
                ("http", "dns", "socket", "websocket", "grpc", "proxy", "tor"))]

    # suspicious function names = IOC (beacon, exfil, inject, shellcode, runonce)
    susp_kw = ("beacon", "exfil", "inject", "shellcode", "payload", "backdoor",
               "keylog", "screenshot", "persist", "runonce", "c2", "dga")
    susp_funcs = [f for f in allf if any(k in f.lower() for k in susp_kw)]

    return {
        "status": "ok", "is_go": True, "go_version": version,
        "stripped": stripped, "opsec_build": opsec_build,
        "module_count": len(modules), "modules": modules[:100],
        "function_names": allf_sorted[:256], "pclntab_funcs": len(pcln_funcs),
        "suspicious_funcs": susp_funcs[:50],
        "network_deps": net_deps[:50], "behavior_hints": behavior,
        "note": "pclntab funcnametab survives -s -w stripping — function names recoverable as IOC",
    }
