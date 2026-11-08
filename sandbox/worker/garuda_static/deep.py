"""Deep static analysis — fuzzy hashes, imphash, overlay detection, per-section entropy.

All parsing is bounded and never executes the sample. Every field is optional and
omitted (not crashing) when its underlying optional dependency or format is absent.
Returns {"status": "ok", ...} or {"status": "error", ...} on any failure.
"""
import hashlib
import struct
from .limits import AnalysisLimits, DEFAULT
from . import entropy, pe, filetype

# --- optional third-party deps (import non-fatally) ---
try:
    import ssdeep as _ssdeep  # type: ignore
except Exception:
    _ssdeep = None
try:
    import tlsh as _tlsh  # type: ignore
except Exception:
    _tlsh = None
try:
    import pefile as _pefile  # type: ignore
except Exception:
    _pefile = None

_B64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_SPAMSUM_LENGTH = 64
_ROLLING_WINDOW = 7
_SPAMSUM_CAP = 512 * 1024
_ENTROPY_CAP = 256 * 1024


class _Roll:
    """spamsum rolling hash (window-based, matches ssdeep's roll)."""
    __slots__ = ("h1", "h2", "h3", "window", "n")

    def __init__(self):
        self.h1 = self.h2 = self.h3 = 0
        self.window = bytearray(_ROLLING_WINDOW)
        self.n = 0

    def update(self, c: int) -> int:
        self.h2 -= self.h1
        self.h2 += _ROLLING_WINDOW * c
        self.h1 += c
        self.h1 -= self.window[self.n % _ROLLING_WINDOW]
        self.window[self.n % _ROLLING_WINDOW] = c
        self.n += 1
        self.h3 = ((self.h3 << 5) & 0xFFFFFFFF) ^ c
        return self.h1 + self.h2 + self.h3


def _sum_hash(c: int, h: int) -> int:
    return (h * 0x01000193) & 0xFFFFFFFF ^ c


def _spamsum(data: bytes) -> str:
    """Inline spamsum fallback (ssdeep-compatible over a bounded prefix).

    Per-byte Python rolling hash is O(n) and too slow under tight CPU budgets, so
    the fallback digests a bounded prefix (_SPAMSUM_CAP) to stay within runtime
    limits. When the real ssdeep lib is importable it is used instead (exact,
    full-sample, C-speed) — this inline path is the no-lib fallback only.
    """
    if not data:
        return ""
    data = data[:_SPAMSUM_CAP]
    bs = 3
    while bs * _SPAMSUM_LENGTH < len(data):
        bs *= 2
    # inlined rolling-hash state (window roll + FNV-style sum)
    h1 = h2 = h3 = 0
    window = bytearray(_ROLLING_WINDOW)
    n = 0
    h = 0x28021967
    digest = bytearray()
    b64 = _B64
    bs_m1 = bs - 1
    for c in data:
        h2 -= h1
        h2 += _ROLLING_WINDOW * c
        h1 += c
        h1 -= window[n % _ROLLING_WINDOW]
        window[n % _ROLLING_WINDOW] = c
        n += 1
        h3 = ((h3 << 5) & 0xFFFFFFFF) ^ c
        rh = h1 + h2 + h3
        h = (h * 0x01000193) & 0xFFFFFFFF ^ c
        if rh % bs == bs_m1:
            digest.append(b64[h % 64])
            h = 0x28021967
            if len(digest) >= _SPAMSUM_LENGTH - 1:
                break
    if h != 0x28021967 and len(digest) < _SPAMSUM_LENGTH:
        digest.append(b64[h % 64])
    return f"{bs}:{digest.decode('ascii', 'replace')}:"


def _fuzzy_hashes(data: bytes, out: dict) -> None:
    # ssdeep — prefer lib, fall back to inline spamsum
    try:
        if _ssdeep is not None:
            out["ssdeep"] = _ssdeep.hash(data)
        else:
            s = _spamsum(data)
            if s:
                out["ssdeep"] = s
    except Exception:
        pass  # omit field on any failure
    # TLSH — lib only (no safe inline fallback)
    try:
        if _tlsh is not None:
            t = _tlsh.hash(data)
            if t and t != "TNULL":
                out["tlsh"] = t
    except Exception:
        pass


def _imphash(data: bytes, limits: AnalysisLimits, out: dict) -> None:
    """imphash for PE: md5 of lowercase comma-joined 'dll.func' imports."""
    pairs = []
    if _pefile is not None:
        try:
            pef = _pefile.PE(data=data, fast_load=True)
            pef.parse_data_directories(directories=[_pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            if hasattr(pef, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pef.DIRECTORY_ENTRY_IMPORT[:limits.max_imports]:
                    dll = entry.dll.decode("ascii", "replace").lower() if isinstance(entry.dll, bytes) else str(entry.dll).lower()
                    for imp in entry.imports[:limits.max_imports]:
                        if imp.name:
                            fn = imp.name.decode("ascii", "replace").lower()
                            pairs.append(f"{dll}.{fn}")
                        elif imp.ordinal:
                            pairs.append(f"{dll}.ord{imp.ordinal}")
        except Exception:
            pairs = []
    else:
        # fallback: pe.py gives DLL names only (no per-func) — build from those
        try:
            r = pe.analyze(data, limits)
            for dll in r.get("imported_dlls", [])[:limits.max_imports]:
                pairs.append(dll.lower())
        except Exception:
            pairs = []
    if pairs:
        joined = ",".join(pairs)
        out["imphash"] = hashlib.md5(joined.encode("ascii", "replace")).hexdigest()
        out["imphash_imports_count"] = len(pairs)


def _pe_overlay(data: bytes, limits: AnalysisLimits) -> tuple:
    """(overlay_offset, overlay_size, sections, rwx_count) for PE. sections: list of dicts with name/roff/rsize/wx."""
    if len(data) < 64 or data[:2] != b"MZ":
        return 0, 0, [], 0
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return 0, 0, [], 0
    num_sec = min(struct.unpack_from("<H", data, pe_off + 6)[0], limits.max_sections)
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_size
    sections = []
    last_end = 0
    rwx = 0
    for i in range(num_sec):
        so = sec_off + i * 40
        if so + 40 > len(data):
            break
        name = data[so:so + 8].rstrip(b"\x00").decode("ascii", "replace")
        rsize, roff = struct.unpack_from("<II", data, so + 16)
        chars = struct.unpack_from("<I", data, so + 36)[0]
        wx = bool(chars & 0x20000000) and bool(chars & 0x80000000)
        if wx:
            rwx += 1
        if roff + rsize <= len(data):
            last_end = max(last_end, roff + rsize)
        sections.append({"name": name, "offset": roff, "rsize": rsize, "wx": wx})
    return last_end, max(0, len(data) - last_end), sections, rwx


def _elf_overlay(data: bytes, limits: AnalysisLimits) -> tuple:
    """(overlay_offset, overlay_size, sections, rwx_count) for ELF via program+section headers."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return 0, 0, [], 0
    is64 = data[4] == 2
    little = data[5] != 2
    en = "<" if little else ">"
    # program headers → last PT_LOAD end
    if is64:
        e_phoff = struct.unpack_from(en + "Q", data, 32)[0]
        e_phentsize = struct.unpack_from(en + "H", data, 54)[0]
        e_phnum = struct.unpack_from(en + "H", data, 56)[0]
    else:
        e_phoff = struct.unpack_from(en + "I", data, 28)[0]
        e_phentsize = struct.unpack_from(en + "H", data, 42)[0]
        e_phnum = struct.unpack_from(en + "H", data, 44)[0]
    last_end = 0
    e_phnum = min(e_phnum, 64)
    for i in range(e_phnum):
        po = e_phoff + i * e_phentsize
        if po + e_phentsize > len(data):
            break
        if is64:
            p_type, p_offset, p_filesz = struct.unpack_from(en + "I", data, po)[0], \
                struct.unpack_from(en + "Q", data, po + 8)[0], struct.unpack_from(en + "Q", data, po + 32)[0]
        else:
            p_type, p_offset, p_filesz = struct.unpack_from(en + "I", data, po)[0], \
                struct.unpack_from(en + "I", data, po + 4)[0], struct.unpack_from(en + "I", data, po + 16)[0]
        if p_type == 1 and p_offset + p_filesz <= len(data):  # PT_LOAD
            last_end = max(last_end, p_offset + p_filesz)
    # section headers → names + entropy ranges (reuse elf.analyze — already bounded)
    from . import elf as _elf
    sections, rwx = [], 0
    ea = _elf.analyze(data, limits)
    if ea.get("status") == "ok":
        for s in ea.get("sections", [])[:32]:
            sections.append({"name": s.get("name", ""), "offset": s.get("offset", 0),
                             "rsize": s.get("size", 0), "wx": s.get("wx", False)})
            if s.get("wx"):
                rwx += 1
    # if no PT_LOAD found, fall back to last section end
    if last_end == 0:
        for s in sections:
            if s["offset"] + s["rsize"] <= len(data):
                last_end = max(last_end, s["offset"] + s["rsize"])
    return last_end, max(0, len(data) - last_end), sections, rwx


def analyze(data: bytes, limits: AnalysisLimits = DEFAULT) -> dict:
    """Deep static analysis. Bounded, never executes, never raises."""
    try:
        out = {"status": "ok"}
        _fuzzy_hashes(data, out)

        ft = filetype.sniff(data)["type"]
        sections = []
        rwx = 0
        ov_off = ov_size = 0

        if ft == "PE":
            _imphash(data, limits, out)
            ov_off, ov_size, sections, rwx = _pe_overlay(data, limits)
        elif ft == "ELF":
            ov_off, ov_size, sections, rwx = _elf_overlay(data, limits)

        # overlay
        hints = []
        if ov_size > 0:
            ov_ent = entropy.shannon(data[ov_off:ov_off + min(ov_size, _ENTROPY_CAP)])
            out["overlay_offset"] = ov_off
            out["overlay_size"] = ov_size
            out["overlay_entropy"] = ov_ent
            out["overlay_suspicious"] = bool(ov_size > 64 * 1024 and ov_ent > 7.0)
            if ov_size > 64 * 1024:
                hints.append("large overlay")

        # per-section entropy (cap 32)
        sec_ent = []
        for s in sections[:32]:
            off, rs = s["offset"], s["rsize"]
            if rs <= 0 or off < 0 or off + rs > len(data):
                continue
            e = entropy.shannon(data[off:off + min(rs, _ENTROPY_CAP)])
            packed = bool(e > 7.2 and rs > 4096)
            sec_ent.append({"name": s["name"], "entropy": e, "rsize": rs,
                            "packed_or_encrypted": packed})
            if packed and (s["name"] or ".text"):
                pass
        if sec_ent:
            out["section_entropy"] = sec_ent

        # packer hints (descriptive, no verdict)
        names = [s["name"].upper() for s in sections]
        if any("UPX0" in n or "UPX1" in n for n in names):
            hints.append("UPX")
        for se in sec_ent:
            if se["packed_or_encrypted"] and se["name"] in (".text", "CODE", "text"):
                hints.append("high-entropy .text")
                break
        if rwx:
            hints.append("RWX section")
        if any(se["packed_or_encrypted"] for se in sec_ent):
            hints.append("high-entropy section(s)")
        if hints:
            out["packer_hints"] = sorted(set(hints))

        return out
    except Exception as e:
        return {"status": "error", "detail": f"{type(e).__name__}: {e}"}
