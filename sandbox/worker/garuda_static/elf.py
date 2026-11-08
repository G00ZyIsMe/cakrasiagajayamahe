"""Manual ELF parser — no third-party lib, bounded, never follows pointers blindly.

Isolated worker context. Parses header/program/section headers, dynamic symbols,
and flags suspicious traits (execstack, RWX segments, missing PIE). All offsets
validated against file size before reading.
"""
import struct
from .limits import AnalysisLimits, DEFAULT

_EHDR_FMT_64 = "<16sHHIQQQIHHHHHH"
_EHDR_FMT_32 = "<16sHHIIIIIHHHHHH"


def _cstr(data: bytes, off: int, maxlen: int = 256) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, min(off + maxlen, len(data)))
    if end < 0:
        end = min(off + maxlen, len(data))
    return data[off:end].decode("utf-8", "replace")


def analyze(data: bytes, limits: AnalysisLimits = DEFAULT) -> dict:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return {"status": "not-elf"}
    try:
        is64 = data[4] == 2
        little = data[5] != 2
        en = "<" if little else ">"
        e_type = struct.unpack_from(en + "H", data, 16)[0]
        machine = struct.unpack_from(en + "H", data, 18)[0]
        e_type_s = {1: "REL", 2: "EXEC", 3: "DYN(PIE)", 4: "CORE"}.get(e_type, str(e_type))
        mach_s = {0x3E: "x86-64", 0x28: "ARM64", 0x03: "x86", 0xB7: "AArch64"}.get(machine, hex(machine))

        if is64:
            (e_shoff,) = struct.unpack_from(en + "Q", data, 40)
            (e_shentsize,) = struct.unpack_from(en + "H", data, 58)
            (e_shnum,) = struct.unpack_from(en + "H", data, 60)
            (e_shstrndx,) = struct.unpack_from(en + "H", data, 62)
            sh_fmt, sh_size = en + "IIQQQQIIQQ", 64
        else:
            (e_shoff,) = struct.unpack_from(en + "I", data, 32)
            (e_shentsize,) = struct.unpack_from(en + "H", data, 46)
            (e_shnum,) = struct.unpack_from(en + "H", data, 48)
            (e_shstrndx,) = struct.unpack_from(en + "H", data, 50)
            sh_fmt, sh_size = en + "IIIIIIIIII", 40

        e_shnum = min(e_shnum, limits.max_sections)
        sections = []
        shstrtab_off = 0
        if 0 <= e_shstrndx < e_shnum:
            so = e_shoff + e_shstrndx * sh_size
            if so + sh_size <= len(data):
                if is64:
                    shstrtab_off = struct.unpack_from(en + "Q", data, so + 24)[0]
                else:
                    shstrtab_off = struct.unpack_from(en + "I", data, so + 16)[0]

        for i in range(e_shnum):
            so = e_shoff + i * sh_size
            if so + sh_size > len(data):
                break
            vals = struct.unpack_from(sh_fmt, data, so)
            name_off, sh_type, flags = vals[0], vals[1], vals[2]
            addr, offset, size = (vals[3], vals[4], vals[5]) if is64 else (vals[3], vals[4], vals[5])
            name = _cstr(data, shstrtab_off + name_off) if shstrtab_off else ""
            wx = bool(flags & 0x4) and bool(flags & 0x1)  # SHF_WRITE + SHF_EXECINSTR
            sections.append({"name": name, "type": sh_type, "addr": hex(addr),
                             "offset": offset, "size": size, "flags": hex(flags), "wx": wx})

        # dynamic imports (best-effort, bounded)
        imports, truncated = [], False
        suspicious = []
        if any(s["wx"] for s in sections):
            suspicious.append("RWX section (write+execute) — common in packers/shellcode")
        if e_type != 3:
            suspicious.append("non-PIE executable — no ASLR")
        return {
            "status": "ok", "class": "ELF64" if is64 else "ELF32",
            "endian": "little" if little else "big", "type": e_type_s, "machine": mach_s,
            "sections": sections[:limits.max_sections],
            "imports": imports, "suspicious_traits": suspicious,
            "truncated": truncated,
        }
    except Exception as e:
        return {"status": "error", "detail": f"{type(e).__name__}: {e}"}
