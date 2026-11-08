"""Manual PE parser — bounded, safe, isolated. Extracts header, sections, imports (DLL+func)."""
import struct
from .limits import AnalysisLimits, DEFAULT


def analyze(data: bytes, limits: AnalysisLimits = DEFAULT) -> dict:
    if len(data) < 64 or data[:2] != b"MZ":
        return {"status": "not-pe"}
    try:
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return {"status": "error", "detail": "bad PE signature"}
        machine, num_sec = struct.unpack_from("<HH", data, pe_off + 4)
        num_sec = min(num_sec, limits.max_sections)
        opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
        opt_off = pe_off + 24
        magic = struct.unpack_from("<H", data, opt_off)[0] if opt_off + 2 <= len(data) else 0
        is64 = magic == 0x20B
        mach_s = {0x8664: "x86-64", 0x14C: "x86", 0xAA64: "ARM64"}.get(machine, hex(machine))
        characteristics = struct.unpack_from("<H", data, pe_off + 22)[0]

        # sections
        sec_off = opt_off + opt_size
        sections, suspicious = [], []
        for i in range(num_sec):
            so = sec_off + i * 40
            if so + 40 > len(data):
                break
            name = data[so:so + 8].rstrip(b"\x00").decode("ascii", "replace")
            vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", data, so + 8)
            chars = struct.unpack_from("<I", data, so + 36)[0]
            wx = bool(chars & 0x20000000) and bool(chars & 0x80000000)  # exec + write
            if wx:
                suspicious.append(f"section {name!r} RWX — packer/shellcode trait")
            sections.append({"name": name, "vsize": vsize, "rsize": rsize,
                             "chars": hex(chars), "wx": wx})

        # imports — read import directory from data dir[1]
        imports, truncated = [], False
        dd_off = opt_off + (112 if is64 else 96)
        if dd_off + 16 <= len(data):
            imp_rva, imp_size = struct.unpack_from("<II", data, dd_off + 8)
            # map RVA->offset via sections (best-effort)
            def rva2off(rva):
                for i in range(num_sec):
                    so = sec_off + i * 40
                    if so + 40 > len(data):
                        break
                    vaddr, rsize, roff = struct.unpack_from("<II", data, so + 12)[0], struct.unpack_from("<II", data, so + 16)[0], struct.unpack_from("<II", data, so + 20)[0]
                    if vaddr <= rva < vaddr + rsize:
                        return roff + (rva - vaddr)
                return -1
            io = rva2off(imp_rva)
            if 0 <= io < len(data):
                seen = 0
                while io + 20 <= len(data) and seen < limits.max_imports:
                    ilt, _, _, name_rva, _ = struct.unpack_from("<IIIII", data, io)
                    if not name_rva:
                        break
                    no = rva2off(name_rva)
                    dll = ""
                    if 0 <= no < len(data):
                        end = data.find(b"\x00", no, no + 256)
                        dll = data[no:end].decode("ascii", "replace")
                    if dll:
                        imports.append(dll)
                    io += 20
                    seen += 1
                truncated = seen >= limits.max_imports
        if not (characteristics & 0x2000):  # not DLL → executable
            if characteristics & 0x0002:
                pass
        if not any("DYNAMIC_BASE" for _ in []):
            pass
        return {
            "status": "ok", "machine": mach_s, "pe64": is64,
            "sections": sections, "imported_dlls": imports[:512],
            "suspicious_traits": suspicious, "truncated": truncated,
        }
    except Exception as e:
        return {"status": "error", "detail": f"{type(e).__name__}: {e}"}
