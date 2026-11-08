"""File-type sniffing + dual hashing (SHA256 primary, SHA512 secondary)."""
import hashlib
import struct


def sniff(data: bytes) -> dict:
    """Magic-byte identification. Never executes."""
    if data[:4] == b"\x7fELF":
        return {"type": "ELF", "detail": "executable/linkable format"}
    if data[:2] == b"MZ":
        return {"type": "PE", "detail": "portable executable (windows)"}
    if data[:4] == b"PK\x03\x04":
        return {"type": "ZIP", "detail": "zip archive — NOT auto-extracted (zip-bomb guard)"}
    if data[:2] == b"\x1f\x8b":
        return {"type": "GZIP", "detail": "gzip compressed — NOT auto-decompressed"}
    if data[:7] == b"Rar!\x1a\x07":
        return {"type": "RAR", "detail": "rar archive — NOT extracted"}
    if data[:5] == b"%PDF-":
        return {"type": "PDF", "detail": "pdf document"}
    if data[:4] == b"\xca\xfe\xba\xbe" or data[:4] == b"\xfe\xed\xfa\xce" or data[:4] == b"\xcf\xfa\xed\xfe":
        return {"type": "Mach-O", "detail": "macOS executable"}
    if data[:4] == b"#! /"[0:4] or data[:2] == b"#!":
        return {"type": "SCRIPT", "detail": "script with shebang"}
    return {"type": "DATA", "detail": "unrecognized / raw data"}


def hashes(data: bytes) -> dict:
    """Dual-hash for custody — SHA256 primary, SHA512 secondary (independent)."""
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha512": hashlib.sha512(data).hexdigest(),
        "size": len(data),
        "md5": hashlib.md5(data).hexdigest(),  # legacy IOC compat only
    }


def is_elf(data: bytes) -> bool:
    return data[:4] == b"\x7fELF"


def is_pe(data: bytes) -> bool:
    return data[:2] == b"MZ" and len(data) > 64 and \
        struct.unpack_from("<I", data, 0x3C)[0] < len(data) - 4 and \
        data[struct.unpack_from("<I", data, 0x3C)[0]:struct.unpack_from("<I", data, 0x3C)[0] + 4] == b"PE\x00\x00"
