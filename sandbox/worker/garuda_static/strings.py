"""Printable-string extraction (ASCII + UTF-16LE) — bounded, for IOC hunting."""
import re
from .limits import AnalysisLimits, DEFAULT

_ASCII = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def analyze(data: bytes, limits: AnalysisLimits = DEFAULT) -> dict:
    """Extract printable strings, capped. Surfaces URLs/IPs/paths/cmdlets as IOC hints."""
    out, truncated = [], False
    for m in _ASCII.finditer(data):
        s = m.group().decode("ascii", "replace")[:limits.max_string_len]
        out.append(s)
        if len(out) >= limits.max_strings:
            truncated = True
            break
    if not truncated:
        for m in _UTF16.finditer(data):
            s = m.group().decode("utf-16-le", "replace")[:limits.max_string_len]
            out.append(s)
            if len(out) >= limits.max_strings:
                truncated = True
                break
    # IOC hints — lightweight surface classification, not verdicts.
    urls = [s for s in out if s.startswith(("http://", "https://"))][:50]
    ips = [s for s in out if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?", s)][:50]
    # Command-boundary regex: bare "nc " falsely matched C ternaries ("!= NULL").
    _SHELL_RE = re.compile(
        r"powershell(?:\.exe)?\b"
        r"|cmd\.exe\b"
        r"|/bin/(?:ba|z|k|da)?sh\s+-[a-z]"
        r"|\bcurl\s+-"
        r"|\bwget\s+-"
        r"|\bnc\s+-[a-z]"
        r"|\bncat\s+-"
        r"|\bbash\s+-c\b"
        r"|\bsh\s+-c\b",
        re.I,
    )
    cmds = [s for s in out if _SHELL_RE.search(s)][:50]
    paths = [s for s in out if re.search(r"^/(etc|tmp|var|root|usr)/|C:\\\\", s)][:50]
    return {
        "status": "ok",
        "count": len(out),
        "truncated": truncated,
        "samples": out[:200],
        "iocs": {"urls": urls, "ipv4": ips, "shell_cmds": cmds, "paths": paths},
    }
