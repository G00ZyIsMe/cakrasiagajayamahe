from . import tooling
from .limits import AnalysisLimits
import json

_SUSPICIOUS = ("VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "SetWindowsHookEx", "URLDownloadToFile", "InternetOpen", "WinHttp", "CryptEncrypt", "RegSetValue", "ptrace", "mprotect", "execve", "socket", "connect")

def _run(data, args):
    path = tooling.materialize(data)
    try:
        return tooling.run_tool(["rabin2", *args, path], timeout_s=30, max_out=1_000_000)
    finally:
        tooling.cleanup(path)

def analyze(data: bytes, limits: AnalysisLimits) -> dict:
    if not tooling.available("rabin2"):
        return {"status": "unavailable", "tool": "rabin2"}
    out = {"status": "ok", "metadata": {}, "imports": [], "sections": [], "exports": [], "suspicious_apis": [], "rwx_sections": []}
    for key, args in (("metadata", ["-I", "-j"]), ("imports", ["-i", "-j"]), ("sections", ["-S", "-j"]), ("exports", ["-E", "-j"])):
        result = _run(data, args)
        if result.get("status") != "ok":
            continue
        try: value = json.loads(result.get("stdout", ""))
        except (ValueError, TypeError): continue
        if isinstance(value, dict):
            nested_key = {"metadata": "info", "imports": "imports", "sections": "sections", "exports": "exports"}[key]
            value = value.get(nested_key, value)
        if key == "imports":
            value = value[:300] if isinstance(value, list) else []
            out[key] = value
            names = [str(x.get("name", "")) for x in value if isinstance(x, dict)]
            out["suspicious_apis"] = [n for n in names if any(s.lower() in n.lower() for s in _SUSPICIOUS)]
        elif key == "sections":
            value = value[:limits.max_sections] if isinstance(value, list) else []
            out[key] = value
            for section in value:
                perms = str(section.get("perm", section.get("perms", "")))
                if "rwx" in perms.lower() or ("r" in perms and "w" in perms and "x" in perms): out["rwx_sections"].append(section.get("name", "?"))
        elif key == "exports": out[key] = value[:100] if isinstance(value, list) else []
        else: out[key] = value if isinstance(value, dict) else {}
    return out
