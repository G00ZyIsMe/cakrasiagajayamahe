from . import tooling
from .limits import AnalysisLimits
import json

def analyze(data: bytes, limits: AnalysisLimits) -> dict:
    if data[:4] not in (b"\x7fELF",) and data[:2] != b"MZ": return {"status": "unsupported", "tool": "capa"}
    if not tooling.available("capa"): return {"status": "unavailable", "tool": "capa"}
    path = tooling.materialize(data)
    try: result = tooling.run_tool(["capa", "-j", "-r", "/opt/capa-rules", path], timeout_s=90, max_out=2_000_000)
    finally: tooling.cleanup(path)
    if result.get("status") != "ok": return {"status": result.get("status", "error"), "tool": "capa", "detail": result.get("stderr", "")[:500]}
    try: raw = json.loads(result.get("stdout", "{}"))
    except (ValueError, TypeError): return {"status": "error", "tool": "capa", "detail": "invalid JSON"}
    matches = []
    for name, item in (raw.get("rules", raw) if isinstance(raw, dict) else {}).items():
        if not isinstance(item, dict): continue
        matches.append({"name": name, "namespace": item.get("meta", {}).get("namespace", ""), "attack": item.get("meta", {}).get("attack", []), "mbc": item.get("meta", {}).get("mbc", [])})
    return {"status": "ok", "capabilities": matches[:100]}
