from . import tooling
from .limits import AnalysisLimits
import json

def analyze(data: bytes, limits: AnalysisLimits) -> dict:
    if data[:2] != b"MZ": return {"status": "unsupported", "tool": "floss"}
    if not tooling.available("floss"): return {"status": "unavailable", "tool": "floss"}
    path = tooling.materialize(data)
    try: result = tooling.run_tool(["floss", "-j", path], timeout_s=90, max_out=2_000_000)
    finally: tooling.cleanup(path)
    if result.get("status") != "ok": return {"status": result.get("status", "error"), "tool": "floss"}
    try: raw = json.loads(result.get("stdout", "{}"))
    except (ValueError, TypeError): return {"status": "error", "tool": "floss"}
    return {"status": "ok", **{k: [str(x)[:200] for x in raw.get(k, [])[:200]] for k in ("decoded_strings", "stack_strings", "tight_strings")}}
