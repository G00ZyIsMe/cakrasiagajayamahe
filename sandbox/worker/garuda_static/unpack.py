import hashlib
from . import tooling, rabin, capa_stage, behavior, strings, network_ioc, golang
from .limits import AnalysisLimits

def analyze(data: bytes, limits: AnalysisLimits) -> dict:
    if b"UPX0" not in data and b"UPX1" not in data and b"UPX!" not in data: return {"status": "ok", "packer": None}
    if not tooling.available("upx"): return {"status": "unavailable", "tool": "upx", "packer": "UPX"}
    path = tooling.materialize(data); target = path + ".unpacked"
    try: result = tooling.run_tool(["upx", "-d", "-o", target, path], timeout_s=30, max_out=500_000)
    finally: tooling.cleanup(path)
    if result.get("status") != "ok": return {"status": result.get("status", "error"), "packer": "UPX"}
    try:
        unpacked = open(target, "rb").read(64 * 1024 * 1024)
        # Packing strips the strings/behavior signals of the outer stub. Run the
        # full inference stack on the recovered payload so LKM/rootkit loaders
        # (insmod/init_module strings, cred-access caps) actually surface.
        payload = {"strings": strings.analyze(unpacked, limits),
                   "behavior": behavior.analyze(unpacked, limits),
                   "network": network_ioc.analyze(unpacked, limits),
                   "golang": golang.analyze(unpacked, limits)}
        return {"status": "ok", "packer": "UPX", "unpacked_sha256": hashlib.sha256(unpacked).hexdigest(), "rabin": rabin.analyze(unpacked, limits), "capa": capa_stage.analyze(unpacked, limits), "payload": payload}
    finally: tooling.cleanup(target)
