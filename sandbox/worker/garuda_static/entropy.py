"""Shannon entropy — descriptive signal for packed/encrypted content. Not a verdict."""
import math
from .limits import AnalysisLimits, DEFAULT


def shannon(buf: bytes) -> float:
    if not buf:
        return 0.0
    freq = [0] * 256
    for b in buf:
        freq[b] += 1
    n = len(buf)
    ent = 0.0
    for f in freq:
        if f:
            p = f / n
            ent -= p * math.log2(p)
    return round(ent, 4)


def analyze(data: bytes, limits: AnalysisLimits = DEFAULT) -> dict:
    """Overall + sliding-window entropy. High windowed entropy => packed/encrypted region."""
    overall = shannon(data)
    win = limits.entropy_window
    windows = []
    peak = 0.0
    for off in range(0, len(data), win):
        chunk = data[off:off + win]
        if not chunk:
            break
        e = shannon(chunk)
        peak = max(peak, e)
        if e >= 7.0:  # high-entropy region (packed/encrypted/compressed)
            windows.append({"offset": off, "size": len(chunk), "entropy": e})
        if len(windows) >= 64:
            break
    return {
        "status": "ok",
        "overall": overall,
        "peak_window": round(peak, 4),
        "high_entropy_windows": windows,
        "interpretation": "entropy>7.0 suggests packed/encrypted/compressed — descriptive, not a malware verdict",
        "truncated": False,
    }
