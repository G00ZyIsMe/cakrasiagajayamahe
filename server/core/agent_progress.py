"""Agent Progress Tracker — progres NYATA per-langkah agent (tool-call + SSH exec),
terlihat live oleh UI via polling endpoint.

Desain (minimal-change):
  - In-memory store thread-safe: run_id -> {run_id, task, actor, status, started,
    ended, steps:[...]}. Setiap step: {seq, ts, kind, phase, tool, server, command,
    summary, ok, error, detail}.
  - Hook dipanggil dari agent_loop (tiap tool-call LLM & jawaban final) DAN dari
    tools.call (tiap eksekusi tool, dengan konteks server/perintah SSH yang
    di-resolve) — jadi UI menampilkan interaksi nyata: "masuk fleet-echo →
    jalankan 'ps aux' → nemu proses mencurigakan → karantina path → selesai".
  - Tanpa run_id (pemanggilan lama) semua emit jadi no-op — perilaku lama utuh.
  - Bukan gimmick: payload diambil dari hasil tool asli (stdout, asset recon,
    hasil quarantine), bukan teks karangan.

Retensi: run selesai dihapus setelah PROGRESS_TTL detik (default 1 jam); store
dibatasi MAX_RUNS agar memori tak membengkak.
"""
from __future__ import annotations

import threading
import time
import uuid

MAX_RUNS = 200
PROGRESS_TTL = int(__import__("os").environ.get("AGENT_PROGRESS_TTL", "3600"))

_lock = threading.Lock()
_runs: dict[str, dict] = {}

# Konteks run per-thread: agent_loop.run() berjalan di threadpool (asyncio.to_thread),
# tools.call() dieksekusi di thread yang sama → thread-local cukup & aman.
_ctx = threading.local()


def new_run(task: str, actor: str, model: str | None = None) -> str:
    """Buat run baru, kembalikan run_id yang dipakai UI untuk poll progres."""
    run_id = uuid.uuid4().hex[:12]
    with _lock:
        _gc()
        if len(_runs) >= MAX_RUNS:
            # buang run tertua (FIFO) agar store tak tumbuh tanpa batas
            oldest = min(_runs.values(), key=lambda r: r["started"])
            _runs.pop(oldest["run_id"], None)
        _runs[run_id] = {
            "run_id": run_id, "task": task[:300], "actor": actor,
            "model": model, "status": "running",
            "started": time.time(), "ended": None, "steps": [],
        }
    return run_id


def bind(run_id: str | None) -> None:
    """Pasang run_id ke thread ini (dipanggil agent_loop di awal run)."""
    _ctx.run_id = run_id


def unbind() -> None:
    _ctx.run_id = None


def current_run() -> str | None:
    return getattr(_ctx, "run_id", None)


def emit(kind: str, phase: str, *, run_id: str | None = None, tool: str | None = None,
         server: str | None = None, command: str | None = None,
         summary: str | None = None, ok: bool | None = None,
         error: str | None = None, detail: str | None = None) -> None:
    """Tambah satu langkah progres. kind: tool|ssh|think|final; phase: start|done|info.
    run_id eksplisit (dari agent_loop) atau fallback ke konteks thread (dari tools.call)."""
    rid = run_id or current_run()
    if not rid:
        return
    with _lock:
        run = _runs.get(rid)
        if run is None:
            return
        run["steps"].append({
            "seq": len(run["steps"]) + 1, "ts": time.time(),
            "kind": kind, "phase": phase, "tool": tool, "server": server,
            "command": (command or "")[:400] or None,
            "summary": (summary or "")[:600] or None,
            "ok": ok, "error": (error or "")[:300] or None,
            "detail": (detail or "")[:300] or None,
        })
        # batasi panjang riwayat per run — UI hanya butuh narasi langkah
        if len(run["steps"]) > 300:
            run["steps"] = run["steps"][-300:]


def finish(run_id: str, ok: bool, answer: str | None = None) -> None:
    with _lock:
        run = _runs.get(run_id)
        if run is None:
            return
        run["status"] = "done" if ok else "error"
        run["ended"] = time.time()
        if answer:
            run["answer"] = answer[:2000]


def get(run_id: str) -> dict | None:
    """Snapshot run untuk endpoint polling (copy dangkal + list steps baru)."""
    with _lock:
        run = _runs.get(run_id)
        if run is None:
            return None
        return {**run, "steps": list(run["steps"])}


def list_runs(limit: int = 20) -> list[dict]:
    """Run terbaru (tanpa steps) — untuk dropdown/riwayat di UI."""
    with _lock:
        runs = sorted(_runs.values(), key=lambda r: r["started"], reverse=True)[:limit]
        return [{k: v for k, v in r.items() if k != "steps"} |
                {"step_count": len(r["steps"])} for r in runs]


def _gc() -> None:
    """Buang run selesai yang lebih tua dari TTL. Dipanggil saat new_run (di dalam lock)."""
    now = time.time()
    stale = [rid for rid, r in _runs.items()
             if r["ended"] is not None and now - r["ended"] > PROGRESS_TTL]
    for rid in stale:
        _runs.pop(rid, None)
