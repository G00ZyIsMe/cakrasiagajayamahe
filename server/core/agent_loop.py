"""Agent Loop — LLM yang BENAR-BENAR BEKERJA, bukan chatbot.

Loop agen klasik (ReAct / tool-use): model berpikir → memilih tool → kami mengeksekusi
(nyata: SSH ke fleet, intel lookup, patrol) → hasil (observasi) dikembalikan ke model →
ulang hingga model memberi jawaban akhir atau batas langkah tercapai.

Bedanya dengan gateway.ask() biasa: ask() = prompt→teks (otak tanpa tangan). Loop ini
= otak + tangan. LLM memutuskan, tools.py yang bertindak — selalu di dalam gerbang
scope-lock, whitelist perintah, dan audit. Setiap langkah dikembalikan sebagai "steps"
agar UI bisa menampilkan proses kerja agent (transparan & ter-audit).

Kompatibel dengan OpenAI-style function calling (asisten AI / provider OpenAI-compatible).
Bila provider tak mendukung tools, fallback: minta model keluarkan JSON aksi (di-parse).
"""
from __future__ import annotations

import json
import os
import time

import httpx

from . import agent_progress, events, gateway, tools

MAX_STEPS = int(os.environ.get("AGENT_MAX_STEPS", "8"))
TIMEOUT = gateway.TIMEOUT
# route default untuk agent yang bekerja — analisis mendalam butuh model kuat
AGENT_ROUTE = os.environ.get("AGENT_MODEL_ROUTE", "analyze")

_SYSTEM = """Kamu GarudaAgent — agent SecOps yang BEKERJA nyata di panel CAKRA SIAGA.
Kamu punya tools untuk bertindak: SSH penuh ke fleet, threat intel, patrol, baca state/file,
serta triase DLP endpoint Windows (dlp_endpoint_events / dlp_endpoint_summary /
dlp_endpoint_suppress) — pakai untuk memeriksa kebocoran data dari host dan menekan false positive.
Kamu dipercaya menjalankan perintah apapun di node fleet (mode tak-terbatas, operator ahli).
ATURAN KERAS:
- Gunakan tools untuk mengumpulkan FAKTA sebelum menyimpulkan. Jangan mengarang.
- Scope ROE: hanya sentuh target dalam scope; di luar itu sistem menolak (scope-lock).
- Aksi berisiko terhadap jaringan/layanan (blokir IP, isolasi host) → USULKAN via propose_block (HITL); operator yang menyetujui. Di dalam node, kamu bebas bertindak.
- Bertindaklah seperti analis/insinyur senior: teliti, efisien, hindari merusak layanan.
- Jawab ringkas, teknis, Bahasa Indonesia. Sebut bukti (perintah + hasil nyata).
Bila tugas selesai, berikan jawaban akhir tanpa memanggil tool lagi."""


def _openai_tools() -> list[dict]:
    """Ubah tools.schemas() → format function-calling OpenAI."""
    out = []
    for s in tools.schemas():
        props, req = {}, []
        for an, meta in s["args"].items():
            props[an] = {"type": "integer" if meta["type"] == "int" else "string",
                         "description": meta["desc"]}
            if meta.get("required"):
                req.append(an)
        out.append({"type": "function", "function": {
            "name": s["name"], "description": s["description"],
            "parameters": {"type": "object", "properties": props, "required": req}}})
    return out


def run(task: str, actor: str = "agent", route: str | None = None,
        system_prompt: str | None = None, model: str | None = None,
        run_id: str | None = None, history: list[dict] | None = None) -> dict:
    """Jalankan loop agen. Kembalikan {answer, steps, used_tools, ok}.
    system_prompt: override system default (untuk agent khusus, mis. RadarAgent).
    model: override model route (pilihan user dari dropdown UI).
    run_id: bila diisi, tiap langkah/tool-call juga di-emit ke agent_progress agar
    UI bisa poll progres live (GET /api/agents/progress/{run_id}). Tanpa run_id
    perilaku lama utuh (no-op).
    history: pesan-pesan sebelumnya di sesi chat (memori multi-turn) — diselipkan
    antara system prompt dan pesan user terbaru agar agent ingat konteks."""
    route = route or AGENT_ROUTE
    model = model or gateway.MODELS.get(route, gateway.MODELS["prose"])
    events.audit(actor, "AGENT_RUN", f"task={task[:160]!r} route={route} model={model}")
    if run_id is None:
        run_id = agent_progress.new_run(task, actor, model)
    agent_progress.bind(run_id)
    agent_progress.emit("think", "info", run_id=run_id,
                        summary=f"Agent mulai — model {model}, task: {task[:120]}")

    if not gateway.available():
        agent_progress.emit("final", "done", run_id=run_id, ok=False,
                            summary="LLM gateway offline — agent tak bisa bekerja.")
        agent_progress.finish(run_id, ok=False) if run_id else None
        return {"ok": False, "answer": "LLM gateway offline — agent tak bisa bekerja. "
                                       "Cek asisten AI_API_KEY / provider.", "steps": [],
                "run_id": run_id}

    messages = [{"role": "system", "content": system_prompt or _SYSTEM}]
    if history:
        for h in history:
            role = h.get("role")
            if role in ("user", "assistant") and h.get("content"):
                messages.append({"role": role, "content": str(h["content"])[:6000]})
    messages.append({"role": "user", "content": task})
    oai_tools = _openai_tools()
    steps: list[dict] = []
    used = set()

    for i in range(MAX_STEPS):
        try:
            r = httpx.post(
                f"{gateway.BASE}/chat/completions",
                headers={"Authorization": f"Bearer {gateway.KEY}"},
                json={"model": model, "temperature": gateway.TEMP, "messages": messages,
                      "tools": oai_tools, "tool_choice": "auto",
                      "max_tokens": int(os.environ.get("LLM_MAX_TOKENS", "700"))},
                timeout=TIMEOUT)
            r.raise_for_status()
            msg = r.json()["choices"][0]["message"]
        except Exception as e:
            events.audit(actor, "AGENT_ERROR", f"LLM call gagal: {type(e).__name__}")
            agent_progress.emit("think", "done", run_id=run_id, ok=False,
                                summary=f"LLM error pada langkah {i+1}: {type(e).__name__}")
            if run_id:
                agent_progress.finish(run_id, ok=False,
                                      answer=f"LLM error pada langkah {i+1}")
            agent_progress.unbind()
            return {"ok": False, "steps": steps, "run_id": run_id,
                    "answer": f"LLM error pada langkah {i+1}: {type(e).__name__}. "
                              f"Langkah yang sudah jalan tetap tercatat di audit."}

        tcalls = msg.get("tool_calls") or []
        if not tcalls:
            # jawaban akhir — loop selesai
            answer = (msg.get("content") or "").strip()
            steps.append({"kind": "final", "text": answer})
            events.audit(actor, "AGENT_DONE", f"{len(steps)} langkah, tools={sorted(used)}")
            agent_progress.emit("final", "done", run_id=run_id, ok=True,
                                summary="Agent selesai — jawaban akhir tersusun.",
                                detail=answer[:280])
            if run_id:
                agent_progress.finish(run_id, ok=True, answer=answer)
            agent_progress.unbind()
            return {"ok": True, "answer": answer, "steps": steps,
                    "used_tools": sorted(used), "model": model, "run_id": run_id}

        # eksekusi tiap tool yang diminta model
        messages.append({"role": "assistant", "content": msg.get("content") or "",
                         "tool_calls": tcalls})
        for tc in tcalls:
            name = tc["function"]["name"]
            try:
                args = json.loads(tc["function"].get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {}
            used.add(name)
            result = tools.call(name, args, actor=actor)
            steps.append({"kind": "tool", "tool": name, "args": args,
                          "ok": result.get("ok", False),
                          "result": result.get("data") if result.get("ok") else None,
                          "error": result.get("error")})
            messages.append({"role": "tool", "tool_call_id": tc.get("id", ""),
                             "name": name,
                             "content": json.dumps(result, ensure_ascii=False)[:4000]})

    # Batas langkah tercapai — TUTUP run dengan rapi agar UI tak stuck "running".
    # Ringkas temuan jadi NARASI kebaca (bukan dump dict) agar actionable.
    partial = _summarize(steps, used)
    events.audit(actor, "AGENT_TRUNCATED", f"{len(steps)} langkah, tools={sorted(used)}")
    agent_progress.emit("final", "done", run_id=run_id, ok=True,
                        summary="Batas langkah tercapai — ringkasan parsial tersusun.",
                        detail=partial[:280])
    if run_id:
        agent_progress.finish(run_id, ok=True, answer=partial)
    agent_progress.unbind()
    return {"ok": True, "answer": partial, "steps": steps,
            "used_tools": sorted(used), "model": model, "run_id": run_id,
            "truncated": True}


def _brief(tool: str, d: dict) -> str | None:
    """Satu baris narasi per tool untuk ringkasan akhir — temukan hal penting, bukan dump."""
    if not isinstance(d, dict):
        return None
    a = d.get("asset") if isinstance(d.get("asset"), dict) else d
    if tool == "fleet_recon":
        wr = a.get("primary_webroot") or "?"
        sk = ",".join(a.get("stack_keys") or []) or "?"
        ws = a.get("webshell_count", 0)
        cve = len(a.get("cve_hints") or [])
        lk = a.get("leakix") or {}
        lks = ("LeakIX MALICIOUS" if lk.get("malicious") else
               (f"LeakIX terekspos port {','.join(map(str, lk.get('ports', [])))}" if lk else ""))
        bf = (a.get("logs") or {}).get("ssh_bruteforce") or ""
        bits = [f"webroot={wr}", f"stack={sk}", f"webshell={ws}", f"cve={cve}"]
        if lks: bits.append(lks)
        if bf: bits.append("⚠ bruteforce SSH terdeteksi")
        return "Recon: " + " | ".join(bits)
    if tool == "fleet_list":
        nodes = d if isinstance(d, list) else d.get("data", d)
        if isinstance(nodes, list):
            return f"Fleet: {len(nodes)} node — " + ", ".join(str(n.get('name')) for n in nodes[:6])
        return "Fleet: daftar node"
    if tool == "ssh_exec":
        host = d.get("host") or d.get("server") or "node"
        out = (d.get("stdout") or d.get("out") or "").strip()
        first = next((ln for ln in out.splitlines() if ln.strip()), "")
        return f"SSH {host}: {first[:110]}"
    if tool == "intel_lookup":
        v = d.get("verdict", "?")
        ind = d.get("indicator", "?")
        return f"Intel {ind}: {v}"
    if tool == "leakix_search":
        n = len(d.get("results") or d.get("leaks") or [])
        return f"LeakIX: {n} hasil" if n else "LeakIX: tak ada exposure"
    if tool == "fleet_quarantine":
        return f"🔒 Karantina: {d.get('quarantined_to') or d.get('path') or '?'}"
    if tool == "fleet_remediate":
        return (f"🧹 Remediasi: {len(d.get('actions', []))} aksi, "
                f"{len(d.get('quarantined', []))} file dikarantina")
    if tool == "patrol":
        return f"Patrol: {d.get('verdict', d.get('error', '?'))}"
    if tool == "propose_block":
        return f"🚫 Usulan blokir: {d.get('ip', '?')}"
    if tool.startswith("radar_"):
        cve = d.get("cve") or d.get("id") or ""
        return f"0-Day Radar: {cve or 'hasil'}"
    return f"{tool}: selesai"


def _summarize(steps: list[dict], used: set) -> str:
    """Susun ringkasan akhir yang kebaca dari langkah-langkah tool."""
    lines = ["⚠ Investigasi terpotong (batas langkah). Temuan parsial:", ""]
    seen = 0
    for s in steps:
        if s.get("kind") != "tool":
            continue
        tool = s.get("tool", "?")
        if s.get("ok") and isinstance(s.get("result"), dict):
            b = _brief(tool, s["result"])
        else:
            b = f"{tool}: ✗ {str(s.get('error'))[:90]}"
        if b:
            lines.append(f"• {b}")
            seen += 1
    if not seen:
        lines.append("(belum ada temuan — agent terpotong sebelum tool berhasil)")
    lines.append("")
    lines.append(f"Tools dipakai: {', '.join(sorted(used)) or '—'}")
    return "\n".join(lines)
