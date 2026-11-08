"""LLM Gateway — 1 interface, 3 route, fallback deterministik (rules-only).

Semua call OPSIONAL & non-blocking: provider mati / kunci kosong → return None
dan pemanggil jatuh ke rules-only. Circuit-breaker sederhana mencegah hammering
saat provider down. LLM adalah analis, BUKAN pengemudi — pipeline tetap hidup
tanpa internet (syarat demo offline).
"""
from __future__ import annotations

import os
import time

import httpx

BASE = os.environ.get("KELONTONGAI_BASE_URL", "https://api.kelontongai.id/v1")
KEY = os.environ.get("KELONTONGAI_API_KEY", "")
TIMEOUT = float(os.environ.get("LLM_TIMEOUT", os.environ.get("LLM_TIMEOUT_SECONDS", "45")))
TEMP = float(os.environ.get("LLM_TEMPERATURE", "0"))
COOLDOWN = 60.0  # detik; setelah gagal, tidur sebelum coba lagi

MODELS = {
    "classify": os.environ.get("ROUTER_MODEL_CLASSIFY", "deepseek-v4.1-flash"),
    "analyze": os.environ.get("ROUTER_MODEL_ANALYZE", "gpt-6-astra"),
    "prose": os.environ.get("ROUTER_MODEL_PROSE", "gpt-6-astra"),
}

_dead_until = 0.0
# jejak panggilan per-route (untuk panel AI Agents): last_ts, last_ok, calls
ROUTE_STATS: dict[str, dict] = {r: {"calls": 0, "last_ok": None, "last_ts": None} for r in MODELS}


def available() -> bool:
    return bool(KEY) and time.time() >= _dead_until


def status() -> dict:
    """Ringkasan kesehatan gateway + tiap route/model — dipakai panel AI Agents."""
    return {
        "enabled": bool(KEY),
        "base_url": BASE,
        "cooldown_active": time.time() < _dead_until,
        "models": [{"route": r, "model": m, **ROUTE_STATS.get(r, {})} for r, m in MODELS.items()],
    }


def ask(route: str, system: str, user: str, timeout: float | None = None) -> str | None:
    """Kirim 1 prompt ke route LLM. None bila provider mati → caller pakai rules.

    `timeout` overrides the default TIMEOUT for slow routes (e.g. deep malware
    analysis whose provider legitimately takes 30-45s); default keeps TIMEOUT.
    """
    global _dead_until
    if not available():
        return None
    model = MODELS.get(route, MODELS["prose"])
    st = ROUTE_STATS.setdefault(route, {"calls": 0, "last_ok": None, "last_ts": None})
    st["calls"] += 1
    st["last_ts"] = time.time()
    try:
        r = httpx.post(
            f"{BASE}/chat/completions",
            headers={"Authorization": f"Bearer {KEY}"},
            json={
                "model": model,
                "temperature": TEMP,
                # batasi output agar model besar (kimi/glm) tak generate tanpa henti → timeout
                "max_tokens": int(os.environ.get("LLM_MAX_TOKENS", "512")),
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            },
            timeout=timeout if timeout is not None else TIMEOUT,
        )
        r.raise_for_status()
        st["last_ok"] = True
        return r.json()["choices"][0]["message"]["content"].strip()
    except Exception as e:  # provider down/timeout/format aneh → rules-only
        print(f"[gateway:{route}] LLM unavailable → rules-only ({type(e).__name__}: {e})")
        st["last_ok"] = False
        _dead_until = time.time() + COOLDOWN
        return None
