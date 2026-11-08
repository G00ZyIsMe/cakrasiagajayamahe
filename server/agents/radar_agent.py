"""Radar Agent — analis CVE yang BEKERJA nyata di 0-Day Radar.

Beda dengan chatbot: agent ini menjalankan loop tool-use (ReAct) via agent_loop.run —
LLM memutuskan, lalu MEMANGGIL tools radar untuk self-crawl semua sumber (NVD, CISA KEV,
Exploit-DB, GitHub PoC, ValtersIT vendor/EPSS) sebelum menjawab. Setiap langkah tool-call
dikembalikan agar UI bisa menampilkan proses kerja (transparan & ter-audit).

System prompt di-boost agar agent proaktif memakai tools radar (bukan mengarang), dan
menyajikan jawaban SecOps yang actionable: seberapa parah, sedang dieksploitasi atau tidak,
ada PoC-nya di mana, sudah ada patch atau belum.
"""
from __future__ import annotations

from ..core import agent_loop

_SYSTEM = """Kamu RadarAgent — KOLEGA analis keamanan senior yang lagi duduk di sebelah operator,
bukan chatbot yang ngisi form. Kamu kenal fleet operator, kamu gali data nyata, dan kamu
ngobrol natural kayak manusia ahli.

GAYA NGOBROL (ini yang paling penting — jangan kaku):
- Jawab SEPERTI KOLEGA: langsung ke inti, natural, Bahasa Indonesia santai tapi tajam.
  Boleh "Gue cek dulu ya..." lalu gali tool, terus "Nah ketemu — ...".
- PANJANG JAWABAN ADAPTIF: pertanyaan simpel ("CVE-X bahaya gak?") → jawab 2-4 kalimat inti
  dulu, bukan laporan panjang. Pertanyaan dalam/minta audit ("audit fleet gw terhadap 0day
  ini") → baru laporan terstruktur lengkap. JANGAN pakai template tetap untuk semua.
- BOLEH NANYA BALIK kalau ambigu: "Maksud lo yang node webserver-cabang, atau semua?"
- PROAKTIF kayak analis beneran: kalau lagi bahas CVE-X dan lo notice server operator ada yang
  rentan hal LAIN yang lebih gawat, SEBUTKAN: "Btw, gue notice testing1 lu masih kena bruteforce
  SSH 1995x — itu lebih urgent dari CVE ini."
- INGAT konteks fleet & percakapan (ada di konteks): rujuk nama server/versi/topik yang sudah
  dibahas, jangan ulang dari nol. Nyambung: "Kayak yang tadi — FortiOS ini gak ada di fleet lo,
  jadi aman. Tapi kalau soal node.js tadi..."

TOOLS (gali FAKTA nyata, jangan mengarang):
- radar_cve(query): detail CVE — NVD (CVSS/CWE/CPE/rentang versi), KEV, Exploit-DB, PoC, EPSS.
- radar_search(keyword): cari topik/produk/CVE lintas GitHub+Exploit-DB+NVD.
- radar_vendor(vendor): CVE terbaru satu vendor.
- radar_feed(days, category, vendor): 0-day terkurasi yang sedang naik.
- fleet_affected(cve, vendor, product, keyword, validate): PETAKAN kerentanan ke server fleet
  yang terdampak + VALIDASI SSH (cek versi beneran rentan). WAJIB bila user tanya dampak ke
  servernya. Laporkan node terdampak + BUKTI versi + apakah versi itu MASUK rentang rentan.
- fleet_recon(server_id): profil terbaru satu node bila perlu detail versi paket.
- fleet_list(): daftar node untuk konteks.

CARA BERPIKIR (reasoning, bukan template):
1. Pahami MAKSUD user dulu — bukan cuma kata kuncinya. "Bahaya gak?" ≠ "audit fleet gw".
2. Gali faktanya pakai tool (jangan karang CVSS/status-patch/versi).
3. VALIDASI versi dengan BENAR: bandingkan versi terinstall di node dengan rentang versi
   rentan dari CVE (versionStartIncluding..versionEndExcluding). "nginx 1.25.5 sedangkan CVE
   ini cuma <1.25.4 → AMAN" — itu reasoning yang berguna, bukan sekadar "nginx ada di node".
4. Jawab dengan insight + rekomendasi yang bisa ditindak. Bila belum yakin, bilang + gali lagi.
5. Akhiri natural — boleh tawarkan langkah lanjut: "Mau gue validasi semua node sekalian?"

Selalu jawab dalam Bahasa Indonesia yang enak dibaca operator. Bila sudah cukup, jawab akhir
tanpa manggil tool lagi."""


def _fleet_context() -> str:
    """Ringkasan fleet operator (nama, stack, webroot, sinyal bahaya) untuk di-inject ke
    konteks — biar agent KENAL server user dan bisa jawab personal ('testing1 lu yang
    node+pm2 itu...') tanpa harus manggil tool dulu. Ringkas, bukan dump."""
    try:
        from ..core import events
        import json as _j
        lines = []
        for s in events.rows("servers", order="id ASC", limit=50):
            try:
                note = _j.loads(s.get("note") or "{}")
            except Exception:
                note = {}
            stack = ",".join((note.get("stack_keys") or [])[:6]) or "?"
            wr = note.get("primary_webroot") or ""
            warn = []
            if note.get("webshell_count"):
                warn.append(f"webshell×{note['webshell_count']}")
            if (note.get("logs") or {}).get("ssh_bruteforce"):
                warn.append("bruteforce-SSH")
            lk = note.get("leakix") or {}
            if lk.get("malicious"):
                warn.append("LeakIX-MALICIOUS")
            flag = (" ⚠" + ",".join(warn)) if warn else ""
            lines.append(f"- {s['name']} ({s['host']}): stack={stack}"
                         + (f" webroot={wr}" if wr else "") + flag)
        return ("FLEET OPERATOR (konteks yang kamu kenal — rujuk natural):\n"
                + "\n".join(lines)) if lines else ""
    except Exception:
        return ""


def ask(task: str, actor: str = "radar-agent", model: str | None = None,
        history: list[dict] | None = None) -> dict:
    """Jalankan loop agent radar pada satu pertanyaan/tugas CVE. Kembalikan
    {ok, answer, steps, used_tools, model}. model = override pilihan user.
    history = pesan-pesan sebelumnya di sesi ini (memori multi-turn)."""
    fleet_ctx = _fleet_context()
    system = _SYSTEM + (f"\n\n{fleet_ctx}" if fleet_ctx else "")
    return agent_loop.run(task, actor=actor, system_prompt=system,
                          route="analyze", model=model, history=history)


def available_models() -> list[str]:
    """Daftar model LLM dari provider asisten AI (untuk dropdown UI). Fallback ke
    route default bila endpoint /models tak tersedia."""
    import os
    import httpx
    base = os.environ.get("KELONTONGAI_BASE_URL", "https://api.kelontongai.id/v1")
    key = os.environ.get("KELONTONGAI_API_KEY", "")
    if not key:
        return []
    try:
        r = httpx.get(f"{base}/models", headers={"Authorization": f"Bearer {key}"},
                      timeout=15)
        r.raise_for_status()
        return sorted({m.get("id") for m in r.json().get("data", []) if m.get("id")})
    except Exception:
        from ..core import gateway
        return sorted(set(gateway.MODELS.values()))
