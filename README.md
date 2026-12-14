# 🛡 CAKRA SIAGA

> Satu platform SecOps defensif terintegrasi berbasis multi-agent — memeriksa,
> mengamankan, merespons, melaporkan — dengan kendali penuh di tangan manusia (HITL).
>
> **Kartika Cyber Hackathon 2026** (PUSSIBERAD × CODEPOLITAN)
> Kategori: 02 DEFENSIVE SHIELD + 03 CORE INFRA

CAKRA SIAGA adalah **rebuild hardened** dari GarudaSecOps, menggabungkan:
- **GarudaSecOps** → tulang punggung defensif (scope-lock ROE, 4-agent pipeline, HITL, audit).
- **TERMOS** → vault kredensial terenkripsi (Argon2id→HKDF→XChaCha20), known-host SSH verify, auth token.
- **shb (sisi legit)** → web terminal SSH ter-scope + fleet grid UX. **Kapabilitas offensive (C2/persistence/reverse-shell) TIDAK dibawa.**

## Apa yang Baru (perbaikan dari GarudaSecOps yang "kaku")

| # | Masalah lama | Perbaikan di CAKRA SIAGA |
|---|---|---|
| 1 | 🔴 Semua `/api/*` terbuka tanpa auth | ✅ Token Bearer + rate-limit + lockout progresif (`core/auth.py`) |
| 2 | 🔴 `paramiko.AutoAddPolicy` (rawan MITM) | ✅ Known-host verification TOFU — host key berubah → **ditolak** + audit (`core/fleet.py`) |
| 3 | 🟡 Kredensial plaintext | ✅ Vault terenkripsi Argon2id→HKDF→XChaCha20 (`core/vault.py`) |
| 4 | 🟡 Patch rules cuma 1 | ✅ Rules diperdalam (autoindex, server_tokens, TLS) + LLM fallback (`fleet._RULE_PATCHES`) |
| 5 | 🟡 Tak ada terminal ke node | ✅ Terminal SSH **ter-scope** via WebSocket+PTY (`core/terminal.py`) — bukan C2 |
| 6 | 🟢 Audit ada | ✅ Tetap append-only (JSONL + SQLite), kini mencatat TERM_OPEN/CLOSE & AUTH |

## Quickstart

```bash
cp .env.example .env          # isi GARUDA_ADMIN_PASSWORD + GARUDA_VAULT_PASSPHRASE
make doctor                   # cek docker & port
make up                       # naikkan Lab Merah + orchestrator
make demo                     # attack stream + pipeline end-to-end
```

Buka `http://localhost:18000` → **login** (password dari `.env`) → approve HITL.
Halaman utama: `http://localhost:18000/dlp.html` (DLP).

### API modul lama (mati secara default)

API modul yang halamannya sudah dihapus (C2, fleet, EDR, radar, hunting, sandbox,
agen LLM, dan bagian SIEM/SOAR yang tidak dipakai halaman DLP) menjawab **404**
dan job latarnya tidak jalan, kecuali `.env` berisi `CAKRA_LEGACY_MODULES=1`.
Pemasangan baru untuk klien: biarkan kosong. Daftar endpoint yang dimatikan dan yang
tetap jalan ada di `server/core/legacy.py`.

## Arsitektur

```
server/
├── app.py            FastAPI orchestrator (auth-wired, patrol loop, WS terminal)
├── core/
│   ├── scope.py      Scope-lock ROE (hard-refuse + audit di luar manifest)
│   ├── events.py     Event store SQLite + JSONL audit (append-only, SQLi-hardened)
│   ├── auth.py       Token Bearer + Argon2id + rate-limit  ← BARU
│   ├── vault.py      Vault terenkripsi Argon2id→HKDF→XChaCha20  ← BARU
│   ├── fleet.py      SSH + known-host verify + patrol + patch HITL + rollback
│   ├── gateway.py    LLM gateway, fallback rules-only (demo offline aman)
│   └── terminal.py   WebSocket SSH PTY ter-scope  ← BARU
├── agents/           scout → analyst → soc → infra
└── web/templates/    dashboard / fleet grid / terminal (xterm.js)
```

## Batasan ROE

Demo terbatas pada Lab Merah. Scope-lock di kode (`scope.py::enforce`) — target di luar
`tools/scope.manifest.json` **ditolak keras + diaudit**. Tidak ada primitif destruktif
di action space. Lihat `docs/` untuk detail.
