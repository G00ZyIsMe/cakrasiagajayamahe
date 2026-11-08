# CAKRA SIAGA — Build Notes (Rebuild Hardened)

> Dokumen rebuild: CAKRA SIAGA adalah evolusi GarudaSecOps, digabung dengan praktik
> keamanan TERMOS dan UX legit shb. Setiap klaim di sini ada kode pendampingnya.

**Kartika Cyber Hackathon 2026** — PUSSIBERAD × CODEPOLITAN
Kriteria juri: relevansi TNI AD (25) · inovasi (25) · prototipe hidup (25) · kelayakan (15) · dokumentasi (10)

---

## 1. Kenapa Rebuild

GarudaSecOps v1 sudah punya falsafah benar (HITL, scope-lock, LLM-bukan-pengemudi,
deterministik), tapi implementasinya "kaku": panel tanpa auth, SSH tanpa host-key
verify, kredensial plaintext, patch engine dangkal, dan tidak ada terminal ke node.

CAKRA SIAGA memperbaiki semua itu dengan mengambil yang terbaik dari dua referensi:
- **TERMOS** — klien SSH Electron dengan vault terenkripsi & crypto yang benar.
- **shb** — panel multi-server dengan web terminal (kami ambil HANYA sisi defensifnya).

## 2. Yang Diambil dari Tiap Referensi

| Sumber | Diambil | Tidak diambil |
|---|---|---|
| GarudaSecOps | scope-lock, pipeline 4-agent, HITL, audit, determinisme, Lab Merah | — |
| TERMOS | vault Argon2id→HKDF→XChaCha20, known-host SSH verify, auth token+rate-limit, rigor patch | Electron/E2E sync (di luar scope demo) |
| shb | konsep web terminal SSH + fleet grid UX | ⛔ gs-netcat C2, persistence generator, reverse-shell dropper |

## 3. Perbaikan Teknis (inti "kaku" → paten)

1. **Auth (`core/auth.py`)** — semua `/api/*` dilindungi `Depends(require_auth)`.
   Password admin di-hash Argon2id; yang disimpan di DB hanya SHA-256 dari token
   (DB leak ≠ sesi aktif). Rate-limit + lockout progresif pada login gagal.
   Mode dev: password kosong → auth off, tapi DIAUDIT sebagai `AUTH_DISABLED`.

2. **Known-host SSH verify (`core/fleet.py::_PinnedHostKeyPolicy`)** — menggantikan
   `AutoAddPolicy`. Saat enroll, fingerprint host key direkam (TOFU). Koneksi
   berikutnya ditolak bila host key berubah → cegah MITM, audit `HOST_KEY_MISMATCH`.

3. **Vault terenkripsi (`core/vault.py`)** — private key SSH fleet & kredensial lain
   disimpan terenkripsi (Argon2id→HKDF-SHA256→XChaCha20-Poly1305). Di DB hanya ada
   `cred_ref` (pointer), bukan secret.

4. **Terminal SSH ter-scope (`core/terminal.py`)** — WebSocket↔PTY ke node yang
   ter-enroll DAN lolos `scope.enforce`. Setiap sesi diaudit (`TERM_OPEN/CLOSE`).
   Murni defensif: operator masuk ke mesin sendiri dalam ROE.

5. **Patch engine diperdalam (`fleet._RULE_PATCHES`)** — autoindex, server_tokens,
   TLS protocol; fallback LLM bila tak ada rule cocok. Tetap verify-before-apply
   (nginx -t / py_compile / bash -n) + backup + md5 + rollback + repatrol.

6. **Event store hardened (`core/events.py`)** — whitelist tabel/kolom pada query
   dinamis (anti SQLi), WAL mode, audit append-only.

## 4. Falsafah Tetap (dari GarudaSecOps)

- **Manusia pegang gerbang (HITL)** — aksi berisiko berhenti di `proposed` hingga Approve.
- **Scope-lock di kode** — `scope.enforce()` raise `ScopeViolation` di luar manifest.
- **LLM = analis, bukan pengemudi** — circuit-breaker + fallback rules-only; demo hidup tanpa internet.
- **Deterministik** — seed 42, `make reset`, playback mode.
- **Zero destructive primitives** — action space hanya isolasi/patch/rollback.

## 5. Cara Demo (kelayakan)

```bash
cp .env.example .env && make doctor && make up && make demo
```
- Dashboard: `http://localhost:18000` (login → approve HITL)
- Fleet: `http://localhost:18000/fleet` → enroll → Patrol / 🖥 Term / Draft Patch
- Laporan: `http://localhost:18000/api/report` (auto-generate)

Semua berjalan offline (rules-only) bila `KELONTONGAI_API_KEY` kosong.

---

*Dibangun dengan perbaikan nyata — setiap celah lama ada patch pendampingnya.
Demo terbatas di Lab Merah; tidak menciptakan kapabilitas eksploit baru — hanya
mengorkestrasi pertahanan di bawah ROE.*
