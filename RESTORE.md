# CAKRA SIAGA — Restore dari Backup Source Code

Backup ini berisi **source code lengkap** CAKRA SIAGA (Defensive Ops Console), TANPA data
runtime (database, audit log, reports) & TANPA `.env` (password sengaja dikecualikan demi
keamanan). Ikuti langkah ini di VM baru.

## 1. Prasyarat
- Linux (Debian/Ubuntu direkomendasikan)
- **Docker** + **Docker Compose plugin**
- Port `18000` bebas (default dashboard)

## 2. Extract
```bash
unzip "CAKRA SIAGA-source-backup-*.zip" -d "CAKRA SIAGA"
cd "CAKRA SIAGA"
```

## 3. Buat file .env dari contoh
`.env` tidak disertakan (berisi password). Salin dari contoh lalu isi:
```bash
cp .env.example .env
nano .env   # isi: GARUDA_ADMIN_PASSWORD, SESSION_SECRET, opsional API keys (LeakIX, VirusTotal, ValtersIT, dst)
```
Kunci penting di `.env`:
- `GARUDA_ADMIN_PASSWORD` — password login dashboard.
- `SESSION_SECRET` — string acak panjang (mis. `openssl rand -hex 32`).
- Opsional: `LEAKIX_API_KEY`, `VT_API_KEY`, `VIT_API_KEY` (ValtersIT paid; kosongkan = sandbox), `PDCP_API_KEY`, dsb.

## 4. Jalankan (Docker)
```bash
docker compose up -d --build
```
Dashboard: **http://<IP-VM>:18000** — login dengan `GARUDA_ADMIN_PASSWORD`.

## 5. Fitur utama yang ikut (source ini)
Fleet, Terminal, AI Agents, Threat Hunting, dan Radar hanya lewat API; halamannya sudah dihapus.
- **Dashboard** — armada agen, audit, kill-switch.
- **Fleet / Terminal / AI Agents** — kontrol node, reverse shell, agen AI.
- **Threat Hunting** — LeakIX (kebocoran ter-ekspos), credential leak.
- **0-Day Radar (v2)** — multi-source: **NVD + CISA KEV + Exploit-DB + GitHub + ValtersIT**:
  - Feed 0-day terkurasi (KEV → enrich NVD/EDB).
  - **Vendor Intel**: 900+ vendor (crawl ValtersIT + kurasi hidden: cpanel, cyberpanel,
    plesk, webmin, whmcs, litespeed, proxmox, k8s, docker, fortinet, ...) → CVE per vendor
    dengan CVSS, EPSS, status patch, flag KEV.
  - **Cari CVE/keyword**: format CVE → detail penuh; keyword bebas (mis. `copy-fail`,
    `dirty pipe`) → hasil lintas GitHub/EDB/NVD.
  - PoC GitHub multi-query (ranking stars+kesegaran).
- **Laporan** — generate laporan defensif.

## 6. Catatan migrasi
- Lihat `MIGRASI.md` untuk detail arsitektur & cara memindahkan **data** (bila perlu):
  `data/garuda.db` (SQLite) bisa disalin terpisah bila mau bawa riwayat/audit lama.
  Salin juga `data/audit.key`: tanpa file ini rantai audit tidak bisa diperiksa.
- Setelah memulihkan database yang **lebih lama**, hapus `data/audit_anchor.json`. Kalau
  tidak, panel melaporkan rantai audit terpotong.
- Source ini **tidak** menyertakan `data/`, `reports/`, atau `.env` — semuanya per-VM.

## Troubleshooting
- Port bentrok → ubah `18000` di `docker-compose.yml` & `.env`.
- Gagal build → pastikan Docker Compose v2 (`docker compose version`).
- Vendor/CVE kosong → butuh internet keluar (NVD, KEV, GitHub, valtersit.com) dari VM.
