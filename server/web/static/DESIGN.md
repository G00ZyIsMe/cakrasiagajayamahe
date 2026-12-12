# CAKRA SIAGA — Modern Enterprise SecOps Design System

## Filosofi Desain
Konsol operasi pertahanan terintegrasi yang modern, ramah pengguna, dan berhirarki visual jelas. Menggantikan tampilan AI hyper-dark yang kaku menjadi antarmuka SOC profesional (selevel CrowdStrike/Datadog/GitHub Security).

## Hirarki Navigasi & Sub-Menu
Konsol punya delapan halaman dalam 3 menu dropdown. DLP selalu paling depan:
1. **DLP**
   - DLP (`/dlp.html`)
   - Playbook Builder (`/playbooks.html`)
   - Remote Assist (`/remote.html`)
2. **Pemantauan**
   - Dashboard (`/index.html`, juga `/` dan `/dashboard`)
   - Laporan (`/report.html`)
3. **Akun**
   - Portal Saya (`/my.html`)
   - Admin (`/admin.html`)
   - Pengguna (`/users.html`)

Menu dibuat oleh `server/web/ui/assets/js/garuda.js` (`menuGroups`). Halaman tidak
punya sidebar sendiri. Halaman yang ditolak server untuk suatu peran tidak tampil.

Halaman yang sudah dihapus (`_REMOVED_PAGES` di `server/app.py`) dialihkan ke
`/dlp.html`. Jangan membuat tautan ke alamat itu; `test_access` memeriksanya.
SIEM dan SOAR ikut dihapus (DLP saja); insiden, hub, dan detail run DLP ada di `/dlp.html`.

## Halaman acuan, bahasa, dan logo (CAKRA-27)
- Halaman DLP (`/dlp.html`) adalah acuan tata letak dan warna: `topbar` (eyebrow, judul,
  subjudul, tombol), `.stats/.stat`, `.card/.card-h/.card-b`, `.grid2`, `.table.dense`,
  `.empty`, `.hint`, `.tag`. Halaman lain memakai komponen yang sama.
- Bahasa Indonesia saja, kata sederhana. Istilah teknis hanya bila tidak ada padanan
  (DLP, playbook, hub, IMAP/SMTP, MFA, SHA-256). Tanpa istilah lab ("Lab Merah",
  "scope-locked", "Lingkup").
- Logo ada di satu file: `server/web/ui/assets/logo.svg` (path di `BRAND` dalam
  `garuda.js`). Logo baru cukup mengganti file itu; menu, layar login, dan cetakan
  laporan ikut berubah.
- Status: tiap halaman memakai `.page-state.err` dengan tombol **Coba lagi** untuk
  galat, teks "Memuat…" saat memuat, dan `.empty` untuk data kosong.
- Fokus keyboard selalu terlihat (`:focus-visible`), menu bisa dibuka dengan Tab dan
  ditutup dengan Esc. Lebar HP (390 px) tidak boleh menggeser halaman ke samping.

## Desain Token & Visual
- **Palet Warna**: Deep Slate Navy (`#0b101b`), Elevated Surface (`#121a29`), Card Surface (`#162235`), Slate Border (`rgba(148, 163, 184, 0.12)`).
- **Aksen & Status**: Emas Garuda Amber (`#f59e0b`), Cyber Blue (`#3b82f6`), Emerald Ok (`#10b981`), Crimson Error (`#ef4444`), Sky Info (`#0ea5e9`), Purple AI (`#a855f7`).
- **Tipografi**: Human-friendly sans-serif (`Inter`, `system-ui`, `-apple-system`) untuk navigasi, judul, dan teks penjelasan; Monospace murni untuk data teknis (IP, SHA-256, CVE, port, dan timestamp).
- **Komponen**: KPI stats cards, pulsing live health badge, clean empty states, dan modal dialog frosted glass.
- **Integritas Logika**: Seluruh ID, event handler, endpoint API, dan skrip JavaScript asli dipertahankan tanpa modifikasi logika.
