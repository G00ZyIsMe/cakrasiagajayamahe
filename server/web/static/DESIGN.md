# CAKRA SIAGA — Modern Enterprise SecOps Design System

## Filosofi Desain
Konsol operasi pertahanan terintegrasi yang modern, ramah pengguna, dan berhirarki visual jelas. Menggantikan tampilan AI hyper-dark yang kaku menjadi antarmuka SOC profesional (selevel CrowdStrike/Datadog/GitHub Security).

## Hirarki Navigasi & Sub-Menu
Menu atas punya lima grup. DLP selalu paling depan:
1. **DLP**: DLP (`/dlp.html`), Remote Assist (`/remote.html`)
2. **Akses**: Akses Server (`/akses.html`)
3. **Pemantauan**: Dashboard (`/index.html`, juga `/` dan `/dashboard`), Laporan (`/report.html`),
   Aktivitas Endpoint (`/aktivitas.html`)
4. **Akun**: Portal Saya (`/my.html`), Admin (`/admin.html`), Pengguna (`/users.html`),
   Pengaturan (`/pengaturan.html`)
5. **Panduan**: Panduan (`/panduan.html`), untuk semua peran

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
- Logo (CAKRA-47) adalah logo tim Cakra Siaga (gambar raster, latar hitam). Path-nya
  hanya di `BRAND` dalam `garuda.js`; menu, layar masuk, dan cetakan ikut berubah:
  - `logo` / `logoWebp` = `logo-mark.png|webp` (240×85): tanda "CS" lebar untuk menu
    atas, tampil 62×22 px di kotak hitam. Potongan persegi tidak terbaca, jadi tempatnya
    lebar. Di HP (≤420 px) tulisan CAKRA SIAGA di sebelahnya disembunyikan (tetap
    terbaca pembaca layar).
  - `logoFull` / `logoFullWebp` = `logo-full.jpg|webp` (840×560): logo lengkap di atas
    kartu masuk (lebar kartu 400 px, di HP selebar layar). `alt="Cakra Siaga"` karena
    di sini logo adalah isi; di tempat lain gambar logo dekoratif (`alt=""`).
  - `logoPrint` = `logo-name.jpg`: "CS" + tulisan CAKRA SIAGA untuk kepala cetakan
    Laporan dan lembar karyawan di Panduan.
  - Favicon: `favicon-32.png` dan `apple-touch-icon` `favicon-180.png`.
  - Pakai `<picture>` (webp + jpg/png cadangan); `CAKRA_BRAND.fill(picture, 'logoFull')`
    mengisinya dari `BRAND`. Jangan menggambar ulang logo; berkas sumber besar
    (3072 px) tidak masuk repo. Total gambar logo < 250 KB.
- Status (CAKRA-80): satu komponen `CakraState(el, 'loading'|'empty'|'error', {text, detail, retry})`
  (`cakra-boot.js`, juga `Cakra.state`). Memuat = skeleton + "Memuat data…"; kosong = "Belum ada
  data pada periode ini" + **Muat ulang**; galat = "Gagal memuat data" + **Coba lagi**. Di HTML,
  `data-state-init="loading"` pada wadah/`<tbody>` kosong. Jangan menulis teks "Memuat…" sendiri.
- Kepala halaman (CAKRA-80): paling banyak dua tombol (plus tema); tidak ada tautan yang
  mengulang menu atas. Tab satu baris, digeser ke samping (tidak membungkus).
- Tabel padat: `table.cols-priority.sticky-first`, kolom sekunder `th.col-more`,
  `Cakra.denseTable('#id')` menambah tombol **Detail** di kepala kartu.
- Footer tipis: versi build (`/api/me` → `build`, atau env `CAKRA_BUILD`) dan tautan Panduan.
- Halaman Playbook Builder dihapus; `/playbooks` dialihkan ke `/pengaturan.html#kebijakan`.
  Dokumen dilindungi (sidik jari SHA-256) ada di Pengaturan > Kebijakan
  (`/api/dlp/protected-docs`); API playbook dan payload bertanda tangan untuk agen tetap.
- Fokus keyboard selalu terlihat (`:focus-visible`), menu bisa dibuka dengan Tab dan
  ditutup dengan Esc. Lebar HP (390 px) tidak boleh menggeser halaman ke samping.

## Komponen bersama (CAKRA-41)
Semua aturan ada di blok terakhir `garuda.css` ("CAKRA-41: shared components") dan
helper di `garuda.js` (`window.Cakra`). Halaman tidak membuat gaya sendiri untuk ini.
- **Tombol**: satu gaya `.btn`, huruf biasa (bukan huruf besar), sans 13px, sudut 3px.
  Varian: `.primary` (aksi utama, satu per area), `.danger` (hapus, cabut), `.small`
  (di tabel dan kepala kartu, 12px). Tidak ada tombol mono atau huruf besar.
- **Label**: satu gaya untuk label isian (`.field label`, `.form-label`), judul kolom
  tabel (`th`) dan nama angka (`.stat .lbl`): sans 12px tebal 600, warna muted, huruf biasa.
- **Tag**: satu gaya `.tag` (`ok`, `warn`, `bad`, `info`): sans 12px, sudut 3px, huruf biasa.
- **Isian**: input teks, select, dan textarea di `.field`/`.form-group` selebar kolomnya.
  Lebar tetap hanya untuk angka pendek (`type="number"`, maks 12rem).
- **Modal**: `.modal-back > .modal` (kepala `.modal-head h2` atau `.modal-h`, tombol
  `.modal-actions`). `garuda.js` menahan fokus di dalam modal, Esc menekan tombol tutup
  (`[data-close]`, `[data-ask=cancel]`, `.modal-close`), fokus kembali ke tombol pembuka.
  `data-modal-esc="off"`: Esc tidak menutup (login). `data-modal-keys="own"`: modal
  mengurus tombolnya sendiri (terminal).
- **Konfirmasi (CAKRA-45)**: tidak ada `confirm()`/`prompt()`/`alert()` bawaan browser.
  Pakai `await Cakra.confirm({title, text, ok, danger})` (judul = aksinya, tombol = kata
  kerjanya, fokus awal di Batal, Esc = batal) atau `Cakra.ask({fields})` untuk isian;
  info singkat lewat `Cakra.toast`. Kalau batal, kembalikan isian ke nilai lama.
- **Toast**: `#toasts > .toast.ok|.err`, paling banyak 2; yang lama tergeser.
  Pakai `Cakra.toast(pesan, ok)`.
- **Kata dari kode server**: satu kamus `Cakra.label(jenis, kode)` (jenis: `status`,
  `severity`, `action`, `mode`, `role`, `audit`, `event`, `rule`, `suppress`, `channel`).
  Status: terbuka, diselidiki, ditangani, selesai, ditutup. Tingkat: rendah, sedang,
  tinggi, kritis. Tindakan: dilaporkan, diblokir. Kode baru ditambahkan di kamus itu.
- **Detail audit**: kalimat pendek lewat `Cakra.detailCell(detail)`; JSON hanya di
  tombol **Detail**.
- **Pesan galat** menyebut nama isian seperti di layar, bukan nama kunci (contoh:
  "Batas ukuran file (MB) harus antara 1 dan 100"). Server mengirim kuncinya di `field`.
- **Tabel di HP**: tabel dengan kelas `cards-sm` menjadi kartu di bawah 600px (nama
  kolom kiri, nilai kanan, Tingkat dan Status paling atas). Tab menjadi 2 kolom, 14px.
- **Aksesibilitas**: satu `main` per halaman (plus tautan "Lompat ke isi halaman"),
  tabel yang bisa digeser bisa difokus dan bernama, kolom tanpa judul punya teks
  tersembunyi "Aksi", select di tabel diberi nama ("Mode untuk peran Operator").
  Menu: Enter, Spasi, dan panah bawah membuka daftar; panah atas/bawah berpindah; Esc menutup.
- **Kontras**: teks kecil dan judul kolom minimal 4,5:1 di tema terang dan gelap.
- **Halaman ditolak (403)**: tetap di dalam kerangka aplikasi, menyebut peran pengguna,
  tombol ke Dashboard.

## Desain Token & Visual
- **Palet Warna**: Deep Slate Navy (`#0b101b`), Elevated Surface (`#121a29`), Card Surface (`#162235`), Slate Border (`rgba(148, 163, 184, 0.12)`).
- **Aksen & Status**: Emas Garuda Amber (`#f59e0b`), Cyber Blue (`#3b82f6`), Emerald Ok (`#10b981`), Crimson Error (`#ef4444`), Sky Info (`#0ea5e9`), Purple AI (`#a855f7`).
- **Tipografi**: Human-friendly sans-serif (`Inter`, `system-ui`, `-apple-system`) untuk navigasi, judul, dan teks penjelasan; Monospace murni untuk data teknis (IP, SHA-256, CVE, port, dan timestamp).
- **Komponen**: KPI stats cards, pulsing live health badge, clean empty states, dan modal dialog frosted glass.
- **Integritas Logika**: Seluruh ID, event handler, endpoint API, dan skrip JavaScript asli dipertahankan tanpa modifikasi logika.

## Panduan (CAKRA-42)
- Halaman `/panduan.html` untuk semua peran yang sudah masuk, termasuk `user`. Isinya
  bab per halaman; tiap bab dan langkah diberi `data-roles` (peran atau grup `READ`,
  `CASE`, `FLOW`, `OPS`, `ADMIN`, `CONTROL`, `REC`, `ALL`, sama dengan `core/access.py`).
  Peran lain tidak melihat langkah yang tidak bisa mereka kerjakan. Admin bisa memilih
  peran lain atau "Semua peran" untuk dicetak.
- Fitur atau tombol baru: tambahkan langkahnya di bab yang sesuai, dengan `data-roles`
  menurut aturan izin di server, bukan menurut tombol yang tampil.
- Screenshot di `server/web/ui/assets/panduan/` (JPEG, lebar 1440 dan 390 untuk HP),
  `loading="lazy"`, `alt`, `width`/`height`. Ambil dari server lokal dengan data contoh,
  jangan dari server klien.
- Istilah memakai kata dari `Cakra.label` (`<dt data-term="jenis:kode">`).
- Cetak: satu bab per halaman A4. **Cetak panduan karyawan** mencetak bab Panduan
  karyawan saja, harus muat satu halaman. `test_cakra42_guide` memeriksa semuanya.
