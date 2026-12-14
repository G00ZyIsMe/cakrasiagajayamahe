# Panduan Penggunaan CAKRA SIAGA

**Defensive Operations Console — user manual operasional**

Versi dokumen: 1.0  
Terakhir diperbarui: 30 November 2026

---

## 1. Tentang dokumen ini

Panduan ini menjelaskan urutan penggunaan CAKRA SIAGA dari login sampai pelaporan, berdasarkan halaman dan tombol yang tersedia di aplikasi. Setiap bagian disusun sebagai langkah bernomor agar bisa diikuti saat operasi harian, investigasi, maupun respons insiden.

Ruang lingkup panduan:

- Login dan navigasi dasar.
- Alur harian: dashboard, alert DLP, insiden, laporan.
- DLP: kebocoran data, playbook, dan Remote Assist.
- Administrasi: laporan dan pengguna.

Prasyarat:

1. Akun CAKRA SIAGA yang aktif.
2. Akses jaringan ke alamat panel CAKRA SIAGA.
3. Browser modern yang mendukung WebSocket dan JavaScript.

---

## 2. Login dan navigasi dasar

### 2.1 Masuk ke aplikasi

1. Buka alamat CAKRA SIAGA, misalnya `http://<host>:18082/`.
2. Tunggu halaman **Security Operations Center** tampil.
3. Jika overlay login muncul, isi **Username**.
4. Isi **Kata sandi**.
5. Klik **Masuk ke Konsol**.
6. Tunggu sampai dashboard utama terbuka.

Hasil yang diharapkan: nama pengguna tampil di menu profil, halaman dashboard dapat diakses, dan menu navigasi muncul di bagian atas.

Catatan:

- Gunakan akun yang diberikan administrator. Jangan memakai akun bersama untuk operasi yang berbeda.
- Jika login gagal, periksa kembali username, password, dan status akun.
- `?token=` di URL tidak dipakai lagi. Sesi disimpan di cookie yang tidak bisa dibaca halaman.

### 2.2 Mengenal navigasi utama

Menu navigasi dikelompokkan menjadi enam bagian:

| Grup | Isi |
|---|---|
| DLP | DLP, Playbook Builder, Remote Assist |
| Akses | Akses Server |
| Pemantauan | Dashboard, Laporan |
| Admin | Admin, Pengguna, Pengaturan (hanya superadmin dan admin) |
| Akun | Portal Saya |
| Panduan | Panduan |

Langkah navigasi:

1. Klik nama grup untuk membuka daftar halaman.
2. Klik submenu yang dituju.
3. Gunakan breadcrumb di kiri atas untuk melihat posisi halaman.
4. Gunakan tombol tema di kanan atas untuk mengganti mode terang/gelap.
5. Gunakan menu profil untuk logout.

Catatan:

- Menu hanya menampilkan halaman yang boleh dibuka oleh peran pengguna.
- **Laporan** terbuka di tab yang sama.
- Alamat halaman lama yang sudah dihapus dialihkan ke halaman **DLP**.

---

## 3. Alur kerja harian yang disarankan

1. Buka **Dashboard** dan lihat angka 24 jam: event, diblokir, dilaporkan, alert terbuka, PC online, dan sesi remote aktif.
2. Klik **Alert terbuka** (atau **Buka DLP**) untuk memeriksa alert.
3. Di halaman **DLP**, tandai alert yang sudah diperiksa dengan **Tandai dicek**, atau **False positive** bila salah deteksi.
4. Untuk kasus serius, buka tab **Insiden**, tambahkan catatan, dan ubah status sampai selesai.
5. Buka **Laporan**, pilih periode, lalu **Cetak / PDF**.

---

## 4. Dashboard

Halaman: **Dashboard**  
Route: `/` atau `/index.html`

Dashboard hanya berisi angka DLP:

| Kartu | Arti |
|---|---|
| Event DLP | Event kebocoran data dalam 24 jam |
| Diblokir | Event yang diblokir atau dikarantina |
| Dilaporkan | Event yang dicatat tanpa diblokir |
| Alert terbuka | Alert DLP yang belum dicek (klik untuk membuka DLP) |
| PC online | PC dengan agen Remote Assist yang sedang terhubung |
| Sesi remote aktif | Sesi Remote Assist yang sedang berjalan |

Di bawahnya: **Alert DLP terbaru**, **Orang dengan event terbanyak**,
**Tindakan otomatis terakhir**, dan **Tujuan data**. Data dimuat ulang tiap
menit atau lewat tombol **Muat ulang**. Bila sebagian data gagal dimuat, muncul
pesan dengan tombol **Coba lagi**. Bila Remote Assist dimatikan, dua kartu
terakhir menampilkan "—".

Pipeline lab, temuan kerentanan, inventori aset, ATT&CK, dan antrean
persetujuan HITL sudah tidak ditampilkan. API-nya tetap ada.

---

## 5–8. EDR, SIEM, SOAR, ATT&CK (dihapus)

Halaman SIEM dan SOAR, beserta tab EDR dan ATT&CK di dalamnya, sudah dihapus.
Produk ini hanya DLP. Alamat `/siem`, `/soar`, `/siem.html` dan `/soar.html`
dialihkan ke halaman **DLP**. API dan modulnya tetap jalan.

Yang dipakai DLP pindah ke halaman **DLP**:

- **Insiden**: tab **Insiden** (daftar, buka insiden, status, catatan).
- **Hub konektor** (IMAP, SMTP, webhook, syslog): tab **Playbook & Hub**,
  kartu **Tambah Hub** dan **Hub Konektor** (Test, Jadikan utama, Hapus).
- **Detail run** playbook DLP: tombol **Detail** di tabel **Run SOAR DLP**.
- **Matikan/Aktifkan** playbook SOAR DLP: tabel **Playbook DLP**.
- **Tandai dicek** pada deteksi DLP: tabel deteksi di tab **Ringkasan**.

---

## 9. Laporan DLP

Halaman: **Laporan**  
Route: `/report.html`

1. Buka **Pemantauan → Laporan**.
2. Pilih **Periode** (24 jam, 7, 30, atau 90 hari). Isi **Orang / PC** bila
   laporan hanya untuk satu orang atau satu PC, lalu klik **Terapkan**.
3. Baca kartu **Total event**, **Diblokir**, **Dilaporkan**, dan **Data keluar**.
4. Lihat **Saluran teratas**, **Orang teratas**, **PC teratas**, dan tabel
   **Event terbaru**.
5. Klik **Cetak / PDF**, lalu pilih printer atau **Save as PDF**. Hasil cetak
   memuat logo, judul, periode, dan waktu cetak; menu dan tombol tidak ikut.

Catatan: total, data keluar, saluran, dan orang dihitung dari semua event.
Diblokir, dilaporkan, PC teratas, dan tabel event dihitung dari 500 event
terbaru; bila event lebih banyak, halaman menulis catatan itu.

Laporan asesmen lama (hasil pipeline) masih bisa dibuka di `/report` bila
pernah dibuat.

---

## 10. Manajemen Pengguna

Halaman: **Pengguna**  
Route: `/users.html`

Semua pengelolaan akun ada di halaman ini (dulu sebagian juga ada di **Admin**):
tambah, ubah peran dan status, reset MFA, **Cabut sesi** (Super Admin), hapus,
dan tenant. Halaman **Admin** berisi ringkasan, kebijakan aktif, papan alert,
dan catatan audit, dengan tombol **Kelola pengguna**.

### 10.1 Menambah pengguna

1. Buka **Admin → Pengguna**.
2. Klik **+ Tambah Pengguna**.
3. Isi **Username** (alfanumerik 3–32 karakter, otomatis huruf kecil).
4. Isi **Password** minimal 6 karakter.
5. Pilih **Peran**.
6. Isi **Nama Lengkap**.
7. Isi **Email Satuan / Dinas**.
8. Centang **Akun Aktif** bila akun boleh langsung login.
9. Klik **Simpan Pengguna**.

### 10.2 Peran pengguna

| Role | Akses |
|---|---|
| `operator` | Operasi, alert, radar, sandbox |
| `admin` | Akses penuh operasi dan fleet, kecuali manajemen Super Admin |
| `superadmin` | Akses mutlak dan kontrol pengguna |
| `auditor` | Pemantauan dan baca laporan |

### 10.3 Mengubah pengguna

1. Cari pengguna pada kolom pencarian.
2. Klik **Ubah** pada baris pengguna.
3. Ubah role, nama, email, atau status aktif.
4. Isi password baru hanya jika ingin mereset.
5. Klik **Simpan Perubahan**.

### 10.4 Menghapus pengguna

1. Cari pengguna.
2. Klik **Hapus**.
3. Konfirmasi penghapusan.

Catatan: pengelolaan akun Super Admin hanya bisa dilakukan oleh Super Admin.

---

## 11. Troubleshooting cepat

| Gejala | Pemeriksaan | Tindakan |
|---|---|---|
| Login berulang | Cookie/token `garuda_token` | Hapus token lama, login ulang |
| Halaman 401 | Sesi kedaluwarsa | Login ulang |
| Dashboard kosong | Pipeline belum berjalan | Klik **Jalankan Pipeline** |
| Data tidak berubah | Mode playback/data lama | Klik **Muat Ulang Data** atau regenerasi |
| Pipeline lama | Proses backend | Cek log service, refresh halaman |
| Report 404 | Belum login/token | Login, buka ulang report |
| Print report kosong | Opsi background tidak aktif | Aktifkan background graphics di dialog cetak |

---

## 12. Referensi halaman

| Halaman | Route | Fungsi utama |
|---|---|---|
| Dashboard | `/` atau `/index.html` | Angka DLP 24 jam, alert terbaru |
| DLP | `/dlp.html` | Email/web DLP, karantina, label, insiden, hub, DSPM, insider |
| Laporan | `/report.html` | Laporan DLP per periode, cetak/PDF |
| Playbook Builder | `/playbooks.html` | Aturan DLP |
| Remote Assist | `/remote.html` | Bantuan jarak jauh dengan persetujuan |
| Portal Saya | `/my.html` | Alert pribadi, status agent, privasi |
| Admin | `/admin.html` | Ringkasan admin, papan alert, audit, kebijakan |
| Pengguna | `/users.html` | Semua pengelolaan akun, peran, sesi, tenant |

---

## 13. Catatan operasional

- Selalu mulai dari **Dashboard** untuk melihat kondisi terbaru.
- Validasi target sebelum menyetujui blokir, isolasi, atau penghentian proses.
- Simpan bukti sebagai catatan pada insiden terkait (halaman **DLP**, tab **Insiden**).
- Untuk perubahan konfigurasi besar, catat waktu, operator, dan alasan.
- Jangan membagikan URL yang mengandung token sesi.
- Untuk deployment, service, dan konfigurasi server, gunakan dokumen teknis terpisah: `docs/DOKUMENTASI-LENGKAP.md` dan `docs/DEPLOY-LINUX.md`.


---

## 14. DLP & Data Protection

Halaman **DLP** mengumpulkan kebocoran data dari email gateway dan
web/CASB, menghubungkannya ke SIEM, lalu menjalankan respons SOAR.

### 14.1 Ringkasan

Kartu atas menunjukkan event 24 jam, jumlah diblokir, deteksi terbuka,
aksi SOAR, temuan DSPM, user berisiko tinggi, **FP rate**, dan **MTTC**. Tabel
deteksi menyediakan tombol **False positive**: deteksi ditutup dan pola yang
sama ditahan agar tidak berulang.

Kartu **Mode Operasi** mengubah `detect`/`prevent`. **Token kirim data**
(Pengaturan → Koneksi) membuat satu token per PC untuk agen DLP dan satu
token per departemen untuk ekstensi browser (hanya tampil sekali); token agen
yang dipakai PC lain ditolak, event ekstensi ditandai departemen tokennya. Untuk banyak PC sekaligus pakai **Buat token
untuk banyak PC**. **Tuning Deteksi** mengatur
ambang email/web/volume/DSPM tanpa restart.

### 14.2 Email & Web

- Pilih kanal **Email gateway** atau **Web / CASB**.
- Tempel log (JSON per baris, CEF, atau `key=value`), lalu **Kirim log**.
- Hanya policy-hit atau aksi block/quarantine/report yang diproses.
- **Suppression** menahan user/domain/policy tertentu. Tambahkan manual di
  panel kanan atau lewat tombol False positive pada deteksi.

### 14.3 Playbook & Hub

Playbook DLP dibuat otomatis saat startup. Agar karantina dan notifikasi
bekerja, daftarkan hub di kartu **Tambah Hub** pada tab ini:

- **IMAP** — host, port 993, user, password, mailbox, folder karantina.
- **SMTP** — host, port 587, user, password, alamat pengirim, TLS.
- **Graph/Gmail** — untuk karantina via API cloud.

Tombol **Test** memverifikasi login. Langkah karantina mencari `Message-ID`
lalu memindahkan email ke folder karantina; bila tidak ditemukan, langkah
dilewati. Mode `detect` menandai run `partial` bila ada langkah dilewati;
mode `prevent` menuntut karantina berhasil.

Konektor **M365/Google/CASB** dapat ditambahkan di kartu Konektor Native.
Konektor CASB memakai HMAC `sha256=`; secret dimask di daftar.

### 14.4 DSPM

Tambahkan repo kritis dengan path absolut (lokal) atau `github://org/repo`
dengan config owner/repo/token, lalu **Scan**. Isi **Jadwal scan** untuk
interval otomatis (0 = manual). Scanner mencari private key, cloud key, token,
NIK valid, kartu kredit Luhn, dan secret generik pada teks, DOCX, dan PDF
best-effort. Temuan critical/high berconfidence tinggi otomatis menjadi
deteksi SIEM. Temuan yang bukan masalah dapat di-**Suppress**.

### 14.5 Insider (UEBA)

Skor hanya muncul untuk user dengan baseline cukup. Empat faktor DLP
(pelanggaran berulang, data sensitif, aksi diblokir, lonjakan volume)
dijumlahkan dengan anomali login. Alarm dibuat hanya bila skor ≥70 dan ada
minimal dua alasan — mengurangi false positive saat data masih tipis.

Dokumen teknis lengkap: `docs/DLP.md`.
