# Panduan Penggunaan CAKRA SIAGA

**Defensive Operations Console — user manual operasional**

Versi dokumen: 1.0  
Terakhir diperbarui: 30 November 2026

---

## 1. Tentang dokumen ini

Panduan ini menjelaskan urutan penggunaan CAKRA SIAGA dari login sampai pelaporan, berdasarkan halaman dan tombol yang tersedia di aplikasi. Setiap bagian disusun sebagai langkah bernomor agar bisa diikuti saat operasi harian, investigasi, maupun respons insiden.

Ruang lingkup panduan:

- Login dan navigasi dasar.
- Alur harian SOC: pipeline, temuan, alert, HITL, laporan.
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

Menu navigasi dikelompokkan menjadi tiga bagian:

| Grup | Isi |
|---|---|
| DLP | DLP, Playbook Builder, Remote Assist |
| Pemantauan | Dashboard, Laporan |
| Akun | Portal Saya, Admin, Pengguna |

Langkah navigasi:

1. Klik nama grup untuk membuka daftar halaman.
2. Klik submenu yang dituju.
3. Gunakan breadcrumb di kiri atas untuk melihat posisi halaman.
4. Gunakan tombol tema di kanan atas untuk mengganti mode terang/gelap.
5. Gunakan menu profil untuk logout.

Catatan:

- Menu hanya menampilkan halaman yang boleh dibuka oleh peran pengguna.
- **Laporan** terbuka di tab baru.
- Antrean persetujuan tindakan (HITL) ada di halaman **Dashboard**.
- Alamat halaman lama yang sudah dihapus dialihkan ke halaman **DLP**.

---

## 3. Alur kerja harian yang disarankan

Urutan ini dipakai untuk operasi SOC normal:

1. Buka **Dashboard Utama**.
2. Periksa kartu **Temuan Kerentanan**, **Live Alert SOC**, **Persetujuan HITL**, dan **Lingkup Sasaran**.
3. Jika data belum diperbarui, klik **Jalankan Pipeline**.
4. Tunggu proses Scout → Analyst → SOC → Infra selesai.
5. Buka tabel **Temuan Kerentanan (Findings)** dan **Umpan Insiden Langsung (Live Alert)**.
6. Buka **DLP** untuk deteksi kebocoran data dan karantina.
7. Buka tab **Insiden** di halaman **DLP** untuk investigasi dan respons.
8. Setujui tindakan berisiko di antrean **Persetujuan Tindakan (HITL)** pada dashboard.
9. Buka **Laporan**, regenerasi bila perlu, lalu cetak atau simpan PDF.

Hasil yang diharapkan: temuan, alert, dan tindakan tercatat; tindakan berisiko tidak dieksekusi sebelum disetujui operator; laporan siap dibagikan.

---

## 4. Dashboard Utama

Halaman: **Dashboard Utama**  
Route: `/` atau `/index.html`

### 4.1 Menjalankan pipeline

1. Buka **Dashboard Utama**.
2. Klik **Jalankan Pipeline** di kanan atas.
3. Tunggu tombol berubah menjadi **Memproses…**.
4. Setelah selesai, periksa kembali kartu KPI dan tabel.
5. Buka **Aktivitas Pipeline Multi-Agen** untuk melihat jejak proses terakhir.

Hasil yang diharapkan: findings, alert, aset, dan aktivitas pipeline diperbarui.

Catatan:

- Pipeline menjalankan alur Scout → Analyst → SOC → Infra.
- Jika data masih kosong, jalankan pipeline terlebih dahulu.
- Mode operasi dapat dilihat pada chip mode di kanan atas.

### 4.2 Membaca KPI utama

1. **Temuan Kerentanan** — jumlah temuan aktif.
2. **Live Alert SOC** — jumlah alert yang masuk.
3. **Persetujuan HITL** — jumlah tindakan yang menunggu operator.
4. **Lingkup Sasaran** — cakupan operasi, misalnya Lab Merah.

Klik atau gulir ke tabel terkait untuk melihat detail.

### 4.3 Meninjau findings

1. Buka tabel **Temuan Kerentanan (Findings)**.
2. Baca kolom **ID**, **Severity**, **Vuln**, **Deskripsi Temuan**, dan **Waktu**.
3. Prioritaskan severity tinggi atau temuan yang menyentuh aset produksi.
4. Gunakan **Inventori Aset Terdeteksi** untuk menghubungkan temuan dengan service, host/IP, port, dan stack.

### 4.4 Meninjau live alert

1. Buka panel **Umpan Insiden Langsung (Live Alert)**.
2. Baca alert terbaru dari atas.
3. Catat host, user, IP, atau indikator yang muncul.
4. Buka tab **Insiden** di halaman **DLP** untuk investigasi lebih dalam.

### 4.5 Menyetujui tindakan HITL

1. Buka bagian **Persetujuan Tindakan Operator (HITL)**.
2. Periksa kolom **Jenis**, **Target**, **Detail Tindakan**, **Mode**, dan **Status**.
3. Pastikan target dan dampak tindakan sudah benar.
4. Klik **Setujui** pada baris yang sudah diverifikasi.
5. Tunggu status berubah dari `proposed` menjadi status eksekusi.
6. Catat tindakan di case atau laporan bila diperlukan.

Hasil yang diharapkan: tindakan berisiko hanya berjalan setelah persetujuan operator.

Catatan:

- Jangan menyetujui tindakan yang targetnya belum jelas.
- Untuk membatalkan tindakan yang masih pending, buka tab **EDR** lalu gunakan tombol **Batal** pada tabel **Aksi Terbaru**.
- Tindakan yang belum disetujui tetap berada di antrean.

### 4.6 Membaca ATT&CK coverage

1. Buka panel **ATT&CK Coverage**.
2. Lihat chip taktik/teknik yang sudah tercakup.
3. Gunakan informasi ini untuk menilai cakupan deteksi.
4. Buka **EDR Console → ATT&CK** untuk matriks lengkap.

### 4.7 Melihat inventori aset dan aktivitas pipeline

1. Buka **Inventori Aset Terdeteksi**.
2. Periksa **Service**, **Host / IP**, **Port**, dan **Catatan / Stack**.
3. Buka **Aktivitas Pipeline Multi-Agen**.
4. Baca urutan langkah terakhir untuk mengetahui proses yang sudah dan belum berjalan.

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

## 9. Laporan Keamanan

Halaman: **Laporan Keamanan**  
Route: `/report.html`

### 9.1 Membuka laporan

1. Buka menu **Laporan Keamanan**.
2. Halaman laporan terbuka di tab baru.
3. Jika diminta login, masuk dengan akun yang sama.
4. Tunggu data laporan dimuat.

### 9.2 Memuat ulang dan meregenerasi

1. Klik **Muat Ulang Data** untuk memuat ulang data yang ada.
2. Klik **Regenerasi (Jalankan Pipeline)** untuk menjalankan pipeline dan memperbarui laporan.
3. Tunggu proses selesai.
4. Periksa kembali KPI dan tabel.

### 9.3 Mencetak atau menyimpan PDF

1. Klik **Cetak / Simpan PDF**.
2. Pada dialog cetak browser, pilih printer atau **Save as PDF**.
3. Atur margin, ukuran kertas, dan opsi background bila perlu.
4. Simpan file.

Bagian laporan:

- **Ringkasan Eksekutif** — latar belakang, hasil utama, risiko kritis, rekomendasi.
- **A. Matriks Temuan Kerentanan**.
- **B. Telemetri & Alert Insiden Langsung (SOC)**.
- **C. Respons Defensif & Otorisasi Tindakan (HITL)**.
- **D. Inventarisasi Aset & Permukaan Serangan**.
- **E. Jejak Audit Operasional**.

---

## 10. Manajemen Pengguna

Halaman: **Manajemen User**  
Route: `/users.html`

### 10.1 Menambah pengguna

1. Buka **Manajemen User**.
2. Klik **+ Tambah Pengguna**.
3. Isi **Username** (alfanumerik 3–32 karakter, otomatis huruf kecil).
4. Isi **Password** minimal 6 karakter.
5. Pilih **Hak Akses (Role)**.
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
| Dashboard Utama | `/` atau `/index.html` | KPI, findings, alert, HITL, pipeline |
| DLP | `/dlp.html` | Email/web DLP, karantina, label, insiden, hub, DSPM, insider |
| Laporan | `/report.html` | Laporan dan cetak PDF |
| Playbook Builder | `/playbooks.html` | Aturan DLP |
| Remote Assist | `/remote.html` | Bantuan jarak jauh dengan persetujuan |
| Portal Saya | `/my.html` | Alert pribadi, status agent, privasi |
| Admin | `/admin.html` | Ringkasan admin, audit, kebijakan |
| Pengguna | `/users.html` | Akun dan RBAC |
| Persetujuan HITL | `/index.html#actions` | Antrean persetujuan tindakan |

---

## 13. Catatan operasional

- Selalu mulai dari **Dashboard Utama** untuk melihat kondisi terbaru.
- Gunakan **HITL** untuk semua tindakan berisiko.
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

Kartu **Mode Operasi** mengubah `detect`/`prevent`. **Token Ingest Khusus**
membuat token per sumber (hanya tampil sekali). **Tuning Deteksi** mengatur
ambang email/web/volume/DSPM tanpa restart.

### 14.2 Email & Web

- Pilih kanal **Email gateway** atau **Web / CASB**.
- Tempel log (JSON per baris, CEF, atau `key=value`), lalu **Kirim ke SIEM**.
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
