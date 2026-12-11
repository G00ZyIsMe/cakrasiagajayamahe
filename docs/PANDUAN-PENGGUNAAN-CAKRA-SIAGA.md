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
- Investigasi dan respons: SIEM, SOAR, EDR, ATT&CK.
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
| Pemantauan | Dashboard, SIEM, SOAR, Laporan |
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
7. Buka **SIEM** atau **SOAR** untuk investigasi dan respons.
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
4. Buka **SIEM** untuk investigasi lebih dalam.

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

## 5. EDR

Halaman: tab **EDR** di SIEM atau SOAR  
Route: `/siem.html` atau `/soar.html` → tab **EDR**

### 5.1 Membaca ringkasan EDR

1. Buka tab **EDR**.
2. Periksa kartu **Endpoints**, **Online**, **Vuln Open**, **FIM Events**, **HITL Pending**, dan **Builds**.
3. Gunakan angka ini untuk menentukan prioritas.

### 5.2 Membuat agent EDR

1. Buka panel **+ Build Agent EDR**.
2. Isi **Nama**, misalnya `edr-linux-web01`.
3. Pilih **OS**: linux, windows, atau darwin.
4. Pilih **Arch**: amd64, arm64, 386, atau arm.
5. Isi **Interval (detik)**, default 15.
6. Pilih **Active response**: **Aktif (HITL)** atau **Nonaktif**.
7. Isi **Catatan** bila perlu.
8. Klik **Generate Agent**.
9. Unduh agent dari tabel **Agent Builds**.

Catatan: agent memakai `X-Agent-Key` tertanam. Jalankan sebagai root untuk FIM penuh.

### 5.3 Melihat endpoint

1. Buka tabel **Endpoints**.
2. Baca **Host**, **OS**, **IP**, **CPU/Mem**, **Last Seen**, dan **Status**.
3. Gunakan aksi pada baris untuk mengelola endpoint.

### 5.4 Mengantrekan respons HITL

1. Buka panel **+ Antrean Aksi (HITL)**.
2. Pilih **Endpoint**.
3. Pilih **Jenis**:
   - `block_ip`
   - `unblock_ip`
   - `disable_user`
   - `enable_user`
   - `kill_process`
   - `quarantine_file`
   - `collect_artifacts`
4. Isi **Target**: IP, user, PID, atau path absolut.
5. Klik **Antrekan**.
6. Setujui tindakan dari **Dashboard Utama → Persetujuan Tindakan (HITL)** atau dari tabel **Aksi Terbaru** di halaman EDR.
7. Pantau **Aksi Terbaru** untuk status dan operator.

### 5.5 Meninjau FIM dan kerentanan

1. Buka **FIM — Perubahan File Sensitif**.
2. Baca **Waktu**, **Host**, **Path**, **Change**, dan **SHA (baru)**.
3. Buka **Kerentanan Terdeteksi**.
4. Baca **CVE**, **Host**, **Paket**, **Terpasang**, **Fixed**, dan **Sev**.
5. Prioritaskan CVE dengan severity tinggi dan fix tersedia.

### 5.6 Mengelola identitas AD/LDAP

1. Buka panel **Identitas AD / LDAP**.
2. Masukkan `sAMAccountName`.
3. Klik **Lookup**.
4. Klik **Disable** atau **Enable** sesuai kebutuhan.
5. Baca tabel override untuk melihat status dan waktu.

Catatan: mode default adalah dry-run; perubahan dicatat lokal tanpa menyentuh AD.

### 5.7 Menjalankan manajemen kerentanan

1. Buka panel **Manajemen Kerentanan**.
2. Klik **Sync CISA KEV** untuk memperbarui daftar KEV.
3. Klik **Scan Inventory** untuk memindai inventori.
4. Baca tabel severity, entri, dan sumber.

### 5.8 Mengelola allowlist deteksi

1. Buka panel **Allowlist Deteksi**.
2. Pilih **Kind**: IP, CIDR, User, Path, Process, Hash, atau Rule ID.
3. Isi **nilai allowlist**.
4. Isi **catatan**.
5. Klik **Tambah**.
6. Klik **Hapus** pada baris untuk mencabut.

---

## 6. SIEM / Log

Halaman: **SIEM**  
Route: `/siem.html`

### 6.1 Membaca ringkasan SIEM

1. Buka **SIEM**.
2. Periksa **Events**, **Events 1h**, **Detections Open**, **Detections**, **Insiden Open**, dan **Sources**.

### 6.2 Menangani deteksi

1. Buka tabel **Detections**.
2. Baca **Waktu**, **Rule**, **Severity**, **Entity**, **Judul**, dan **Status**.
3. Klik **Ack** untuk menandai sudah diterima.
4. Klik **FP** untuk menandai false positive.

### 6.3 Membuat insiden

1. Buka panel **+ Insiden**.
2. Isi **Judul**.
3. Pilih **Severity**: critical, high, medium, atau low.
4. Isi **Ringkasan**.
5. Klik **Buka Insiden**.
6. Buka tabel **Insiden**.
7. Klik **Detail** untuk melihat detail insiden.
8. Ubah status atau tambah catatan investigasi.
9. Klik **Simpan Status** atau **Catat**.

### 6.4 Menambah sumber data

1. Buka panel **+ Sumber Data**.
2. Isi **Nama**, misalnya `firewall-edge`.
3. Pilih **Jenis**: log, flow, firewall, ids, edr, atau windows.
4. Isi **Catatan** bila perlu.
5. Klik **Buat Source**.
6. Pada tabel **Sumber Terdaftar**, klik **Aktifkan/Matikan** atau **Hapus** sesuai kebutuhan.

### 6.5 Mencari event

1. Buka panel **Pencarian Event**.
2. Isi query pada kolom **cari raw event** (IP, user, path, hash).
3. Isi **source** bila ingin membatasi.
4. Klik **Cari**.
5. Baca tabel **Waktu**, **Source**, **Type**, **Host**, **Src IP**, **Path**, dan **Detail**.

### 6.6 Mengimpor log jaringan

1. Buka panel **+ Impor Log Jaringan (Zeek / Suricata)**.
2. Pilih **Format**: auto, Zeek TSV, Suricata eve.json, atau JSON/JSONL.
3. Isi **Source**, default `network`.
4. Pilih **File** atau tempel isi log.
5. Klik **Impor & Deteksi**.
6. Baca hasil deteksi DNS C2, lateral SMB, atau eksfiltrasi.

### 6.7 Mengelola Sigma rules

1. Buka panel **Sigma Rules**.
2. Klik **Reload** untuk memuat ulang.
3. Baca **Rule**, **Level**, dan **Status**.
4. Klik **Enable/Disable** untuk mengubah status rule.

### 6.8 Mengelola IoC MISP/STIX

1. Buka panel **Intelijen IoC — MISP / STIX**.
2. Pilih **Type**: ip, domain, sha256, atau url.
3. Isi **nilai IoC**.
4. Isi **catatan**.
5. Klik **Tambah & Push**.
6. Klik **Pull MISP** untuk menarik IoC.
7. Klik **Export STIX** untuk mengekspor.
8. Baca tabel IoC aktif.

Catatan: IoC aktif dipakai oleh rule `IOC-MATCH-001`.

---

## 7. SOAR Playbook

Halaman: **SOAR**  
Route: `/soar.html`

### 7.1 Membuat playbook dengan Gen-AI

1. Buka **SOAR**.
2. Buka panel **Playbook Builder (Gen-AI)**.
3. Tulis prompt, misalnya: `respons brute force SSH, insiden, enrich IP, blokir IP setelah persetujuan`.
4. Klik **Preview** untuk melihat rancangan.
5. Klik **Generate & Simpan** untuk menyimpan.
6. Baca hasil pada panel preview.

### 7.2 Mengelola playbook

1. Buka tabel **Playbooks**.
2. Baca **Nama**, **Trigger**, **Langkah**, dan **Status**.
3. Klik **Enable/Disable** untuk mengubah status.
4. Klik **Hapus** untuk menghapus playbook.

### 7.3 Menambahkan trigger

1. Buka panel **+ Trigger**.
2. Pilih **Playbook**.
3. Isi **Rule ID**, misalnya `AUTH-BRUTE-001`.
4. Isi **Category** bila perlu.
5. Pilih **Severity**.
6. Klik **Tambah Trigger**.

### 7.4 Menambahkan hub konektor

1. Buka panel **Hub Konektor**.
2. Isi **Nama**, misalnya `soc-webhook`.
3. Pilih **Jenis**: webhook atau syslog.
4. Isi **URL / Host**.
5. Isi **Port Syslog** bila memakai syslog.
6. Klik **Tambah Hub**.
7. Pada tabel **Hub Terdaftar**, klik **Test** untuk menguji koneksi.

### 7.5 Memantau runs

1. Buka tabel **Runs**.
2. Baca **Playbook**, **Status**, **Detection**, dan **Waktu**.
3. Klik **Detail** untuk melihat langkah eksekusi.
4. Tindak lanjuti run yang error atau berstatus gagal.

### 7.6 Menggunakan indexer

1. Buka tab **SOAR**.
2. Buka panel **Indexer**.
3. Isi query.
4. Pilih **kind**: all, events, detections, atau runs.
5. Klik **Cari**.
6. Baca hasil pada panel output.

---

## 8. ATT&CK Coverage

Halaman: **ATT&CK** (tab di SIEM/SOAR)  
Route: `/siem.html` atau `/soar.html` → tab **ATT&CK**

1. Buka halaman SIEM atau SOAR.
2. Klik tab **ATT&CK**.
3. Baca kartu **Taktik Covered**, **Total Taktik**, **Teknik**, dan **Rule**.
4. Buka **Matriks Coverage ATT&CK Enterprise**.
5. Baca tabel **Rule → Teknik** untuk melihat rule, kategori, severity, taktik, dan teknik.
6. Gunakan coverage ini untuk menentukan rule atau deteksi yang perlu ditambah.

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
| SIEM | `/siem.html` | Event, deteksi, insiden, sumber data, tab EDR dan ATT&CK |
| SOAR | `/soar.html` | Playbook, trigger, hub, runs |
| DLP | `/dlp.html` | Email/web DLP, karantina, label, DSPM, insider |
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
- Simpan bukti sebagai catatan pada insiden terkait di **SIEM**.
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
bekerja, daftarkan hub di **SOAR**:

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
