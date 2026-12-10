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
- Investigasi: SOC Ops, Radar, Threat Hunting, Malware Sandbox, Agent Operations.
- Respons dan infrastruktur: EDR, SIEM, SOAR, ATT&CK, Unified SOC, Fleet, Terminal.
- Administrasi: laporan, pengguna, dan C2 Lab.

Prasyarat:

1. Akun CAKRA SIAGA yang aktif.
2. Akses jaringan ke alamat panel CAKRA SIAGA.
3. Browser modern yang mendukung WebSocket dan JavaScript.
4. Untuk operasi Fleet dan Terminal: server target sudah terdaftar dan berada dalam scope ROE.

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

Menu navigasi dikelompokkan menjadi empat bagian:

| Grup | Isi |
|---|---|
| Operasi & Insiden | Dashboard Utama, SOC Ops, Persetujuan Tindakan (HITL), Laporan Keamanan, Pipeline Agen |
| Intelijen & Analisis | 0-Day Radar, Threat Hunting, Malware Sandbox |
| Infrastruktur | EDR Console, SIEM / Log, SOAR Playbook, Unified SOC, Manajemen Fleet, SSH Web Terminal |
| Akses & Lab | Manajemen User, C2 Lab |

Langkah navigasi:

1. Klik nama grup untuk membuka daftar halaman.
2. Klik submenu yang dituju.
3. Gunakan breadcrumb di kiri atas untuk melihat posisi halaman.
4. Gunakan tombol tema di kanan atas untuk mengganti mode terang/gelap.
5. Gunakan menu profil untuk logout.

Catatan:

- **Persetujuan Tindakan (HITL)** membuka dashboard pada bagian antrean persetujuan.
- **Laporan Keamanan** terbuka di tab baru.
- **C2 Lab** hanya untuk validasi deteksi di lingkungan lab yang terkontrol.

---

## 3. Alur kerja harian yang disarankan

Urutan ini dipakai untuk operasi SOC normal:

1. Buka **Dashboard Utama**.
2. Periksa kartu **Temuan Kerentanan**, **Live Alert SOC**, **Persetujuan HITL**, dan **Lingkup Sasaran**.
3. Jika data belum diperbarui, klik **Jalankan Pipeline**.
4. Tunggu proses Scout → Analyst → SOC → Infra selesai.
5. Buka tabel **Temuan Kerentanan (Findings)** dan **Umpan Insiden Langsung (Live Alert)**.
6. Buka **SOC Ops** untuk hunt, kesehatan telemetri, UEBA, deception, OT, dan case.
7. Buka **0-Day Radar** dan **Threat Hunting** bila perlu analisis eksternal.
8. Buka **Malware Sandbox** bila ada sample mencurigakan.
9. Buka **EDR Console**, **SIEM / Log**, atau **SOAR Playbook** untuk respons.
10. Setujui tindakan berisiko melalui **Persetujuan Tindakan (HITL)**.
11. Buka **Laporan Keamanan**, regenerasi bila perlu, lalu cetak atau simpan PDF.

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
4. Buka **SOC Ops** atau **SIEM / Log** untuk investigasi lebih dalam.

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
- Untuk membatalkan tindakan yang masih pending, buka **EDR Console** lalu gunakan tombol **Batal** pada tabel **Aksi Terbaru**.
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

## 5. SOC Operations Desk

Halaman: **SOC Ops**  
Route: `/ops.html`

Halaman ini adalah meja kerja harian untuk hunt, kesehatan telemetri, UEBA, deception, OT, dan investigasi kasus.

### 5.1 Alur utama SOC Ops

1. Buka **SOC Ops**.
2. Periksa alur **Deteksi → Setujui → Investigasi** di bagian atas.
3. Cek kartu statistik: feed silent, hunt aktif, user UEBA, umpan aktif, device OT.
4. Pilih kartu kerja sesuai kebutuhan.
5. Simpan temuan atau buka case untuk investigasi.

### 5.2 Membuat dan menjalankan saved hunt

1. Buka panel **Saved Hunts**.
2. Isi **nama hunt**.
3. Isi **query** berupa substring raw event.
4. Isi **jadwal** dalam detik (30–86400).
5. Klik **simpan**.
6. Pada tabel, klik **run** untuk menjalankan hunt segera.
7. Baca kolom **hit** untuk melihat jumlah hasil.
8. Klik **hapus** bila hunt tidak diperlukan.

Hasil yang diharapkan: hunt tersimpan, berjalan sesuai jadwal, dan menghasilkan alert `HUNT-ALERT-001` bila ambang terpenuhi.

### 5.3 Memeriksa kesehatan sumber telemetri

1. Buka panel **Sumber Telemetri**.
2. Klik **refresh** untuk memuat ulang.
3. Klik **cek silent** untuk mencari sumber yang berhenti mengirim event.
4. Baca kolom **sumber**, **status**, **jenis**, **event**, dan **umur**.
5. Tindak lanjuti sumber yang silent atau berstatus bermasalah.

Catatan: sumber dengan kurang dari 5 event diabaikan dalam perhitungan.

### 5.4 Menjalankan UEBA

1. Buka panel **UEBA**.
2. Klik **recompute**.
3. Tunggu proses baseline selesai.
4. Baca tabel **user**, **skor**, dan **alasan**.
5. Prioritaskan skor tinggi untuk investigasi.

Catatan: baseline memakai 30 hari dan minimal 20 event autentikasi.

### 5.5 Menambahkan deception token

1. Buka panel **Deception**.
2. Pilih jenis umpan: **user**, **path**, atau **domain**.
3. Isi nilai umpan.
4. Klik **tambah**.
5. Pantau kolom **hit**.
6. Klik **hapus** untuk mencabut umpan.

Hasil yang diharapkan: umpan aktif dan setiap interaksi tercatat sebagai hit.

### 5.6 Mengimpor event OT/ICS

1. Buka panel **OT / ICS**.
2. Tempel JSON event pada kolom input.
3. Pastikan field `src_ip`, `dst_ip`, `dst_port`, `function_code`, `register`, dan `authorized` terisi.
4. Klik **ingest**.
5. Baca tabel **device**, **proto**, **fungsi**, **event**, dan **last seen**.

Catatan: protokol yang ditampilkan mencakup Modbus 502 dan DNP3 20000.

### 5.7 Membuka dan melengkapi case

1. Buka panel **Case Explorer**.
2. Masukkan **incident id** (diambil dari halaman SOAR/SIEM).
3. Klik **buka**.
4. Pilih jenis observable: `ip`, `domain`, `hash`, `url`, `user`, `file`, `process`, `email`, atau `other`.
5. Isi nilai observable.
6. Klik **+ observable**.
7. Isi **nama evidence** dan **isi teks evidence**.
8. Klik **+ evidence**.
9. Baca timeline, observable, dan evidence yang tampil.

Hasil yang diharapkan: case memiliki konteks, bukti, dan urutan waktu yang bisa dipakai untuk eskalasi.

---

## 6. 0-Day & Emerging Threat Radar

Halaman: **0-Day Radar**  
Route: `/radar.html`

Radar dipakai untuk melihat sinyal yang sedang naik: CVE baru, exploit, kebocoran kredensial, dan IP jahat yang aktif.

### 6.1 Alur utama Radar

1. Buka **0-Day Radar**.
2. Pilih tab **0-Day / Exploit Feed**, **Credential Leak Radar**, atau **Threat IP Feed**.
3. Mulai dari **0-Day / Exploit Feed** untuk prioritas kerentanan.
4. Lanjut ke **Credential Leak Radar** bila ada domain yang perlu diperiksa.
5. Gunakan **Threat IP Feed** untuk melihat infrastruktur jahat yang aktif.

### 6.2 Membaca feed 0-day

1. Buka sub-tab **Feed 0-day**.
2. Pilih **kategori** dan **vendor** bila ingin menyaring.
3. Klik **Muat Feed**.
4. Baca kolom **CVE**, **Vendor**, **Kategori**, **CVSS**, **Sinyal**, dan **Exploit**.
5. Klik baris CVE untuk membuka panel detail.
6. Catat CVE yang relevan dengan aset atau fleet.

### 6.3 Menelusuri vendor intel

1. Buka sub-tab **Vendor Intel**.
2. Ketik nama vendor pada kolom filter, misalnya `fort`, `cisco`, `linux`, atau `vmware`.
3. Pilih vendor dari daftar chip.
4. Baca tabel **CVE**, **CVSS**, **EPSS**, **Status Patch**, dan **Tanggal**.
5. Prioritaskan CVE dengan EPSS tinggi dan patch belum tersedia.

### 6.4 Memeriksa PoC terbaru

1. Buka sub-tab **PoC Terbaru**.
2. Tunggu daftar repo GitHub dimuat.
3. Baca **Repo**, **CVE**, **Di-push**, dan **Deskripsi**.
4. Buka repo yang relevan untuk validasi lebih lanjut.

### 6.5 Mencari CVE atau keyword

1. Buka sub-tab **Cari CVE**.
2. Masukkan CVE ID atau keyword, misalnya `CVE-2024-21762`, `copy-fail`, atau `dirty pipe`.
3. Klik **Selidiki**.
4. Baca detail dari NVD, CISA KEV, Exploit-DB, dan GitHub.
5. Gunakan hasilnya untuk menentukan prioritas mitigasi.

### 6.6 Menggunakan RadarAgent

1. Buka sub-tab **AI Agent**.
2. Pilih model pada dropdown.
3. Klik **Sesi Baru** untuk topik baru, atau pilih **riwayat topik** untuk melanjutkan.
4. Tulis pertanyaan pada kolom input.
5. Klik **Kirim**.
6. Baca langkah agen dan jawaban.
7. Klik **Petakan Fleet** untuk memetakan CVE/topik terakhir ke server fleet dan validasi SSH.
8. Lanjutkan percakapan bila perlu.

Hasil yang diharapkan: analisis CVE terhubung dengan aset fleet yang terdampak.

### 6.7 Memeriksa kebocoran kredensial

1. Buka tab **Credential Leak Radar**.
2. Masukkan domain pada kolom input, misalnya `go.id`.
3. Klik **Cek**.
4. Baca KPI: **employee bocor**, **customer bocor**, **perangkat infostealer**, dan **combolist exposure**.
5. Periksa **Negara korban**, **URL paling sering muncul**, dan **Contoh kredensial (termask)**.
6. Tindak lanjuti domain yang memiliki exposure tinggi.

### 6.8 Memeriksa threat IP

1. Buka tab **Threat IP Feed**.
2. Masukkan filter bila perlu, misalnya `botnet`, `ID`, atau `103.`.
3. Klik **Muat**.
4. Baca **IP**, **Tipe / Malware**, **Negara**, **Confidence**, **Sumber**, dan **Terakhir terlihat**.
5. Gunakan data ini untuk blokir, hunting, atau enrichment.

---

## 7. Threat Hunting Workspace

Halaman: **Threat Hunting**  
Route: `/hunting.html`

Hunting dipakai untuk mencari paparan yang sudah terjadi di internet-wide index.

### 7.1 Menyusun pencarian

1. Buka **Threat Hunting**.
2. Pilih **negara**: Indonesia, Global, US, CN, atau RU.
3. Pilih **severity**: critical, high, medium, low, atau semua.
4. Pilih **filter ekstra** bila perlu: terinfeksi/ransom, tanpa auth, atau pakai SSL.
5. Pilih **scope**: `leak` untuk kebocoran atau `service` untuk banner service.
6. Pilih plugin dari daftar preset atau buka **semua plugin**.
7. Gunakan kolom **filter plugin** bila daftar plugin panjang.
8. Periksa query YQL yang terbentuk otomatis.
9. Klik **Hunt**.

Plugin populer yang tersedia:

- `.env`
- `.git/config`
- `.DS_Store`
- WP user-enum
- MySQL
- Elasticsearch
- MongoDB
- IoT/Telnet

### 7.2 Menulis query manual

1. Klik kolom **query YQL lengkap**.
2. Tulis query manual bila perlu.
3. Gunakan field yang didukung: `plugin:`, `host:`, `port:`, `ip:`, `geoip.country_name:`, `network.organization_name:`, `leak.severity:`, `leak.dataset.infected:true`, `service.software.name:`.
4. Gunakan spasi sebagai **AND**.
5. Klik ikon salin untuk menyalin query.
6. Klik **Hunt**.

### 7.3 Membaca hasil

1. Baca tabel hasil: **Severity**, **Host / IP**, **Port**, **Plugin**, **Organisasi**, **Geo**, dan **Ringkasan**.
2. Klik baris untuk melihat isi mentah temuan.
3. Klik **Graph** untuk membuka **Target Profiling — Graph Network Analysis**.
4. Gunakan **CSV** atau **PDF** untuk mengekspor hasil.
5. Klik **+3 halaman** atau **+5 halaman** untuk memuat hasil tambahan.

Catatan: hasil adalah index internet-wide. Validasi sebelum menyimpulkan bahwa aset benar-benar milik organisasi.

---

## 8. Dynamic Malware Sandbox

Halaman: **Malware Sandbox**  
Route: `/sandbox.html`

Sandbox dipakai untuk analisis sample di lingkungan terisolasi.

### 8.1 Mengirim sample

1. Buka **Malware Sandbox**.
2. Tarik file ke area **Drop binary or script**, atau klik area tersebut untuk memilih file.
3. Pastikan nama file dan ukuran tampil.
4. Klik **Run analysis**.
5. Tunggu progress selesai.
6. Buka **Recent jobs** untuk melihat riwayat.

### 8.2 Membuka hasil analisis

1. Klik job pada **Recent jobs**.
2. Baca bagian **Final Verdict**, **risk score**, dan **confidence**.
3. Pilih tab:
   - **Overview** — identitas sample, AI Analyst, execution timeline, network attempts, filesystem writes.
   - **Static** — indikator statis, capabilities, deep RE, imports, sections, capa, FLOSS strings, unpack.
   - **Dynamic** — status eksekusi, syscall, proses, persistence path, network attempts.
   - **IOCs** — URL, IP publik, domain mencurigakan.
   - **MITRE** — teknik ATT&CK yang terdeteksi.
   - **Custody** — hash sample, stored hash, recomputed hash, integritas, VT consensus.
4. Catat verdict dan IOC untuk hunting atau blokir.

Catatan:

- Mode `STATIC TRIAGE` berarti analisis dinamis belum berjalan.
- `STATIC + DYNAMIC` berarti sample juga dieksekusi di sandbox.
- Tidak adanya aktivitas dinamis bukan bukti bahwa sample aman.
- AI Analyst hanya memberi penjelasan; verdict tetap berasal dari engine deterministik.

---

## 9. Agent Operations

Halaman: **Pipeline Agen**  
Route: `/agents.html`

### 9.1 Menjalankan Agent Console

1. Buka **Agent Operations**.
2. Tulis perintah pada textarea, misalnya: `SSH ke fleet-solus, cek port listening & proses mencurigakan, lalu cek intel IP 203.0.113.165`.
3. Atau klik preset:
   - **Patroli Fleet**
   - **Investigasi Brute-Force**
   - **Laporan Eksekutif**
4. Klik **Jalankan Agent**.
5. Baca langkah agen dan jawaban akhir.

Catatan: agent memilih tools sendiri, akses SSH penuh dalam scope ROE, aktivitas diaudit, dan aksi jaringan berisiko melalui HITL.

### 9.2 Menjalankan investigasi live

1. Buka panel **SecOps Agent**.
2. Klik preset **Audit Semua Node**, **Investigasi testing1**, atau **Investigasi fleet-solus**.
3. Atau isi target manual: nama server, ID, atau `semua`.
4. Klik **Investigasi Live**.
5. Baca feed langkah dan jawaban.

Hasil yang diharapkan: terlihat node yang diperiksa, temuan anomali, dan rekomendasi respons.

### 9.3 Memeriksa reputasi indikator

1. Buka panel **Threat Intel**.
2. Masukkan IP, domain, atau hash.
3. Klik **Cek Reputasi**.
4. Baca hasil reputasi dan sumbernya.
5. Gunakan hasil untuk hunting atau keputusan blokir.

### 9.4 Menguji route LLM

1. Buka panel **Uji Agent**.
2. Pilih route: `classify`, `analyze`, atau `prose`.
3. Tulis prompt.
4. Klik **Kirim**.
5. Baca output model.

---

## 10. EDR Console

Halaman: **EDR Console**  
Route: `/edr.html`

### 10.1 Membaca ringkasan EDR

1. Buka **EDR Console**.
2. Periksa kartu **Endpoints**, **Online**, **Vuln Open**, **FIM Events**, **HITL Pending**, dan **Builds**.
3. Gunakan angka ini untuk menentukan prioritas.

### 10.2 Membuat agent EDR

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

### 10.3 Melihat endpoint

1. Buka tabel **Endpoints**.
2. Baca **Host**, **OS**, **IP**, **CPU/Mem**, **Last Seen**, dan **Status**.
3. Gunakan aksi pada baris untuk mengelola endpoint.

### 10.4 Mengantrekan respons HITL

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

### 10.5 Meninjau FIM dan kerentanan

1. Buka **FIM — Perubahan File Sensitif**.
2. Baca **Waktu**, **Host**, **Path**, **Change**, dan **SHA (baru)**.
3. Buka **Kerentanan Terdeteksi**.
4. Baca **CVE**, **Host**, **Paket**, **Terpasang**, **Fixed**, dan **Sev**.
5. Prioritaskan CVE dengan severity tinggi dan fix tersedia.

### 10.6 Mengelola identitas AD/LDAP

1. Buka panel **Identitas AD / LDAP**.
2. Masukkan `sAMAccountName`.
3. Klik **Lookup**.
4. Klik **Disable** atau **Enable** sesuai kebutuhan.
5. Baca tabel override untuk melihat status dan waktu.

Catatan: mode default adalah dry-run; perubahan dicatat lokal tanpa menyentuh AD.

### 10.7 Menjalankan manajemen kerentanan

1. Buka panel **Manajemen Kerentanan**.
2. Klik **Sync CISA KEV** untuk memperbarui daftar KEV.
3. Klik **Scan Inventory** untuk memindai inventori.
4. Baca tabel severity, entri, dan sumber.

### 10.8 Mengelola allowlist deteksi

1. Buka panel **Allowlist Deteksi**.
2. Pilih **Kind**: IP, CIDR, User, Path, Process, Hash, atau Rule ID.
3. Isi **nilai allowlist**.
4. Isi **catatan**.
5. Klik **Tambah**.
6. Klik **Hapus** pada baris untuk mencabut.

---

## 11. SIEM / Log

Halaman: **SIEM / Log**  
Route: `/siem.html`

### 11.1 Membaca ringkasan SIEM

1. Buka **SIEM / Log**.
2. Periksa **Events**, **Events 1h**, **Detections Open**, **Detections**, **Insiden Open**, dan **Sources**.

### 11.2 Menangani deteksi

1. Buka tabel **Detections**.
2. Baca **Waktu**, **Rule**, **Severity**, **Entity**, **Judul**, dan **Status**.
3. Klik **Ack** untuk menandai sudah diterima.
4. Klik **FP** untuk menandai false positive.
5. Buka **SOC Ops → Case Explorer** bila perlu investigasi lebih dalam.

### 11.3 Membuat insiden

1. Buka panel **+ Insiden**.
2. Isi **Judul**.
3. Pilih **Severity**: critical, high, medium, atau low.
4. Isi **Ringkasan**.
5. Klik **Buka Insiden**.
6. Buka tabel **Insiden**.
7. Klik **Detail** untuk melihat detail insiden.
8. Ubah status atau tambah catatan investigasi.
9. Klik **Simpan Status** atau **Catat**.

### 11.4 Menambah sumber data

1. Buka panel **+ Sumber Data**.
2. Isi **Nama**, misalnya `firewall-edge`.
3. Pilih **Jenis**: log, flow, firewall, ids, edr, atau windows.
4. Isi **Catatan** bila perlu.
5. Klik **Buat Source**.
6. Pada tabel **Sumber Terdaftar**, klik **Aktifkan/Matikan** atau **Hapus** sesuai kebutuhan.

### 11.5 Mencari event

1. Buka panel **Pencarian Event**.
2. Isi query pada kolom **cari raw event** (IP, user, path, hash).
3. Isi **source** bila ingin membatasi.
4. Klik **Cari**.
5. Baca tabel **Waktu**, **Source**, **Type**, **Host**, **Src IP**, **Path**, dan **Detail**.

### 11.6 Mengimpor log jaringan

1. Buka panel **+ Impor Log Jaringan (Zeek / Suricata)**.
2. Pilih **Format**: auto, Zeek TSV, Suricata eve.json, atau JSON/JSONL.
3. Isi **Source**, default `network`.
4. Pilih **File** atau tempel isi log.
5. Klik **Impor & Deteksi**.
6. Baca hasil deteksi DNS C2, lateral SMB, atau eksfiltrasi.

### 11.7 Mengelola Sigma rules

1. Buka panel **Sigma Rules**.
2. Klik **Reload** untuk memuat ulang.
3. Baca **Rule**, **Level**, dan **Status**.
4. Klik **Enable/Disable** untuk mengubah status rule.

### 11.8 Mengelola IoC MISP/STIX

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

## 12. SOAR Playbook

Halaman: **SOAR Playbook**  
Route: `/soar.html`

### 12.1 Membuat playbook dengan Gen-AI

1. Buka **SOAR Playbook**.
2. Buka panel **Playbook Builder (Gen-AI)**.
3. Tulis prompt, misalnya: `respons brute force SSH, insiden, enrich IP, blokir IP setelah persetujuan`.
4. Klik **Preview** untuk melihat rancangan.
5. Klik **Generate & Simpan** untuk menyimpan.
6. Baca hasil pada panel preview.

### 12.2 Mengelola playbook

1. Buka tabel **Playbooks**.
2. Baca **Nama**, **Trigger**, **Langkah**, dan **Status**.
3. Klik **Enable/Disable** untuk mengubah status.
4. Klik **Hapus** untuk menghapus playbook.

### 12.3 Menambahkan trigger

1. Buka panel **+ Trigger**.
2. Pilih **Playbook**.
3. Isi **Rule ID**, misalnya `AUTH-BRUTE-001`.
4. Isi **Category** bila perlu.
5. Pilih **Severity**.
6. Klik **Tambah Trigger**.

### 12.4 Menambahkan hub konektor

1. Buka panel **Hub Konektor**.
2. Isi **Nama**, misalnya `soc-webhook`.
3. Pilih **Jenis**: webhook atau syslog.
4. Isi **URL / Host**.
5. Isi **Port Syslog** bila memakai syslog.
6. Klik **Tambah Hub**.
7. Pada tabel **Hub Terdaftar**, klik **Test** untuk menguji koneksi.

### 12.5 Memantau runs

1. Buka tabel **Runs**.
2. Baca **Playbook**, **Status**, **Detection**, dan **Waktu**.
3. Klik **Detail** untuk melihat langkah eksekusi.
4. Tindak lanjuti run yang error atau berstatus gagal.

### 12.6 Menggunakan indexer

1. Buka tab **SOAR**.
2. Buka panel **Indexer**.
3. Isi query.
4. Pilih **kind**: all, events, detections, atau runs.
5. Klik **Cari**.
6. Baca hasil pada panel output.

---

## 13. ATT&CK Coverage

Halaman: **ATT&CK** (tab di EDR/SIEM/SOAR)  
Route: `/edr.html`, `/siem.html`, atau `/soar.html` → tab **ATT&CK**

1. Buka salah satu halaman EDR/SIEM/SOAR.
2. Klik tab **ATT&CK**.
3. Baca kartu **Taktik Covered**, **Total Taktik**, **Teknik**, dan **Rule**.
4. Buka **Matriks Coverage ATT&CK Enterprise**.
5. Baca tabel **Rule → Teknik** untuk melihat rule, kategori, severity, taktik, dan teknik.
6. Gunakan coverage ini untuk menentukan rule atau deteksi yang perlu ditambah.

---

## 14. Unified SOC

Halaman: **Unified SOC**  
Route: `/unified.html`

### 14.1 Memilih tenant

1. Buka **Unified SOC**.
2. Pilih tenant pada dropdown **Tenant aktif**.
3. Semua KPI, deteksi, dan graph akan mengikuti tenant tersebut.

### 14.2 Membaca KPI

1. Baca kartu KPI, termasuk **MTTD** dan **MTTR**.
2. Perhatikan nilai median, p90, dan jumlah sampel.
3. Gunakan angka ini untuk menilai kecepatan deteksi dan respons.

### 14.3 Membuat simulasi playbook

1. Buka panel **Playbook Builder**.
2. Klik **+ Langkah** untuk menambah langkah.
3. Susun urutan langkah.
4. Klik **Simulasikan**.
5. Baca output simulasi.
6. Isi **Nama playbook**.
7. Klik **Simpan**.

Catatan: aksi berisiko hanya dipreview dan tidak dieksekusi saat simulasi.

### 14.4 Membaca graph XDR

1. Buka panel **Korelasi XDR**.
2. Arahkan kursor ke node untuk melihat detail.
3. Klik node untuk membuka HUD: label, type, severity, status, dan timestamp.
4. Klik **RESET** untuk mengembalikan tampilan.
5. Gunakan graph untuk melihat hubungan entitas, deteksi, dan jalur insiden.

### 14.5 Melihat deteksi terbaru

1. Buka tabel **Deteksi Terbaru**.
2. Baca **Waktu**, **Rule**, **Severity**, **Entity**, **Judul**, dan **Status**.
3. Buka **SIEM / Log** untuk tindakan lebih lanjut.

---

## 15. Manajemen Fleet

Halaman: **Manajemen Fleet**  
Route: `/fleet.html`

### 15.1 Menambah server

1. Buka **Manajemen Fleet**.
2. Klik **+ Tambah Server**.
3. Isi **Nama / Label**, misalnya `webserver-prod-1`.
4. Isi **Host / IP**.
5. Isi **Port SSH**, default 22.
6. Isi **Username SSH**, misalnya `root`.
7. Klik **Uji Koneksi**.
8. Tunggu hasil koneksi.
9. Setelah koneksi berhasil, klik **Simpan**.

Catatan:

- Host harus berada dalam scope Rules of Engagement; pengecekan dilakukan otomatis.
- Autentikasi memakai keypair ed25519 milik panel, bukan password.
- Tombol **Simpan** baru aktif setelah koneksi berhasil diuji.

### 15.2 Mengelola server

1. Gunakan kolom pencarian untuk mencari nama, host, atau user.
2. Klik **Refresh** untuk memuat ulang inventori.
3. Pada baris server, pilih aksi:
   - **SSH** — buka terminal web.
   - **Recon** — jalankan recon dan tampilkan aset.
   - **Patrol** — jalankan pemeriksaan keamanan host.
   - **Edit** — ubah data server.
   - **Hapus** — hapus server dari fleet.
4. Baca panel **Patrol Terakhir** dan **Patch & Remediasi** untuk hasil terbaru.

---

## 16. SSH Web Terminal

Halaman: **SSH Web Terminal**  
Route: `/terminal.html`

1. Buka **SSH Web Terminal**.
2. Pada layar **Pilih Server**, pilih node dari daftar.
3. Perhatikan indikator online/offline.
4. Klik node untuk membuka sesi.
5. Tunggu terminal xterm terhubung.
6. Jalankan perintah pada terminal.
7. Klik **Ganti Server** untuk berpindah node.
8. Tutup sesi bila selesai.

Catatan:

- Jika daftar kosong, tambahkan server melalui **Manajemen Fleet**.
- Sesi memakai WebSocket dan token login.
- Node harus berada dalam scope ROE.

---

## 17. Laporan Keamanan

Halaman: **Laporan Keamanan**  
Route: `/report.html`

### 17.1 Membuka laporan

1. Buka menu **Laporan Keamanan**.
2. Halaman laporan terbuka di tab baru.
3. Jika diminta login, masuk dengan akun yang sama.
4. Tunggu data laporan dimuat.

### 17.2 Memuat ulang dan meregenerasi

1. Klik **Muat Ulang Data** untuk memuat ulang data yang ada.
2. Klik **Regenerasi (Jalankan Pipeline)** untuk menjalankan pipeline dan memperbarui laporan.
3. Tunggu proses selesai.
4. Periksa kembali KPI dan tabel.

### 17.3 Mencetak atau menyimpan PDF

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

## 18. Manajemen Pengguna

Halaman: **Manajemen User**  
Route: `/users.html`

### 18.1 Menambah pengguna

1. Buka **Manajemen User**.
2. Klik **+ Tambah Pengguna**.
3. Isi **Username** (alfanumerik 3–32 karakter, otomatis huruf kecil).
4. Isi **Password** minimal 6 karakter.
5. Pilih **Hak Akses (Role)**.
6. Isi **Nama Lengkap**.
7. Isi **Email Satuan / Dinas**.
8. Centang **Akun Aktif** bila akun boleh langsung login.
9. Klik **Simpan Pengguna**.

### 18.2 Peran pengguna

| Role | Akses |
|---|---|
| `operator` | Operasi, alert, radar, sandbox |
| `admin` | Akses penuh operasi dan fleet, kecuali manajemen Super Admin |
| `superadmin` | Akses mutlak dan kontrol pengguna |
| `auditor` | Pemantauan dan baca laporan |

### 18.3 Mengubah pengguna

1. Cari pengguna pada kolom pencarian.
2. Klik **Ubah** pada baris pengguna.
3. Ubah role, nama, email, atau status aktif.
4. Isi password baru hanya jika ingin mereset.
5. Klik **Simpan Perubahan**.

### 18.4 Menghapus pengguna

1. Cari pengguna.
2. Klik **Hapus**.
3. Konfirmasi penghapusan.

Catatan: pengelolaan akun Super Admin hanya bisa dilakukan oleh Super Admin.

---

## 19. C2 Lab

Halaman: **C2 Lab**  
Route: `/c2.html`

Halaman ini adalah lab validasi deteksi. Jangan diekspos ke publik.

### 19.1 Membuat listener

1. Buka tab **Listeners**.
2. Isi **Nama**, misalnya `mtls-teamserver`.
3. Pilih **Protokol**: mTLS, HTTPS, HTTP, DNS, atau WireGuard.
4. Isi **Port**, default 8443.
5. Isi **Bind Host**, default 0.0.0.0.
6. Isi **Catatan** bila perlu.
7. Klik **Start Listener**.
8. Pantau tabel **Listener Aktif**.

Catatan: listener menyimpan profil protokol/port yang dipakai implant; ingress C2 tetap melalui endpoint panel.

### 19.2 Membuat implant

1. Buka tab **Implants**.
2. Isi **Nama**, misalnya `implant-linux-amd64`.
3. Pilih **OS**: Linux, Windows, atau macOS.
4. Pilih **Arch**: amd64, arm64, atau 386.
5. Pilih **Mode**: Session (interactive) atau Beacon (async).
6. Pilih **Proto**.
7. Pilih **Listener** atau biarkan tanpa listener.
8. Isi **C2 URL**.
9. Klik **Build Implant**.
10. Unduh implant dari tabel **Implant Dibangun**.

### 19.3 Melihat session dan menjalankan task

1. Buka tab **Sessions**.
2. Baca **SID**, **Host**, **User**, **OS/Arch**, **Mode**, **Remote**, **Last Seen**, dan **Status**.
3. Klik **Console** pada session.
4. Gunakan tombol cepat **whoami**, **pwd**, **ps**, atau **ls**.
5. Pilih jenis task: shell, ps, pwd, whoami, ls, cat, download, atau upload.
6. Isi argumen perintah atau path.
7. Klik **Send**.
8. Untuk upload, klik **File** lalu pilih file.
9. Klik **Kill** untuk menghentikan sesi.

### 19.4 Melihat loot

1. Buka tab **Loot**.
2. Baca **SID**, **Nama**, **Kind**, **Size**, **SHA-256**, dan **Waktu**.
3. Gunakan data ini untuk analisis atau validasi deteksi.

---

## 20. Troubleshooting cepat

| Gejala | Pemeriksaan | Tindakan |
|---|---|---|
| Login berulang | Cookie/token `garuda_token` | Hapus token lama, login ulang |
| Halaman 401 | Sesi kedaluwarsa | Login ulang |
| Dashboard kosong | Pipeline belum berjalan | Klik **Jalankan Pipeline** |
| Data tidak berubah | Mode playback/data lama | Klik **Muat Ulang Data** atau regenerasi |
| Pipeline lama | Proses backend | Cek log service, refresh halaman |
| Fleet gagal uji koneksi | Host, port, user, scope ROE, public key panel | Perbaiki data server, pasang public key, uji ulang |
| Terminal offline | Node offline | Cek status di Fleet |
| Terminal tidak termuat | Aset xterm.js/WebSocket terblokir | Izinkan akses aset, refresh halaman |
| Sandbox tidak ada hasil | Job masih berjalan/gagal | Buka **Recent jobs**, cek status |
| Report 404 | Belum login/token | Login, buka ulang report |
| Print report kosong | Opsi background tidak aktif | Aktifkan background graphics di dialog cetak |
| C2 tanpa session | Implant belum jalan/callback terblokir | Cek listener, C2 URL, dan jaringan lab |

---

## 21. Referensi halaman

| Halaman | Route | Fungsi utama |
|---|---|---|
| Dashboard Utama | `/` atau `/index.html` | KPI, findings, alert, HITL, pipeline |
| SOC Ops | `/ops.html` | Hunt, telemetry, UEBA, deception, OT, case |
| 0-Day Radar | `/radar.html` | CVE, PoC, leak, threat IP, RadarAgent |
| Threat Hunting | `/hunting.html` | Query YQL dan hasil internet-wide |
| Malware Sandbox | `/sandbox.html` | Analisis sample dan dossier |
| Pipeline Agen | `/agents.html` | Agent console, live investigation, intel |
| EDR Console | `/edr.html` | Endpoint, build agent, respons HITL |
| SIEM / Log | `/siem.html` | Event, deteksi, insiden, sumber data |
| SOAR Playbook | `/soar.html` | Playbook, trigger, hub, runs |
| DLP & Data | `/dlp.html` | Email/web DLP, karantina, label, DSPM, insider |
| Unified SOC | `/unified.html` | Tenant, KPI, XDR graph, simulasi |
| Manajemen Fleet | `/fleet.html` | Inventori server dan patrol |
| SSH Web Terminal | `/terminal.html` | Terminal SSH berbasis web |
| Laporan Keamanan | `/report.html` | Laporan dan cetak PDF |
| Manajemen User | `/users.html` | Akun dan RBAC |
| C2 Lab | `/c2.html` | Listener, implant, session, loot |
| Persetujuan HITL | `/index.html#actions` | Antrean persetujuan tindakan |

---

## 22. Catatan operasional

- Selalu mulai dari **Dashboard Utama** untuk melihat kondisi terbaru.
- Gunakan **HITL** untuk semua tindakan berisiko.
- Validasi target sebelum menyetujui blokir, isolasi, atau penghentian proses.
- Simpan bukti pada **Case Explorer** atau lampirkan sebagai evidence pada insiden terkait.
- Untuk perubahan konfigurasi besar, catat waktu, operator, dan alasan.
- Jangan membagikan URL yang mengandung token sesi.
- C2 Lab hanya untuk lingkungan lab yang terkontrol.
- Untuk deployment, service, dan konfigurasi server, gunakan dokumen teknis terpisah: `docs/DOKUMENTASI-LENGKAP.md` dan `docs/DEPLOY-LINUX.md`.


---

## 23. DLP & Data Protection

Halaman **DLP & Data** mengumpulkan kebocoran data dari email gateway dan
web/CASB, menghubungkannya ke SIEM, lalu menjalankan respons SOAR.

### 23.1 Ringkasan

Kartu atas menunjukkan event 24 jam, jumlah diblokir, deteksi terbuka,
aksi SOAR, temuan DSPM, user berisiko tinggi, **FP rate**, dan **MTTC**. Tabel
deteksi menyediakan tombol **False positive**: deteksi ditutup dan pola yang
sama ditahan agar tidak berulang.

Kartu **Mode Operasi** mengubah `detect`/`prevent`. **Token Ingest Khusus**
membuat token per sumber (hanya tampil sekali). **Tuning Deteksi** mengatur
ambang email/web/volume/DSPM tanpa restart.

### 23.2 Email & Web

- Pilih kanal **Email gateway** atau **Web / CASB**.
- Tempel log (JSON per baris, CEF, atau `key=value`), lalu **Kirim ke SIEM**.
- Hanya policy-hit atau aksi block/quarantine/report yang diproses.
- **Suppression** menahan user/domain/policy tertentu. Tambahkan manual di
  panel kanan atau lewat tombol False positive pada deteksi.

### 23.3 Playbook & Hub

Playbook DLP dibuat otomatis saat startup. Agar karantina dan notifikasi
bekerja, daftarkan hub di **SOAR Playbook**:

- **IMAP** — host, port 993, user, password, mailbox, folder karantina.
- **SMTP** — host, port 587, user, password, alamat pengirim, TLS.
- **Graph/Gmail** — untuk karantina via API cloud.

Tombol **Test** memverifikasi login. Langkah karantina mencari `Message-ID`
lalu memindahkan email ke folder karantina; bila tidak ditemukan, langkah
dilewati. Mode `detect` menandai run `partial` bila ada langkah dilewati;
mode `prevent` menuntut karantina berhasil.

Konektor **M365/Google/CASB** dapat ditambahkan di kartu Konektor Native.
Konektor CASB memakai HMAC `sha256=`; secret dimask di daftar.

### 23.4 DSPM

Tambahkan repo kritis dengan path absolut (lokal) atau `github://org/repo`
dengan config owner/repo/token, lalu **Scan**. Isi **Jadwal scan** untuk
interval otomatis (0 = manual). Scanner mencari private key, cloud key, token,
NIK valid, kartu kredit Luhn, dan secret generik pada teks, DOCX, dan PDF
best-effort. Temuan critical/high berconfidence tinggi otomatis menjadi
deteksi SIEM. Temuan yang bukan masalah dapat di-**Suppress**.

### 23.5 Insider (UEBA)

Skor hanya muncul untuk user dengan baseline cukup. Empat faktor DLP
(pelanggaran berulang, data sensitif, aksi diblokir, lonjakan volume)
dijumlahkan dengan anomali login. Alarm dibuat hanya bila skor ≥70 dan ada
minimal dua alasan — mengurangi false positive saat data masih tipis.

Dokumen teknis lengkap: `docs/DLP.md`.
