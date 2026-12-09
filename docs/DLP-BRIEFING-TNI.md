# Briefing DLP Cakra Siaga untuk Lingkungan TNI

Dokumen ini dipakai untuk menjelaskan cara kerja DLP Cakra Siaga kepada
pimpinan, staf operasi, staf keamanan informasi, dan pengelola infrastruktur di
lingkungan TNI. Bahasanya sengaja operasional: apa yang dipantau, apa yang
diputuskan, apa yang tidak dilakukan, dan siapa yang bertanggung jawab.

## 1. Satu kalimat yang harus disepakati lebih dulu

**Cakra Siaga adalah lapisan deteksi dan respons DLP, bukan pengganti DLP
inline di gateway.**

Artinya:

- gateway email, CASB, proxy, atau M365/Google tetap menjadi titik keputusan
  apakah sebuah email/unggahan diblokir;
- Cakra menerima alert/log keputusan itu, mengkorelasikan, memberi konteks,
  menjalankan respons, dan menyimpan jejak audit;
- Cakra tidak membaca seluruh mailbox dan tidak menjadi bypass gateway;
- di endpoint Windows yang terpasang agen, Cakra dapat melakukan **pencegahan
  lokal** (blokir tulis USB, bersihkan clipboard, karantina file) untuk jalur
  yang memang dimonitor agen. Ini bukan pengganti kontrol network/gateway.

Kalau pimpinan bertanya "apakah Cakra bisa mencegah data keluar?", jawab:
"Pencegahan inline network ada di gateway. Di endpoint, agen Cakra dapat
memblokir jalur lokal yang terkonfigurasi. Cakra memastikan keputusan itu
tercatat, terkorelasi, dan ditindaklanjuti."

## 2. Masalah yang diselesaikan

Organisasi biasanya sudah punya gateway DLP, tetapi menghadapi empat masalah:

1. **Alert terlalu banyak** — tim tidak sempat menindaklanjuti semuanya.
2. **Konteks terpisah** — email, web, endpoint, dan identitas tidak menyatu.
3. **Respons lambat** — karantina/label dilakukan manual, tidak seragam.
4. **Tidak ada ukuran** — sulit menjawab: berapa false positive, berapa lama
   containment, siapa yang sudah menindaklanjuti.

Cakra menyatukan keempatnya: ingest terstandar, dedup, suppression, SOAR,
UEBA, dan dashboard metrik.

## 3. Alur kerja

```
Sumber DLP (email gateway / CASB / proxy / M365 / Google)
Agen endpoint Windows (USB / clipboard / print / cloud / share)
        │  alert, log keputusan, atau event endpoint
        ▼
API ingest Cakra (token khusus, rate limit)
        ▼
Normalisasi → gate anti-noise → dedup 6 jam → suppression
        ▼
SIEM Cakra (dlp_email / dlp_web)
        ▼
Rule DLP → deteksi → SOAR playbook
        ▼
Insiden / label / karantina / notifikasi / catatan audit
        ▼
Dashboard DLP + skor insider UEBA
```

Setiap kotak punya bukti:

- event mentah tersimpan di SIEM dengan sinyal terstruktur;
- deteksi menyimpan rule, entitas, severity, dan evidence;
- run SOAR menyimpan langkah, status `ok`/`skipped`/`error`, dan durasi;
- aksi karantina/label tercatat di tabel aksi DLP;
- perubahan konfigurasi masuk audit.

## 4. Apa yang dipantau

| Kanal | Contoh sinyal | Sumber |
|---|---|---|
| Email | kirim PII ke domain eksternal, label sensitif, policy block | email gateway, M365, Google |
| Web/CASB | unggah ke personal cloud, pastebin, URL berisiko | CASB, proxy, SWG |
| Repositori | secret, private key, kartu kredit, NIK, email massal | DSPM lokal/GitHub |
| Endpoint desktop | file sensitif ke USB, clipboard, print, cloud, share | agen Windows Cakra |
| Perilaku | lonjakan DLP, akses di luar jam, IP baru | UEBA |

Yang **tidak** dipantau tanpa integrasi tambahan:

- isi mailbox penuh;
- traffic terenkripsi tanpa titik dekripsi;
- endpoint pribadi yang tidak mengirim log;
- data yang tidak pernah melewati gateway/CASB.

### 4.1 Endpoint desktop yang terpasang agen

Agen Windows memantau aktivitas **yang benar-benar dilakukan user**, bukan
simulasi:

| Vektor | Yang direkam saat aktivitas nyata |
|---|---|
| USB/removable | file baru/berubah yang ditulis ke drive USB, hash, ukuran, tujuan |
| Clipboard | perubahan clipboard di sesi user yang berisi data tervalidasi |
| Print | job print nyata dari spooler, nama printer, jumlah halaman, cuplikan teks |
| Cloud | file baru/berubah di folder OneDrive/Dropbox/Google Drive milik user |
| Share jaringan | file baru/berubah di mapped drive/UNC yang dapat diakses user |
| Watch path | file baru/berubah di folder yang dikonfigurasi |

Yang disimpan adalah **metadata dan bukti teredaksi**: waktu, host, user,
policy, klasifikasi, confidence, destination, path, ukuran, hash, validator,
dan match count. Isi file tidak dikirim penuh ke panel. Ini sesuai prinsip
minimalisasi data: yang diaudit adalah peristiwa DLP-relevan, bukan seluruh
keystroke atau seluruh isi disk.

Agen berjalan tiga task:

- `CakraDlpAgent` (SYSTEM) — USB, print, cloud semua user, watch path;
- `CakraDlpAgentUser` (sesi user) — clipboard dan mapped drive user;
- `CakraDlpAgentRemote` (sesi user) — remote assist terbatas: screenshot,
  daftar proses, koneksi TCP, chat, perpanjangan sesi, dan terminate.

Task user memakai `config.user.json` tanpa token; event masuk antrean lokal
`state\user\<user>\queue.jsonl` dan diteruskan task mesin ke panel. Dengan
begitu token ingest tidak terekspos ke sesi user, dan clipboard/mapped drive
tetap terbaca karena berjalan di sesi yang benar.

## 5. Keputusan yang diambil Cakra

Cakra tidak mengambil alih keputusan gateway. Keputusan Cakra adalah:

1. **Apakah event ini layak menjadi deteksi?**
   Hanya policy-hit atau aksi block/quarantine/report; event `allow` tanpa
   policy dibuang.
2. **Apakah ini duplikat?**
   Fingerprint 6 jam mencegah satu email menjadi puluhan alert.
3. **Apakah ini false positive yang sudah disepakati?**
   Suppression per user/domain/policy/URL, dengan masa berlaku dan audit.
4. **Respons apa yang dijalankan?**
   Insiden, label, karantina IMAP/Graph/Gmail, notifikasi, catatan.
5. **Apakah respons berhasil?**
   Langkah yang tidak punya konektor ditandai `skipped`; run menjadi `partial`,
   bukan `done` palsu.

## 6. Mode operasi: detect vs prevent

| Mode | Arti | Risiko bila salah paham |
|---|---|---|
| `detect` | Deteksi dan respons best-effort. Langkah tanpa konektor di-skip. | Tim bisa mengira email diblokir padahal hanya dilaporkan. |
| `prevent` | Karantina wajib berhasil; bila konektor belum siap, langkah gagal dan run `partial`. Di endpoint, aksi lokal seperti blokir tulis USB dan bersihkan clipboard dijalankan. | Alert lebih keras, tetapi tidak memblokir traffic gateway. |

Cara menjelaskan ke pimpinan:

> "Detect adalah mode pilot: kami melihat dan mencatat. Prevent adalah mode
> operasi: kami menuntut respons karantina benar-benar terjadi. Keduanya bukan
> pengganti blokir di gateway."

## 7. Peran dan tanggung jawab

| Peran | Tanggung jawab |
|---|---|
| Pemilik gateway/CASB | Menetapkan policy inline, memastikan log/alert dikirim ke Cakra. |
| Tim SOC | Triage deteksi, konfirmasi false positive, jalankan playbook. |
| Admin Cakra | Mengelola token ingest, konektor, suppression, tenant. |
| Admin endpoint | Menyetujui cakupan agen, path yang dipantau, kebijakan USB/clipboard, dan deployment desktop. |
| Pemilik data | Menyetujui label sensitif, retensi, dan akses. |
| Pimpinan | Menyetujui mode, scope pilot, dan kriteria sukses. |

Rekomendasi: satu penanggung jawab DLP end-to-end, bukan terpecah antara
gateway dan SOC tanpa koordinasi.

## 8. Integrasi yang perlu disiapkan

### 8.1 Teknis

- endpoint Cakra dapat dijangkau dari gateway/CASB dan agen Windows (HTTPS, token);
- token ingest per sumber, disimpan di secret manager;
- pemetaan field vendor ke kontrak Cakra (lihat `docs/DLP-INTEGRASI.md`);
- konektor karantina: IMAP, Graph, atau Gmail;
- waktu server sinkron (NTP) untuk korelasi;
- tenant/header jika ada beberapa satuan kerja;
- untuk agen Windows: token channel `endpoint`, sertifikat panel (pin SHA-256
  atau CA internal), dan daftar path/vektor yang disetujui.

### 8.2 Kebijakan

- daftar label sensitif yang berlaku (PII, rahasia, terbatas, keuangan);
- domain internal yang tidak dianggap eksternal;
- siapa yang boleh membuat suppression dan berapa lama;
- kapan karantina otomatis boleh dilakukan;
- retensi log dan preview temuan;
- jalur eskalasi ke pimpinan/insiden.

### 8.3 Organisasi

- SOP triage harian;
- jadwal review false positive mingguan;
- latihan tabletop kuartalan;
- review akses token dan konektor bulanan.

## 9. Metrik yang dilaporkan

Jangan memulai dari "berapa alert". Mulai dari empat angka:

| Metrik | Definisi | Target awal |
|---|---|---|
| FP rate | false positive / total deteksi DLP | < 20% setelah tuning |
| MTTC | rata-rata waktu dari deteksi ke aksi containment | < 15 menit |
| Coverage | persentase kanal kritis yang mengirim log | 100% kanal prioritas |
| Response rate | deteksi yang punya run SOAR | > 90% |

Metrik tambahan: volume event per sumber, deteksi per policy, top pengirim
berisiko, jumlah suppression aktif, dan umur deteksi terbuka.

## 10. Rencana pilot 30/60/90 hari

### 30 hari — visibility

- pasang token ingest untuk 1 gateway email + 1 CASB;
- mode `detect`;
- kumpulkan baseline, jangan langsung menghukum;
- verifikasi field mapping dan dedup;
- hasil: peta volume, policy, dan false positive awal.

### 60 hari — respons

- siapkan hub karantina (IMAP/Graph/Gmail);
- aktifkan playbook label + karantina untuk policy prioritas;
- mulai suppression terukur;
- latihan pertama: kirim email uji berlabel ke tujuan eksternal;
- hasil: MTTC dan response rate terukur.

### 90 hari — operasi

- pindah mode `prevent` untuk policy yang sudah stabil;
- tambah DSPM untuk repo kritis;
- review akses dan retensi;
- tabletop exfil bersama staf operasi;
- hasil: laporan triwulanan ke pimpinan.

## 11. Batas dan risiko yang harus disebut jujur

1. **Bukan inline blocker.** Jangan menjanjikan pencegahan yang tidak dimiliki.
2. **Ketergantungan pada kualitas log gateway.** Kalau gateway tidak mengirim
   policy/action, Cakra tidak bisa menebak.
3. **False positive pasti ada.** Suppression adalah alat tuning, bukan cara
   menghilangkan semua alarm.
4. **Karantina post-delivery.** Email sudah sampai ke mailbox sebelum
   dipindahkan; untuk pencegahan sejati, blokir di gateway.
5. **Data sensitif di preview.** Cakra meredaksi nilai, tetapi preview tetap
   perlu kontrol akses dan retensi.
6. **Konektor cloud butuh izin.** Graph/Gmail membaca dan mengubah mailbox;
   perlu persetujuan pemilik data dan audit akses.
7. **Tenant bukan pengganti otorisasi.** Tenant memisahkan data, bukan
   menggantikan kontrol akses pengguna.
8. **Agen endpoint hanya melihat yang bisa dilihat sesinya.** Clipboard dan
   mapped drive memerlukan task user yang berjalan di sesi login; USB/print/
   cloud berjalan dari task mesin. Endpoint yang tidak terpasang agen tidak
   terpantau.
9. **Bukan EDR/FIM penuh.** Agen merekam peristiwa DLP-relevan, bukan seluruh
   operasi file, proses, atau keystroke. Untuk itu perlu modul EDR/FIM terpisah.

## 12. Jawaban untuk pertanyaan yang sering muncul

**"Apakah data kami dikirim ke luar?"**
Tidak, kecuali konfigurasi konektor cloud yang memang memanggil API vendor.
Semua komponen berjalan di infrastruktur yang ditentukan organisasi.

**"Apakah Cakra membaca semua email?"**
Tidak. Cakra menerima alert/log yang dikirim gateway. Untuk karantina, ia
membaca pesan tertentu berdasarkan message-id/subject.

**"Apakah semua aktivitas user di desktop terekam?"**
Tidak. Yang terekam adalah aktivitas yang melewati vektor DLP dan mengandung
data tervalidasi: file sensitif ke USB, clipboard, print, cloud, atau share.
File biasa dan isi penuh tidak dikirim. Ini sengaja: DLP bukan perekam layar
atau keylogger.

**"Apakah agen bisa mencegah, bukan hanya mencatat?"**
Bisa untuk jalur lokal yang dikonfigurasi. Pada mode `prevent`, agen dapat
memblokir tulis ke USB dan membersihkan clipboard. Untuk pencegahan network
seperti email/upload, gateway tetap titik kontrolnya.

**"Apakah bisa menggantikan DLP gateway?"**
Tidak. Ia melengkapi: gateway memblokir, Cakra mengkorelasikan dan merespons.

**"Siapa yang bisa melihat temuan?"**
Ditentukan kontrol akses Cakra dan tenant. Rekomendasi: role SOC terpisah dari
role admin.

**"Bagaimana kalau token bocor?"**
Token bisa dicabut per sumber, rate limit membatasi dampak, dan audit mencatat
pemakaian terakhir. Rotasi token masuk SOP bulanan.

**"Apakah bisa dipakai untuk operasi?"**
Bisa, setelah mode `prevent`, konektor karantina, SOP, dan latihan selesai.
Jangan langsung operasi tanpa pilot.

## 13. Checklist kesiapan sebelum go-live

- [ ] Pemilik gateway menyetujui pengiriman alert.
- [ ] Token ingest per sumber dibuat dan disimpan aman.
- [ ] Field mapping diuji dengan 20 event nyata.
- [ ] Domain internal dan label sensitif disepakati.
- [ ] Hub karantina diuji (IMAP/Graph/Gmail).
- [ ] Mode dan ambang tuning disetujui.
- [ ] SOP triage, eskalasi, dan suppression disahkan.
- [ ] Metrik baseline 30 hari tersedia.
- [ ] Latihan email uji dan tabletop selesai.
- [ ] Pilot agen endpoint pada 1–3 desktop, mode `detect`.
- [ ] Vektor USB/clipboard/print/cloud/share diuji dengan file uji nyata.
- [ ] Task mesin dan task user terverifikasi berjalan.
- [ ] Akses, retensi, dan audit direview.

## 14. Kalimat penutup untuk pimpinan

> "Cakra Siaga tidak menggantikan kebijakan DLP yang sudah ada. Cakra membuat
> kebijakan itu terlihat, terukur, dan ditindaklanjuti. Gateway tetap menjadi
> pintu; Cakra menjadi ruang kendali yang mencatat siapa lewat, apa yang
> dibawa, dan apa yang dilakukan setelahnya."
