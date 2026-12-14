# DLP, DSPM, dan Insider Scoring

Dokumen ini menjelaskan pemasangan dan operasional modul DLP di Cakra Siaga:
konektor log email/web, normalisasi, anti-false-positive, playbook SOAR,
DSPM untuk repositori kritis, dan skor insider UEBA.

## 1. Alur data

```
Email gateway / CASB / proxy
        │  JSON, CEF, atau key=value
        ▼
POST /api/dlp/ingest  atau  spool /var/spool/cakra-dlp
        ▼
dlp.py  ── normalisasi → dedup 6 jam → suppression
        ▼
SIEM (type=dlp_email / dlp_web / dlp_endpoint)
        ▼
detect.py  DLP-EMAIL-001 / DLP-WEB-001 / DLP-ENDPOINT-001 / DLP-VOLUME-001
        ▼
SOAR  insiden → label → karantina IMAP → notifikasi SMTP
        ▼
UEBA  skor multi-sinyal (auth + DLP)
```

DSPM berjalan terpisah: scanner membaca repo, menyimpan temuan, dan mengirim
event `dspm` ke SIEM hanya untuk temuan critical/high dengan confidence ≥ 0.9.

## 2. Konektor log

### 2.1 Ingest umum

`POST /api/dlp/ingest` dengan **token ingest khusus** (`X-DLP-Token`) atau
Bearer token operator. Token dibuat di tab Ringkasan dan hanya ditampilkan
sekali; server menyimpan SHA-256-nya. Token punya kanal dan rate limit sendiri
(default 600 request/menit, 20.000 event/menit).

```json
{
  "channel": "email",
  "text": "{\"user\":\"budi\",\"sender\":\"budi@corp.id\",\"recipient\":\"x@gmail.com\",\"policy\":\"PII\",\"action\":\"block\",\"severity\":\"high\",\"data_class\":\"PII\"}"
}
```

`channel` menentukan kanal: `email` atau `web`. `events` (list of object) juga
diterima bila gateway mengirim JSON terstruktur. `text` diproses baris per baris.
Field `source` masih diterima untuk kompatibilitas, tetapi `channel` lebih
eksplisit. `format` diabaikan — parser mendeteksi JSON/CEF/key=value otomatis.

### 2.2 Format yang didukung

- **JSON per baris** — kunci umum: `user`/`sender`, `recipient`, `policy`,
  `action`/`verdict`, `severity`, `data_class`/`classification`, `message_id`,
  `subject`, `url`, `bytes`, `external`, `ts`.
- **CEF** — `CEF:0|vendor|product|version|sig|name|severity|key=value...`.
- **key=value** — pasangan `key=value` dipisah spasi/koma.

Event tanpa `policy` dan tanpa aksi `block|quarantine|report` dibuang di
normalisasi; ini mencegah log allow/audit biasa masuk sebagai kandidat deteksi.

### 2.3 Spool file

Set `DLP_SPOOL_DIR` (default `/var/spool/cakra-dlp`). File `*.jsonl`, `*.log`,
`*.cef` dibaca incremental berdasarkan offset tersimpan. Nama file yang
mengandung `web`, `proxy`, atau `casb` dipetakan ke kanal web; selain itu email.
Polling berjalan tiap 30 detik dari scheduler panel, atau manual:

```
POST /api/dlp/poll
```

### 2.4 Agen endpoint Windows

Agen Windows mengirim event terstruktur dengan `channel=endpoint` dan
`source=dlp-endpoint`. Kode dan panduan instalasi ada di
[`agent/windows/README.md`](../agent/windows/README.md). Agen berjalan sebagai
tiga task: task mesin (SYSTEM) untuk USB/print/cloud/network/watch, task user
(sesi login) untuk clipboard serta cloud/network/watch milik user, dan task
remote assist (sesi login) untuk screenshot, daftar proses, koneksi TCP, chat,
perpanjangan sesi, dan terminate. Task user dan remote memakai
`config.user.json` tanpa token ingest; task user menulis event ke antrean lokal
dan task mesin yang meneruskannya ke panel. Ini memisahkan kredensial panel
dari sesi user.

Vektor yang dipantau: clipboard, USB/removable, print spool, folder cloud sync,
share jaringan, dan `watch_paths`. Klasifikasi dilakukan di endpoint (NIK dengan
validasi provinsi/tanggal, kartu kredit Luhn + IIN, NPWP, IBAN mod-97, kunci
API, private key, password kuat), lalu server menerapkan gate kedua.

Agen mengambil konfigurasi runtime dari panel:

```
GET /api/dlp/agent/config      (header X-DLP-Token, channel endpoint)
```

Token endpoint milik satu PC (CAKRA-53): server memakai nama PC dari token,
bukan dari payload, dan menolak (403) permintaan yang menyebut PC lain. Lihat
`DLP-INTEGRASI.md` bagian 3.

Token web (ekstensi browser) milik satu departemen (CAKRA-54): event yang
dikirim dengannya ditandai `department` dari token. Token web lama tanpa
departemen tetap berlaku. Lihat `DLP-INTEGRASI.md` bagian 3.

Respons berisi `mode`, `confidence_min`, `confidence_block`, `risk_min`, serta
daftar tujuan `prevent`/`report`, sehingga perubahan mode dan ambang di UI
berlaku tanpa mengubah config endpoint.

Contoh event:

```json
{
  "source": "dlp-endpoint",
  "host": "WS-01",
  "user": "CORP\\budi",
  "action": "report",
  "severity": "high",
  "data_class": "PII",
  "policy": "ENDPOINT-NIK",
  "destination_type": "removable",
  "destination": "E:",
  "path": "E:\\export\\customer.csv",
  "confidence": 0.97,
  "validators": ["nik"],
  "match_count": 12,
  "ts": 1780000000
}
```

Gate server untuk endpoint: event hanya diterima bila `action` adalah
`block`/`quarantine`, **atau** `destination_type` berisiko
(removable/network/cloud/print/clipboard/local) disertai validator atau label
sensitif. Confidence di bawah
`endpoint_confidence_min` (default 85) juga dibuang. Ini mencegah scan lokal
biasa masuk sebagai insiden exfil.

## 3. Anti-false-positive

Empat lapis:

1. **Gate normalisasi** — hanya policy-hit atau aksi gateway yang lolos.
2. **Dedup 6 jam** — fingerprint `(kanal, user, policy, tujuan, message_id/url)`
   mencegah event yang sama berulang.
3. **Suppression** — `user`, `sender_domain`, `recipient_domain`, `url_domain`,
   `policy`, `pattern`; tenant-scoped. Feedback deteksi memilih scope otomatis
   (`auto`), dan scope `user` diprioritaskan di atas domain. Dicek sebelum dedup.
4. **Rule threshold** — dapat diubah lewat `PUT /api/dlp/tuning` atau kartu
   Tuning Deteksi. Default: email butuh aksi block/quarantine/report ATAU
   (eksternal + label sensitif) dan severity high/risk ≥ 75; web butuh aksi
   gateway dan sinyal sensitif/risk ≥ 70; volume butuh ≥3 event/10 menit,
   minimal 2 policy atau satu event sensitif.

Tombol **False positive** pada deteksi memanggil
`POST /api/dlp/detections/{id}/suppress`. Sistem memilih nilai suppression
paling spesifik dari evidence (`sender_domain` → `url_domain` → `user` →
`policy`), menutup deteksi sebagai `false_positive`, dan menahan pola itu ke depan.

Suppression manual:

```
POST   /api/dlp/suppressions      {kind, value, policy, note}
GET    /api/dlp/suppressions
DELETE /api/dlp/suppressions/{id}

Semua route memakai tenant dari header `X-Tenant`; default `default`.
```

Presisi deteksi agen endpoint dijaga dua gate lokal (tanpa CI): `make gate1`
sebelum merge, `make gate2` sebelum rilis dan tiap malam di server. Lihat
[DLP-GATES.md](DLP-GATES.md).

## 4. Playbook SOAR DLP

Saat startup, `soar.ensure_dlp_playbooks()` membuat empat playbook idempoten:

| Playbook | Trigger | Aksi |
|---|---|---|
| DLP Email Containment | DLP-EMAIL-001 | insiden, label, karantina IMAP, notifikasi SMTP, catatan |
| DLP Web Escalation | DLP-WEB-001 | insiden, label, catatan URL/bytes |
| DLP Volume Investigation | DLP-VOLUME-001 | insiden, label INSIDER-RISK, catatan |
| DLP Endpoint Containment | DLP-ENDPOINT-001 | insiden, label, catatan vektor/host/path |
| DSPM Secret Triage | DSPM-SECRET-001 | insiden, label RESTRICTED, catatan |

### 4.1 Hub IMAP (karantina)

```
POST /api/soar/hubs
{
  "name": "mail-quarantine",
  "kind": "imap",
  "config": {
    "host": "mail.corp.id",
    "port": 993,
    "user": "soc@corp.id",
    "password": "...",
    "mailbox": "INBOX",
    "quarantine": "Quarantine",
    "ssl": true
  }
}
```

Langkah `quarantine_email` mencari `Message-ID` yang persis sama, lalu memindahkan
email ke folder karantina. Subjek tidak dipakai: alert tanpa `Message-ID`
berstatus `skipped` dan email tidak disentuh. `release_email` membalik
prosesnya. Bila email tidak ditemukan, langkah berstatus `skipped` — bukan error.

Satu hub IMAP = satu mailbox. Untuk beberapa mailbox, buat satu hub per mailbox,
atau pakai mailbox jurnal/bersama. Tanpa `hub` di langkah playbook, semua hub
email yang aktif diperiksa. Hub yang dinonaktifkan tidak pernah dipakai.

### 4.2 Hub SMTP (notifikasi)

```
POST /api/soar/hubs
{
  "name": "mail-notify",
  "kind": "smtp",
  "config": {
    "host": "mail.corp.id",
    "port": 587,
    "user": "soc@corp.id",
    "password": "...",
    "from": "soc@corp.id",
    "tls": true
  }
}
```

Port 465 memakai TLS langsung; port lain STARTTLS. TLS langsung di port lain:
`"ssl": true, "tls": false`.

`notify_email` mengirim ke `{sender}` (pengirim internal) dengan subjek/body
dari langkah playbook. Alamat tujuan tidak valid → `skipped`.

Uji koneksi: `POST /api/soar/hubs/{id}/test` (IMAP login+select, SMTP
EHLO/STARTTLS/login).

### 4.3 Label klasifikasi

`apply_label` menulis ke `dlp_labels` dan audit. Label dari `{data_class}`
kosong → `skipped`. Ringkasan label tampil di tab Ringkasan.

### 4.2 Provider write-back dan status run

Hub `graph` dan `gmail` didukung selain `imap`. Karantina memeriksa semua hub
IMAP, Graph, dan Gmail yang aktif. Hub `graph` mencari di mailbox `user` dan di
mailbox penerima serta pengirim internal (domain `user` dan domain internal di
setelan DLP); butuh application permission `Mail.ReadWrite` untuk mailbox itu.
Di mailbox lain dipakai folder bernama sama dengan `quarantine_folder`, dibuat
bila belum ada. Satu hub `gmail` = satu mailbox. Mode `detect` membolehkan langkah
tanpa konektor menjadi `skipped`; mode `prevent` menuntut karantina berhasil.
Run dengan langkah `skipped` atau error berstatus `partial`, bukan `done`.
Jumlah langkah `skipped` tersimpan di `soar_runs.skipped`.

### 4.3 Konektor native M365/Google/CASB

`dlp_connectors.py` menyediakan:

- `m365` — Graph `security/alerts_v2`, cursor waktu;
- `google` — Alert Center `v1beta1/alerts`, cursor waktu;
- `casb_webhook` — event push dengan HMAC-SHA256 (`sha256=...`).

Poll pertama mulai 24 jam ke belakang. Poll berikutnya mundur 1 jam dari cursor,
mengikuti semua halaman, dan membuang alert yang sudah tersimpan. Cursor maju
setelah event tersimpan.

```
GET/POST   /api/dlp/connectors
DELETE     /api/dlp/connectors/{id}
POST       /api/dlp/connectors/{id}/test
POST       /api/dlp/connectors/{id}/poll
POST       /api/dlp/connectors/{id}/webhook
```

Secret dimask di respons. Scheduler mem-poll tiap 300 detik bila `enabled`.

## 5. DSPM

### 5.1 Menambah repo

```
POST /api/dspm/repos  {"name":"backend","path":"/srv/app/backend","note":"prod"}
POST /api/dspm/scan   {"repo_id":1}
```

Repo lokal memakai `kind:"local"` dan `path` absolut. Repo GitHub memakai
`kind:"github"`, `path:"github://org/repo"`, dan `config`:

```json
{"owner":"org","repo":"app","branch":"main","token":"ghp_..."}
```

Token hanya perlu untuk repo privat. `scan_interval` (detik, 0 = manual)
mengaktifkan scan terjadwal lewat scheduler panel. `PUT
/api/dspm/repos/{id}/schedule {"scan_interval":3600}` mengubahnya.

Scanner berjalan di background: file teks ≤1.5 MB, DOCX (zip/XML), PDF
best-effort (stream/Tj/TJ), maksimum 8000 file. Melewati `.git`,
`node_modules`, `vendor`, `venv`, `dist`, `build`, dan lockfile. Temuan
disimpan dengan fingerprint unik; scan ulang tidak menggandakan temuan, hanya
memperbarui lokasi/confidence.

Detektor: private key, AWS access key, GitHub token, Stripe live key, Slack
token, Google API key, JWT, NIK Indonesia (validasi provinsi/tanggal), kartu
kredit (Luhn + BIN), generic secret (entropy ≥4.0, panjang ≥24), email bulk
(≥5 alamat), dan nomor HP Indonesia. Placeholder (`example`, `dummy`,
`changeme`, `xxx`) diabaikan.

### 5.2 Tindak lanjut

```
GET  /api/dspm/state
POST /api/dspm/findings/{id}/suppress
DELETE /api/dspm/repos/{id}
```

Temuan `suppressed` tidak dikirim ulang ke SIEM pada scan berikutnya.

## 6. Insider scoring (UEBA)

`ueba.recompute()` menilai user dengan baseline ≥20 event auth **atau** ≥5
event DLP. Faktor DLP:

| Faktor | Skor |
|---|---|
| ≥3 pelanggaran DLP/24 jam | +25 |
| ≥2 event data sensitif | +25 |
| ≥1 aksi diblokir gateway/endpoint | +15 |
| Volume DLP > 3× rata-rata harian dan ≥50 MB | +20 |

Alarm `UEBA-ANOMALY-001` hanya dibuat bila skor ≥70 **dan** minimal dua alasan
berbeda. Satu sinyal saja tidak cukup. Baseline dan skor disimpan di
`ueba_scores`; tab Insider menampilkan hasilnya.

## 7. API ringkas

| Method | Path | Fungsi |
|---|---|---|
| GET | `/api/dlp/state` | statistik, event, deteksi, suppression, label, aksi, playbook, DSPM, UEBA, token, konektor, settings+tuning |
| GET/PUT | `/api/dlp/mode` | mode `detect`/`prevent` |
| PUT | `/api/dlp/tuning` | ambang rule email/web/volume/DSPM |
| GET/POST | `/api/dlp/tokens` | daftar / buat token ingest (`host` = PC pemilik token endpoint, `unit_id` = departemen token web, wajib) |
| GET | `/api/dlp/departments` | departemen (unit tenant) untuk token web |
| POST | `/api/dlp/tokens/bulk` | buat token endpoint untuk banyak PC (satu per PC) |
| GET/PUT | `/api/dlp/tokens/shared-policy` | tolak token endpoint bersama (lama) |
| DELETE | `/api/dlp/tokens/{id}` | cabut token (`?reason=` masuk audit) |
| GET | `/api/dlp/agent/config` | konfigurasi runtime agen endpoint |
| POST | `/api/dlp/ingest` | ingest event/text (email/web/endpoint) |
| POST | `/api/dlp/poll` | poll spool manual |
| GET/POST | `/api/dlp/suppressions` | daftar / tambah suppression |
| DELETE | `/api/dlp/suppressions/{id}` | hapus suppression |
| POST | `/api/dlp/detections/{id}/suppress` | false-positive feedback |
| GET | `/api/dspm/state` | repo, scan, temuan |
| POST | `/api/dspm/repos` | tambah repo |
| DELETE | `/api/dspm/repos/{id}` | hapus repo |
| PUT | `/api/dspm/repos/{id}/schedule` | atur interval scan |
| POST | `/api/dspm/scan` | mulai scan |
| POST | `/api/dspm/findings/{id}/suppress` | suppress temuan |

## 8. Operasional

- Kredensial IMAP/SMTP disimpan di `soar_hub.config_json`. Batasi akses DB
  panel dan gunakan akun khusus SOC, bukan akun pribadi.
- Folder karantina harus sudah ada atau akun IMAP harus boleh `CREATE`.
- Untuk volume tinggi, arahkan gateway ke spool file dan jalankan
  `DLP_SPOOL_DIR` di disk lokal panel.
- Periksa tab **Playbook & Hub** setelah mengubah kredensial: status test
  `ok` berarti login berhasil, bukan jaminan izin folder.
- Semua aksi karantina/notifikasi tercatat di `dlp_actions` dan audit panel.
- Token ingest dicabut per sumber bila bocor; rate limit dan `last_used`
  membantu investigasi. Rotasi token masuk SOP bulanan.
- Statistik FP rate dan MTTC dihitung dari aksi DLP dan run SOAR; keduanya
  tampil di Ringkasan.
- Drill sintetis: `python3 tools/dlp_exfil_drill.py --base ... --token ...`
  (lihat `--help`). Briefing TNI ada di `docs/DLP-BRIEFING-TNI.md`.
