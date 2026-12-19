# Integrasi DLP Cakra Siaga

Dokumen ini untuk engineer yang menghubungkan sumber DLP (email gateway, CASB,
proxy, M365, Google Workspace) ke Cakra Siaga. Fokusnya mekanisme yang benar:
field apa yang dibaca, kanal apa yang dipakai, token apa yang dikirim, dan
bagaimana kegagalan terlihat.

## 1. Posisi arsitektur

Cakra adalah **deteksi dan respons**, bukan inline DLP.

```
M365 / Google / CASB / proxy / email gateway
        │  alert, audit, atau log terklasifikasi
        ▼
POST /api/dlp/ingest   atau   spool /var/spool/cakra-dlp
        ▼
normalisasi → gate → dedup 6 jam → suppression
        ▼
SIEM (dlp_email / dlp_web) → rule DLP → SOAR → UI / UEBA
```

Yang tidak dilakukan Cakra:

- tidak memblokir SMTP/HTTP secara inline;
- tidak membaca mailbox penuh;
- tidak menjadi policy decision point di gateway.

Kalau organisasi butuh **prevent**, policy inline tetap di M365/Google/CASB/proxy.
Cakra menerima verdict `block`/`quarantine` dari sumber itu dan menjalankan
respons lanjutan (label, karantina IMAP, notifikasi, insiden).

## 2. Mode operasi

| Mode | Perilaku | Kapan dipakai |
|---|---|---|
| `detect` | Deteksi + SOAR best-effort. Langkah yang tidak punya hub ditandai `skipped`; run menjadi `partial`, bukan `done` palsu. | Pilot, tuning, belum ada konektor karantina. |
| `prevent` | Langkah karantina **wajib** berhasil. Bila hub IMAP belum ada, langkah gagal dan run `partial`. | Operasi dengan konektor karantina siap. |

Ubah lewat UI DLP atau:

```bash
curl --noproxy '*' -sS -X PUT "$BASE/api/dlp/mode" \
  -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
  -d '{"mode":"prevent"}'
```

Mode `prevent` **tidak** membuat Cakra memblokir traffic. Ia hanya membuat
kegagalan respons terlihat, tidak diam-diam dianggap sukses.

## 3. Token ingest khusus

Jangan memakai token panel untuk sumber otomatis. Buat token per sumber:

```bash
curl --noproxy '*' -sS -X POST "$BASE/api/dlp/tokens" \
  -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
  -d '{"channel":"endpoint","host":"PC-LANTAI3-01","note":"agen DLP"}'
```

**Satu token endpoint = satu PC (CAKRA-53).** `host` adalah nama PC
(`$env:COMPUTERNAME`). Bila kosong, token dikunci ke PC pertama yang
memakainya (nama dari header `X-Cakra-Host`, `host` event, atau
`decision_stats.host`). Setelah terkunci:

- event dan `decision_stats` disimpan dengan nama PC milik token, bukan nama
  di payload;
- permintaan yang menyebut PC lain ditolak utuh dengan HTTP 403
  (`token ini milik PC A, bukan B`), dihitung di kolom "Ditolak" tabel token
  dan dicatat di audit (`DLP_TOKEN_HOST_MISMATCH`, paling sering sekali per
  5 menit per token dan PC);
- `GET /api/dlp/agent/config` dengan `X-Cakra-Host` lain juga 403.
  Perbandingan nama tidak peka huruf besar dan hanya memakai label pertama
  (`PC-01` = `pc-01.kantor.local`).

Banyak PC sekaligus:

```bash
curl --noproxy '*' -sS -X POST "$BASE/api/dlp/tokens/bulk" \
  -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
  -d '{"hosts":"PC-01\nPC-02\nPC-03","note":"lantai 3"}'
```

`hosts` berisi satu nama per baris atau CSV dengan nama PC di kolom pertama
(baris judul `pc`/`host`/`nama` dilewati), maksimal 200. Respons berisi
`tokens: [{host, token, ...}]` satu kali.

**Token bersama (lama).** Token endpoint yang dibuat sebelum CAKRA-53
ditandai `shared=1` ("Bersama (lama)"). Token ini tetap berlaku seperti
dulu (nama PC dari payload) supaya PC yang sudah terpasang tidak putus,
tetapi tabel token menampilkan peringatan dan daftar PC yang memakainya.
Ganti dengan token per PC (tombol **Ganti dengan token per PC** mengisi
form banyak PC dengan daftar itu), pasang ulang agen, lalu cabut token lama.
Setelah semua PC pindah, aktifkan **Tolak token bersama (lama)**
(`PUT /api/dlp/tokens/shared-policy {"refuse_shared": true}`, admin):
token bersama lalu ditolak 403.

**Satu token web = satu departemen (CAKRA-54).** Token `web` (ekstensi
browser) wajib punya departemen, yaitu salah satu unit tenant
(Akses Server → Unit & Jabatan; daftar: `GET /api/dlp/departments`):

```bash
curl --noproxy '*' -sS -X POST "$BASE/api/dlp/tokens" \
  -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
  -d '{"channel":"web","unit_id":3,"name":"ekstensi-keuangan"}'
```

Tanpa `unit_id` atau dengan unit tenant lain → HTTP 400. Setiap event yang
masuk dengan token itu disimpan dengan `department` (nama unit) dan
`department_code` di `signals`, diambil dari token, bukan dari payload. Unit
yang diganti nama ikut tampil dengan nama baru; unit yang masih dipakai token
tidak bisa dihapus. Halaman DLP → Alur data menampilkan departemen di tiap
event dan bisa disaring (`GET /api/dlp/flow?department=<kode>`).
`GET /api/dlp/browser/config` ikut mengembalikan `department`.

Token web yang dibuat sebelum CAKRA-54 tetap berlaku, tanpa departemen
(`binding: "nodept"`, "Tanpa departemen (lama)"). Ganti dengan token per
departemen, pasang di kebijakan browser, lalu cabut token lama.

**Mencabut token** (mis. PC hilang): `DELETE /api/dlp/tokens/{id}?reason=PC%20hilang`.
Token langsung ditolak (401). Audit `DLP_TOKEN_DEL` mencatat saluran, PC atau
departemen, dan alasan. Untuk token web: buat token baru untuk departemen itu
dan pasang ulang di PC lain di departemen tersebut.

Token baru hanya untuk saluran `endpoint` (agen DLP) dan `web` (ekstensi
browser); saluran lain ditolak dengan HTTP 400. Token `email` lama tetap
berlaku sampai dicabut atau kedaluwarsa.

Respons memuat `token` **satu kali**. Yang disimpan server hanya SHA-256.
Token bisa dicabut lewat `DELETE /api/dlp/tokens/{id}` (opsional `?reason=`).

Kirim ke endpoint ingest:

```http
POST /api/dlp/ingest
X-DLP-Token: cakra_dlp_...
Content-Type: application/json
```

Token panel Bearer tetap diterima untuk uji manual dari UI. Token sumber
memiliki rate limit per token:

| Batas | Default | Setting |
|---|---|---|
| Request per menit | 600 | `ingest_rpm` |
| Event per menit | 20.000 | `ingest_events_pm` |

Melebihi batas → HTTP `429` dengan header `Retry-After`.

## 4. Kontrak ingest

### 4.1 Body

```json
{
  "channel": "email",
  "events": [
    {
      "user": "budi@corp.id",
      "sender": "budi@corp.id",
      "recipient": "pihak.luar@gmail.com",
      "policy": "PII-External",
      "action": "block",
      "severity": "high",
      "data_class": "PII",
      "message_id": "<abc@corp.id>",
      "subject": "Laporan nasabah",
      "bytes": 48213,
      "external": true,
      "ts": 1765000000
    }
  ]
}
```

`channel` yang valid: `email`, `web`. `format` masih diterima di body untuk
kompatibilitas tetapi **diabaikan**; parser memilih JSON/CEF/key=value dari isi
baris. Gunakan `channel`, bukan `source`, untuk menentukan kanal.

Alternatif teks satu event per baris:

```json
{"channel":"email","text":"{\"sender\":\"a@corp.id\",\"recipient\":\"b@gmail.com\",\"policy\":\"PII\",\"action\":\"block\",\"severity\":\"high\"}"}
```

### 4.2 Field yang dibaca

| Field internal | Alias yang diterima | Catatan |
|---|---|---|
| `sender` | `from`, `sender_address`, `userPrincipalName`, `user`, `actor`, `suser` | Untuk email, ini identitas utama. |
| `recipient` | `recipients`, `to`, `destination`, `duser` | Array dipotong 10 alamat. |
| `policy` | `policy_name`, `policyName`, `rule`, `rule_name`, `ruleName`, `category` | Wajib ada, atau aksi harus block/quarantine/report. |
| `action` | `verdict`, `decision`, `disposition` | Alias dinormalisasi (`blocked`→`block`, `quarantined`→`quarantine`, dll.). |
| `severity` | `priority`, `level`, `risk` | Numerik 0–10 dipetakan ke low/medium/high/critical. |
| `data_class` | `dataClass`, `classification`, `label`, `sensitivity`, `sensitivity_label`, `cs1` | Dicocokkan dengan daftar label sensitif. |
| `message_id` | `messageId`, `internetMessageId`, `msg_id`, `mail_id` | Untuk dedup dan karantina. |
| `url` | `request`, `destination_url`, `dest_url`, `web_url`, `requestURL` | Untuk kanal web. |
| `host` | `device`, `client_host`, `dhost` | Konteks endpoint. |
| `src_ip` | `src`, `source_ip`, `client_ip`, `sourceAddress` | Konteks jaringan. |
| `bytes` | `size`, `bytes_out`, `total_bytes`, `out` | Untuk rule volume. |
| `external` | `is_external`, `outside` | Boolean; kalau kosong dihitung dari domain. |
| `ts` | `time`, `timestamp`, `@timestamp` | Epoch detik/milidetik. |

Field yang tidak dikenal tidak disimpan. Jangan berharap Cakra menebak nama
field vendor yang tidak ada di tabel ini. Untuk pengirim endpoint (agen, skrip,
aplikasi tim) lihat `INGEST-API.md`: daftar field endpoint, penilaian agen
(`risk_score`, `risk_breakdown`, `recommended_action`, `incident_id`; hanya
ditampilkan), idempotensi, dan arti `skipped_events` / `field_errors` di balasan.

### 4.3 Arah, asal, dan tujuan data

Semua field di bagian ini opsional. Event tanpa field ini (misalnya dari agen
1.0.8) tetap diterima; yang tidak diketahui tampil sebagai "Tidak diketahui".

| Field | Maks. | Isi |
|---|---|---|
| `direction` | – | `in`, `out`, `internal`, `unknown`. Alias: `inbound`/`incoming`/`ingress`, `outbound`/`outgoing`/`egress`, `intraorg`. Nilai lain diabaikan. |
| `origin_type` | – | `local`, `network`, `removable`, `cloud`, `web`, `email`, `clipboard`, `app`. Nilai lain diabaikan. |
| `origin_path` | 1024 | Path lengkap file asal, termasuk nama file. |
| `origin_app` | 128 | Aplikasi asal, misalnya `EXCEL.EXE`. |
| `origin_url` | 1024 | Alamat unduhan asal. Buang query string yang berisi token sebelum dikirim. |
| `dest_device_serial` | 128 | Nomor seri USB. |
| `dest_device_name` | 128 | Nama USB. |
| `dest_share` | 256 | Server dan share, misalnya `\\nas\umum`. |
| `dest_provider` | 64 | Penyedia cloud, misalnya `OneDrive`. |
| `dest_account` | 256 | Akun cloud tujuan. |
| `referrer_url` | 1024 | Halaman tempat unduhan dimulai (ekstensi browser). |
| `sha256` | 64 hex | SHA-256 isi file (alias `file_sha256`). Nilai yang bukan 64 hex diabaikan. |
| `activity` | – | Kanal web: `upload` atau `download` (alias `operation`). Dipakai untuk arah, tidak disimpan. |
| `cc`, `bcc` | – | Kanal email: dipakai untuk arah, tidak disimpan. |

Teks yang terlalu panjang dipotong dan karakter kontrol dihapus. Objek, array,
dan boolean pada field teks diabaikan.

**Arah bila `direction` tidak dikirim:**

| Kanal | Aturan |
|---|---|
| endpoint | `removable`, `cloud`, `network`, `print` = keluar. `clipboard`, `local` = internal. Tujuan lain = tidak diketahui. |
| email | Pengirim dan semua penerima dibandingkan dengan `internal_domains` (harus sama persis, subdomain ditulis sendiri). Pengirim internal dengan satu saja penerima luar = keluar. Pengirim luar ke penerima internal = masuk. Semua internal = internal. Selain itu tidak diketahui. |
| web | Situs di `internal_domains` = internal. `activity` upload atau method POST/PUT/PATCH = keluar. `activity` download = masuk. Tanpa petunjuk = tidak diketahui. |

Isi `internal_domains` di halaman DLP, tab Ringkasan, kartu **Domain Internal**
(admin), atau lewat `PUT /api/dlp/settings`. Perubahan berlaku untuk event baru.

**Kemungkinan asal.** Bila event endpoint tidak menyebut asal tetapi membawa
`sha256`, server mencari file dengan hash yang sama, yang lebih dulu terlihat di
host dan tenant yang sama. Hasilnya selalu ditandai perkiraan
(`origin_derived: true`) dan tidak memengaruhi skor risiko. Agen 1.0.8 tidak
mengirim `sha256`, jadi fitur ini baru berfungsi setelah agen mengirimnya.

Agen Python 2.4.0 mengirim sendiri `sha256`, `direction`, `origin_type`/`origin_path`
(dari indeks hash lokal), `origin_url` (Zone.Identifier unduhan), `origin_app`
(clipboard), detail USB, share, dan cloud. Lihat `agent/python/README.md`.

**Skor risiko.** Koreksi kecil; ambang deteksi tidak berubah:

| Kondisi | Skor |
|---|---|
| email/web internal | −10 |
| email/web masuk atau internal | tambahan +10 untuk tujuan eksternal tidak dipakai |
| email/web keluar ke mailbox pribadi atau file sharing publik | +5 |
| dari folder jaringan (`origin_type: network`) ke USB atau cloud | +5 |

Email atau web dengan arah keluar dianggap `external` bila sumber tidak mengirim
`external`.

Contoh, file dari folder jaringan disalin ke USB:

```json
{"channel":"endpoint","events":[{
  "ts":1765000000,"host":"PC-KEU-01","user":"budi",
  "policy":"ENDPOINT-USB-EXFIL","action":"report","severity":"high","data_class":"PII",
  "destination_type":"removable","destination":"E:","path":"E:\\data\\gaji.xlsx",
  "confidence":0.98,"validators":["nik"],"match_count":3,
  "direction":"out",
  "origin_type":"network","origin_path":"\\\\nas\\keuangan\\gaji.xlsx","origin_app":"explorer.exe",
  "dest_device_name":"Kingston DT","dest_device_serial":"SN-0012",
  "sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}]}
```

Contoh, upload ke cloud dan unduhan:

```json
{"channel":"web","events":[
  {"user":"budi","host":"PC-KEU-01","url":"https://www.dropbox.com/upload","activity":"upload",
   "dest_provider":"Dropbox","dest_account":"budi@gmail.com","policy":"Cloud","action":"block","severity":"high"},
  {"user":"ani","host":"PC-HRD-02","url":"https://files.example.net/a.zip","activity":"download",
   "policy":"Unduhan","action":"report","severity":"low"}]}
```

**Membaca hasil** (semua role staf, hanya tenant sendiri):

- `GET /api/dlp/flow`: event terbaru dan ringkasan. Filter: `days` (1–90, default
  7), `direction`, `origin_type`, `dest_type` (isi `unknown` untuk yang tidak
  diketahui), `origin`, `dest`, `person` (cocok sebagian), `limit` (maks. 500).
- `GET /api/dlp/flow/{event_id}/timeline`: riwayat satu file. `basis: "sha256"`
  berarti isi sama persis; `basis: "name"` berarti hanya nama file dan host yang
  sama.

### 4.4 Gate anti-false-positive

Event hanya masuk pipeline bila:

1. punya `policy`, **atau**
2. `action` = `block` / `quarantine` / `report`.

Event `allow` tanpa policy dibuang. Ini sengaja: log DLP gateway sering berisi
ribuan event normal.

Setelah itu:

- fingerprint dedup 6 jam: tenant + kanal + sender + policy + message_id/url/subject + bucket waktu;
- suppression dicek sebelum SIEM;
- rule email butuh risk ≥75 dan/atau severity high;
- rule web butuh risk ≥70 atau data sensitif;
- rule volume butuh ≥3 hit dalam 10 menit dengan ≥2 policy atau data sensitif;
- DSPM butuh risk ≥90.

Threshold dapat diubah lewat `PUT /api/dlp/tuning` (lihat `GET /api/dlp/mode`).

### 4.5 Ekstensi browser (kanal web)

Ekstensi Chrome/Edge di `agent/browser-extension` mengirim ke `POST /api/dlp/ingest`
dengan token kanal **web**, satu token per departemen (bagian 3). Pemasangan dan izin:
`agent/browser-extension/README.md`.

| Policy | Kapan | Tingkat |
|---|---|---|
| `BROWSER-UPLOAD` | file diberikan ke situs (pemilih file, drag and drop, tempel) | `low`; `medium` bila nama file memuat kata kunci (gaji, payroll, nasabah, ...) |
| `BROWSER-UPLOAD-SENSITIVE` | isi file memuat NIK, kartu, NPWP, password, AWS key, private key | `high` |
| `BROWSER-DOWNLOAD` | unduhan selesai | `low`; `medium` bila nama file memuat kata kunci |
| `BROWSER-TEXT-SENSITIVE` | teks sensitif ditempel atau dikirim lewat form/chat | `high` |

Semua event `action: report`. Field yang dikirim: `ts`, `host` (nama PC dari policy),
`user`, `url` (tanpa query dan fragment), `activity` (`upload`, `download`, `send`),
`path` (nama file; untuk unduhan path lengkap di PC), `bytes`, `sha256` (upload saja),
`origin_type` (`local`, `web`, `clipboard`, `app`), `origin_path`, `origin_url`,
`origin_app` (mis. `Edge 131`), `referrer_url`, `dest_provider` (mis. `Google Drive`,
`Gmail`), `subject`, `vendor` (`cakra-browser/<versi>`). Bila ada temuan: `validators`,
`match_count`, `data_class` (`PII`, `PCI`, `CREDENTIAL`) dan `evidence` berisi contoh
tersamar saja (`nik x2: 3201**********01`). Nilai mentah tidak pernah dikirim.

Untuk kanal web server menyimpan `validators`, `match_count`, `evidence`, `activity`,
dan `path` di detail event (`GET /api/dlp/flow`, `details`). Filter duplikat 6 jam
memakai `activity`, nama file, hash, dan bukti bila ada, jadi dua file ke halaman yang
sama tetap dua event; sumber web lain tidak berubah.

Cek token tanpa membuat event: `GET /api/dlp/browser/config` dengan `X-DLP-Token`
(token kanal lain → 403). Jawaban: `channel`, `tenant`, `department`, `mode`,
`report_only`, `internal_domains_set`.

Mailbox dan aplikasi pribadi yang dinilai +5 ditambah host web-nya: `mail.google.com`,
`onedrive.live.com`, `outlook.live.com`, `web.whatsapp.com`, `web.telegram.org`.

### 4.6 Aktivitas endpoint (CAKRA-64)

Bukan temuan DLP: catatan aktivitas PC dari kolektor visibility agent 2.7 (proses,
file, clipboard, USB, aktif/diam pengguna). Halaman: Pemantauan > Aktivitas Endpoint.

Agent Python 2.8.0 mengirimnya dari `visibility_agent.py` (`activity_shipper.py`): kursor
per baris di `visibility.db`, maks 500 event / 1,8 MB, 20 request dan 5000 event per
menit, backoff saat panel mati atau 429/5xx. `visibility.ship_to_server: false` mematikannya.

`POST /api/dlp/activity/ingest`, header `X-DLP-Token` (token **endpoint**, satu per PC;
token kanal lain → 403, sesi panel tidak diterima) dan `X-Cakra-Host`. Body:

```json
{"events": [{"event_id": "bdac7feae2fe434481ea63a08ce37e7f", "ts": 1797119796.83,
             "event_type": "process.start", "host": "PC-KEU-01", "user": "KEU\\ani",
             "session_id": "1", "pid": 4242, "ppid": 4, "process_name": "EXCEL.EXE",
             "process_path": "C:\\...\\EXCEL.EXE", "path": "C:\\...\\EXCEL.EXE",
             "old_path": null, "destination": null, "size": 0, "sha256": null,
             "source": "process", "severity": "info", "sensitive": 0, "detail": "",
             "raw": {"create_time": 1797119790.1, "publisher": "Microsoft"}}]}
```

- Wajib: `event_id` (8-64 karakter `A-Za-z0-9_.:-`), `ts` (epoch detik, paling jauh
  1 hari ke depan), `event_type` (`kelompok.aksi`, huruf kecil). Lainnya opsional.
- Maksimal 500 event dan 2 MB per kiriman; rate per token 30 request dan 6000 event per
  menit (`ACTIVITY_INGEST_RPM`, `ACTIVITY_INGEST_EVENTS_PM`), lewat batas → 429 dengan
  `Retry-After`.
- PC: token per PC menentukan PC; nama PC lain di header atau event → 403 untuk seluruh
  kiriman.
- Jawaban 200: `{"ok", "received", "accepted", "duplicates", "rejected": [{"index",
  "event_id", "error"}], "host"}`. Event yang diterima, duplikat (`event_id` sama), dan
  ditolak semuanya dihapus dari antrean agent; yang ditolak tidak akan lolos bila dikirim
  ulang. 400/401/403/413 untuk seluruh kiriman: jangan diulang tanpa perbaikan; 429 dan
  5xx: ulang dengan backoff.
- Server menyamarkan alamat email dan deret 8+ angka (NIK, telepon, rekening) di semua
  teks, `raw` disimpan hanya untuk kunci yang dikenal, dan event `clipboard.*` tidak
  pernah menyimpan teks.
- Retensi per tenant, bawaan 90 hari (7-730), diatur di halaman Aktivitas Endpoint
  (admin). Ekspor CSV tercatat di audit (`ENDPOINT_ACTIVITY_EXPORT`).

## 5. Mapping vendor

### 5.1 Microsoft 365 / Purview

Sumber terbaik: **alert** dari Graph `security/alerts_v2`, bukan message trace
mentah. Alert sudah punya policy, severity, dan entity.

| Field Cakra | Graph alert |
|---|---|
| `policy` | `title` atau `detectionSource` + `title` |
| `action` | `status` / `recommendedActions`; untuk DLP biasanya `block` atau `report` |
| `severity` | `severity` (`low`/`medium`/`high`) |
| `sender` | `actor` / `userStates[].userPrincipalName` |
| `recipient` | `evidence[].recipient` bila ada |
| `message_id` | `evidence[].messageId` / `internetMessageId` |
| `data_class` | `evidence[].sensitivityLabel` / `classification` |
| `ts` | `createdDateTime` |

Contoh normalisasi di poller:

```python
event = {
    "sender": alert["actor"],
    "recipient": (alert.get("evidence") or [{}])[0].get("recipient", ""),
    "policy": alert["title"],
    "action": "block" if "block" in alert.get("recommendedActions", []) else "report",
    "severity": alert["severity"],
    "data_class": (alert.get("evidence") or [{}])[0].get("sensitivityLabel", ""),
    "message_id": (alert.get("evidence") or [{}])[0].get("messageId", ""),
    "external": True,
    "ts": alert["createdDateTime"],
}
```

### 5.2 Google Workspace / Gmail

Sumber: Alert Center API `alerts.list`, atau ekspor BigQuery audit log.

| Field Cakra | Google alert |
|---|---|
| `policy` | `type` + `data.ruleName` |
| `action` | `data.action` (`BLOCK`, `QUARANTINE`, `WARN`) |
| `severity` | `metadata.severity` |
| `sender` | `data.actorEmail` |
| `recipient` | `data.recipients` |
| `message_id` | `data.messageId` |
| `data_class` | `data.sensitiveType` / `data.detectorName` |
| `ts` | `createTime` |

`action` Google harus dipetakan: `BLOCK` → `block`, `QUARANTINE` → `quarantine`,
`WARN`/`AUDIT` → `report`.

### 5.3 Zscaler / Netskope / CASB

Umumnya mengirim CEF atau JSON webhook. Untuk CEF:

```
CEF:0|Vendor|Product|1.0|PII-External|PII to personal cloud|8|
suser=budi@corp.id duser=dropbox.com act=block cs1=PII externalId=abc-123
```

Yang perlu dipastikan:

- `act` berisi `block`/`quarantine`/`report`;
- `cs1` berisi label klasifikasi;
- `externalId` stabil untuk dedup;
- `request` berisi URL penuh.

Kalau CASB mengirim JSON, kirim langsung sebagai `events` dan map field ke nama
Cakra di atas. Jangan mengirim satu file campuran email+web ke satu request;
pecah per kanal.

### 5.4 Proofpoint / email gateway

| Field Cakra | Proofpoint |
|---|---|
| `sender` | `sender` / `from` |
| `recipient` | `recipient` |
| `policy` | `policy` / `rule` |
| `action` | `action` (`block`, `quarantine`, `allow`) |
| `severity` | `severity` |
| `message_id` | `message_id` |
| `subject` | `subject` |

Proofpoint sering mengirim `action=allow` untuk mail normal. Event itu dibuang
oleh gate kecuali punya policy. Kirim hanya event yang sudah terklasifikasi.

## 6. Tenancy

Header opsional:

```http
X-Tenant: pt-nusantara
```

Token ingest terikat ke tenant saat dibuat. Token panel memakai tenant dari
header. Semua suppression, label, aksi, DSPM, dan state difilter per tenant.
Tanpa header, tenant = `default`.

Jangan menaruh tenant hanya di body event; gunakan header atau token.

## 7. Spool file

Alternatif push adalah drop file:

```
/var/spool/cakra-dlp/email/*.log
/var/spool/cakra-dlp/web/*.log
```

- Nama folder menentukan kanal (`web`, `proxy`, `casb` → web; lainnya email).
- Satu file hanya boleh berisi satu kanal.
- File dibaca inkremental dengan offset; rotasi dideteksi dari inode.
- Poll berjalan tiap 30 detik.

Untuk integrasi produksi, push token lebih mudah diaudit daripada spool file.

## 8. Uji cepat

```bash
BASE='http://127.0.0.1:8000'
TOK='...'   # token panel

# buat token sumber
curl --noproxy '*' -sS -X POST "$BASE/api/dlp/tokens" \
  -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
  -d '{"channel":"endpoint","name":"uji"}'

# kirim satu event
curl --noproxy '*' -sS -X POST "$BASE/api/dlp/ingest" \
  -H "X-DLP-Token: cakra_dlp_..." -H 'Content-Type: application/json' \
  -d '{"events":[{"user":"budi","host":"WS-BUDI-01","policy":"PII","action":"block","severity":"high","data_class":"PII","destination_type":"removable","destination":"E:\\","path":"E:\\nasabah.xlsx","evidence":"NIK ****0101 x3"}]}'
```

Respons sukses memuat `accepted`, `detections`, `duplicates`, `suppressed`.

Cek hasil:

```bash
curl --noproxy '*' -sS "$BASE/api/dlp/state" -H "Authorization: Bearer $TOK"
```

## 9. Kegagalan yang harus terlihat

| Gejala | Penyebab | Tindakan |
|---|---|---|
| `401` di ingest | token salah/dicabut, atau Bearer tidak dikirim | buat token baru, cek header |
| `429` | rate limit token | backoff sesuai `Retry-After`, batch lebih besar |
| `accepted=0` | gate membuang semua event | baca `skipped_events[].reason` di balasan (CAKRA-34); pastikan `policy` atau action block/quarantine/report |
| arah "Tidak diketahui" pada email | domain pengirim dan penerima tidak ada di `internal_domains` | isi kartu Domain Internal di halaman DLP |
| `external=false` padahal tujuan luar | `internal_domains` belum diisi | isi domain internal di setting |
| deteksi tidak muncul | risk di bawah threshold | cek `GET /api/dlp/mode`, tuning |
| run `partial` | ada langkah `skipped`/error | cek hub IMAP/SMTP dan mode |
| email tidak terkarantina | hub IMAP belum ada / IMAP gagal | siapkan hub, uji `POST /api/soar/hubs/{id}/test` |

## 10. Batas yang perlu disepakati dengan pemilik gateway

- Siapa yang memiliki policy inline (M365/Google/CASB), bukan Cakra.
- Apakah `block` di gateway berarti email tidak pernah sampai; Cakra hanya
  menerima log setelah keputusan itu.
- Apakah karantina Cakra boleh memindahkan pesan yang sudah diterima pengguna.
- Retensi log dan data sensitif: Cakra menyimpan preview teredaksi, bukan nilai
  penuh, tetapi tetap perlu persetujuan data owner.

## 11. Konektor native dan webhook CASB

Selain ingest push, Cakra dapat menarik alert sendiri:

| Konektor | Sumber | Config minimum | Catatan |
|---|---|---|---|
| `m365` | Graph `security/alerts_v2` | `tenant_id`, `client_id`, `client_secret` | Cursor `createdDateTime`; butuh izin SecurityAlert.Read.All |
| `google` | Alert Center `v1beta1/alerts` | `credentials_json` atau service account | Cursor `createTime`; butuh alertcenter scope |
| `casb_webhook` | Push dari CASB/proxy | `secret`, `channel` | HMAC `sha256=` atas body mentah, maks. 1 MB |

Endpoint: `GET/POST /api/dlp/connectors`, `DELETE /{id}`,
`POST /{id}/test`, `POST /{id}/poll`, `POST /{id}/webhook`.
Secret dimask di daftar. Poller berjalan tiap 300 detik untuk konektor
`enabled`; webhook tidak memakai auth panel, hanya HMAC.

Header webhook:

| Header | Isi |
|---|---|
| `X-Cakra-Signature` | `sha256=` + HMAC-SHA256 hex dengan `secret` |
| `X-Cakra-Timestamp` | Detik Unix, opsional. Bila dikirim, HMAC dihitung atas `<timestamp>.` + body mentah dan selisih jam maksimal 5 menit |

```
TS=$(date +%s)
SIG=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$SECRET" -r | cut -d' ' -f1)
curl -X POST "$URL/api/dlp/connectors/3/webhook" \
  -H "X-Cakra-Timestamp: $TS" -H "X-Cakra-Signature: sha256=$SIG" --data-binary "$BODY"
```

Pengirim lama tanpa timestamp tetap diterima. Permintaan yang sama persis dalam
6 jam dibalas 200 dengan `"replay": true` tanpa diproses lagi. Setelah pengirim
memakai timestamp, set `"require_timestamp": true` di config konektor supaya
permintaan tanpa timestamp ditolak. Semua penolakan dibalas 401 yang sama.

Kegagalan yang harus terlihat: secret salah (401/403), scope kurang (403),
cursor tidak maju (0 event berulang), dan HMAC salah (401). Jangan menelan
error menjadi "0 event" tanpa status.

## 12. DSPM: lokal, GitHub, dan jadwal

Repo lokal:

```json
{"name":"backend","kind":"local","path":"/srv/app","scan_interval":3600}
```

Repo GitHub:

```json
{"name":"repo-prod","kind":"github","path":"github://org/repo",
 "config":{"owner":"org","repo":"repo","branch":"main","token":"ghp_..."},
 "scan_interval":21600}
```

- `scan_interval=0` berarti manual.
- GitHub memakai tree API rekursif + blob API; batas 8000 file dan 1.5 MB/file.
- DOCX dibaca dari `word/document.xml`; PDF diekstrak best-effort dari stream
  teks. PDF hasil scan/gambar tidak akan terbaca tanpa OCR.
- Temuan critical/high confidence ≥0.9 dikirim ke SIEM sebagai `DSPM-*`.
- `GET /api/dspm/state` mengembalikan `schedule` untuk repo berjadwal.
- `PUT /api/dspm/repos/{id}/schedule` mengubah interval.

Batas: GitHub token adalah kredensial baca repo; simpan di secret manager,
batasi scope ke repo yang dipindai, dan rotasi. PDF extraction bukan pengganti
OCR untuk dokumen hasil scan.

## 13. Respons dan metrik operasi

- Mode `detect`: langkah tanpa konektor menjadi `skipped`; run `partial`.
- Mode `prevent`: karantina wajib berhasil; kegagalan membuat run `partial`
  dan langkah error, bukan sukses palsu.
- Provider write-back: IMAP → Graph → Gmail sesuai hub aktif. Label provider
  dipanggil bila hub mendukung.
- FP rate = false positive / total deteksi DLP.
- MTTC = rata-rata waktu dari deteksi ke aksi containment pertama.
- Keduanya tersedia di `GET /api/dlp/state` (`stats.fp_rate`,
  `stats.mttc_minutes`) dan kartu Ringkasan.

## 14. Checklist uji integrasi

1. Kirim 1 event `allow` tanpa policy → harus `accepted=0`.
2. Kirim 1 event policy `block` + PII eksternal → harus ada deteksi.
3. Kirim event yang sama dua kali → `duplicates=1`, bukan dua deteksi.
4. Buat suppression user → event berikutnya `suppressed=1`.
5. Buat token kanal email, kirim via `X-DLP-Token` → `accepted=1`.
6. Lewati rate limit → HTTP 429 dengan `Retry-After`.
7. Test konektor CASB dengan HMAC benar/salah → 200/401.
8. Scan repo berisi AWS key palsu → temuan `DSPM-SECRET-001`.
9. Scan DOCX/PDF berisi key → temuan muncul.
10. Set `scan_interval` kecil → scan berikutnya berjalan otomatis.
