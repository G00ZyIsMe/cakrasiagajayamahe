# API kirim data endpoint ke Cakra Siaga (CAKRA-34)

Panduan ini untuk tim yang mengirim event DLP dari PC (agen Python ref-py, skrip
PowerShell, atau aplikasi lain) ke dashboard Cakra. Detail kanal email/web, gate,
dan mapping vendor ada di `DLP-INTEGRASI.md`.

## 1. Ringkas

```http
POST https://<server-cakra>/api/dlp/ingest
X-DLP-Token: cakra_dlp_...
X-Cakra-Host: LENOVO-PC            (opsional, nama PC)
Content-Type: application/json
```

Body: `{"channel": "endpoint", "events": [ {...}, {...} ]}`. Paling banyak 2.000
event per request (sisanya dihitung di `truncated` dan tidak disimpan).

Event yang lolos tampil di **DLP → Alur data**. Event berisiko tinggi juga menjadi
**alert** (DLP → Ringkasan, rule `DLP-ENDPOINT-001`).

## 2. Token: satu token per PC

1. Admin membuat token di **Pengaturan → Koneksi → Token kirim data** (atau `POST /api/dlp/tokens`
   dengan `{"channel":"endpoint","host":"LENOVO-PC"}`; banyak PC sekaligus lewat
   `POST /api/dlp/tokens/bulk`).
2. Token tampil **satu kali**. Simpan di PC itu saja (server hanya menyimpan hash).
3. Token terkunci ke satu PC. Event disimpan dengan nama PC milik token; request
   yang menyebut PC lain ditolak `403` (`token ini milik PC A, bukan B`).
4. PC hilang atau token bocor: cabut token itu (`DELETE /api/dlp/tokens/{id}`).
   PC lain tidak terpengaruh. Token yang dicabut langsung mendapat `401`.
5. Token berlaku 90 hari (bisa diatur saat membuat). Jangan pakai token login
   panel untuk pengiriman otomatis.

## 3. Field event

### 3.1 Dipakai server untuk menilai

| Field | Tipe | Batas | Catatan |
|---|---|---|---|
| `ts` | angka | epoch detik atau milidetik | Kosong/salah → waktu terima, dan disebut di `field_errors`. |
| `channel` | teks | `endpoint` | Harus sama dengan kanal token. |
| `host` | teks | 128 | Nama PC. Dengan token per PC, nama dari token yang dipakai. |
| `user` | teks | 256 | Akun Windows. |
| `policy` | teks | 128 | Nama aturan. **Wajib**, kecuali `action` = block/quarantine/encrypt/report. |
| `action` | teks | | `report`, `block`, `quarantine`, `encrypt`, `allow`. Mode audit → disimpan sebagai `report`. |
| `severity` | teks | | `low`, `medium`, `high`, `critical`. |
| `data_class` | teks | | Label data (`PII`, `Rahasia`, ...). Dicocokkan dengan daftar label sensitif. |
| `destination` | teks | 1024 | Drive/share/printer tujuan. |
| `destination_type` | teks | | `removable`, `network`, `cloud`, `print`, `clipboard`, `local`. |
| `path` | teks | 1024 | Path file. |
| `bytes` | angka | | Ukuran file. |
| `confidence` | angka | 0-1 (atau 0-100) | Di bawah 0,85 tanpa playbook → dibuang (`confidence_low`). |
| `validators` | daftar teks | 8 × 40 | Mis. `["nik","npwp"]`. |
| `match_count` | angka | | Jumlah temuan. |
| `evidence` | teks | 6 item, 400 | Hanya bentuk tersamar `jenis:abcd****wxyz` (mis. `nik:3273****0002`). Selain itu disimpan sebagai `redacted`. |
| `event_id` | teks | 64 hex | Kunci idempoten, lihat bagian 5. |
| `playbook_id`, `playbook_name`, `playbook_version`, `playbook_rule` | | | Hasil cocok Playbook. |

Event endpoint hanya disimpan bila merupakan pelanggaran: aksi block/quarantine/encrypt,
atau tujuan berisiko dengan `validators` atau `data_class` sensitif, atau cocok playbook.
Field lain yang tidak ada di tabel ini (mis. `agent`) **tidak disimpan**.

### 3.2 Penilaian dari agen (hanya ditampilkan)

Agen ref-py 2.4.0+ menghitung Skor Siaga sendiri. Server menyimpannya dan
menampilkannya sebagai **"Menurut agen"** di Alur data dan di alert. Server **tidak**
memakainya untuk skor risiko, untuk memutuskan event disimpan atau dibuang, untuk
alert, atau untuk membuka insiden. Skor server tetap yang berlaku.

| Field | Tipe | Batas | Disimpan sebagai |
|---|---|---|---|
| `risk_score` | angka | 0-100 | `agent_risk_score` |
| `risk_breakdown` | objek | ≤ 8 bagian; nama 1-16 huruf/angka/_ diawali huruf; nilai 0-100 | `agent_risk_breakdown` |
| `recommended_action` | teks | `block`, `minta_justifikasi`, `peringatkan`, `pantau`, `report`, `monitor`, `warn`, `justify`, `allow` | `agent_recommended_action` |
| `risk_reasons` | daftar teks | ≤ 8; tiap item 1-80 karakter `A-Z a-z 0-9 _ . , : = / + -` dan spasi | `agent_risk_reasons` |
| `incident` | boolean | | `agent_incident` |
| `incident_id` | teks | 1-64 karakter `A-Z a-z 0-9 . _ : -`, diawali huruf/angka | `agent_incident_id` |

Bagian `risk_breakdown` dari agen: `S` sensitivitas, `J` jalur tujuan, `P` profil
pengguna, `W` waktu.

Field yang salah dibuang sendiri-sendiri; event tetap disimpan dan balasan menyebut
field itu di `field_errors`.

**ID insiden agen.** Event dengan `incident_id` yang sama dikelompokkan: di Alur data
muncul tombol "N event" untuk melihat semuanya (`GET /api/dlp/flow?agent_incident=<id>`).
Bila salah satu event itu sudah dijadikan insiden oleh operator, event lain dalam
kelompok ikut menautkan ke insiden itu ("Lihat insiden"). Server tidak membuka
insiden sendiri dari ID agen. Pengelompokan berlaku per tenant.

## 4. Contoh (sampel tim, agen ref-py 2.4.0)

```json
{
  "channel": "endpoint",
  "source": "ref-py",
  "events": [{
    "ts": 1765682400,
    "channel": "endpoint",
    "host": "LENOVO-PC",
    "user": "lenovo",
    "policy": "endpoint-usb-write",
    "action": "report",
    "severity": "high",
    "data_class": "PII",
    "destination": "E:\\",
    "destination_type": "removable",
    "path": "E:\\Payroll_2026.csv",
    "bytes": 18432,
    "confidence": 0.97,
    "validators": ["nik"],
    "match_count": 1,
    "evidence": "nik:3273****0002",
    "agent": "ref-py/2.4.0",
    "risk_score": 64,
    "risk_breakdown": {"S": 80, "J": 80, "P": 0, "W": 80},
    "recommended_action": "minta_justifikasi",
    "risk_reasons": ["label=Rahasia", "channel=usb", "validators=nik", "outside_work_hours"],
    "incident": true,
    "incident_id": "INC-20261213-220000-a1b2c3d4"
  }]
}
```

Catatan: sampel asli tim memakai `"evidence": "NIK 3273********0002"`. Bentuk itu
disimpan sebagai `redacted`; pakai `jenis:abcd****wxyz` (tepat 4 bintang).

PowerShell:

```powershell
$body = Get-Content .\event.json -Raw
Invoke-RestMethod -Method Post -Uri "https://<server-cakra>/api/dlp/ingest" `
  -Headers @{ "X-DLP-Token" = $env:CAKRA_DLP_TOKEN; "X-Cakra-Host" = $env:COMPUTERNAME } `
  -ContentType "application/json" -Body $body
```

curl:

```bash
curl -sS -X POST "https://<server-cakra>/api/dlp/ingest" \
  -H "X-DLP-Token: $CAKRA_DLP_TOKEN" -H "X-Cakra-Host: LENOVO-PC" \
  -H 'Content-Type: application/json' --data @event.json
```

## 5. Balasan

`200` berarti request diterima; lihat angka di dalamnya untuk tiap event:

```json
{
  "ok": true,
  "channel": "endpoint",
  "received": 2,
  "accepted": 1,
  "skipped": 1,
  "duplicates": 0,
  "suppressed": 0,
  "truncated": 0,
  "batch_cap": 2000,
  "detections": [{"rule_id": "DLP-ENDPOINT-001", "severity": "high", "entity": "LENOVO-PC"}],
  "skipped_events": [
    {"index": 1, "reason": "endpoint_weak",
     "detail": "bukan pelanggaran: tujuan tidak berisiko, atau tanpa validators dan data_class tidak sensitif"}
  ],
  "field_errors": [
    {"index": 0, "field": "recommended_action",
     "error": "harus salah satu dari: block, minta_justifikasi, peringatkan, pantau, report, monitor, warn, justify, allow"}
  ]
}
```

| Kunci | Arti |
|---|---|
| `accepted` | Event baru yang disimpan. |
| `skipped` + `skipped_events` | Event yang dibuang. `index` = urutan di `events` (mulai 0). Paling banyak 50 entri ditampilkan. |
| `field_errors` | Field yang dibuang dari event yang **tetap disimpan**. Paling banyak 50 entri. |
| `duplicates` | Event yang sudah pernah diterima (lihat idempotensi). Aman, tidak perlu dikirim ulang. |
| `suppressed` | Dibuang oleh aturan suppression (false positive) di panel. |
| `truncated` | Event di atas 2.000 yang tidak dibaca. Kirim di request berikutnya. |

Kode `reason` di `skipped_events`:

| Kode | Arti |
|---|---|
| `not_object` | Event bukan objek JSON. |
| `channel_invalid` | Kanal tidak dikenal. |
| `no_policy` | `policy` kosong dan `action` bukan block/quarantine/encrypt/report. |
| `endpoint_weak` | Bukan pelanggaran: tujuan tidak berisiko, atau tanpa `validators` dan `data_class` tidak sensitif. |
| `confidence_low` | `confidence` di bawah 0,85 tanpa playbook. |
| `unreadable` | Event tidak bisa dibaca. |

Aktivitas biasa (bukan pelanggaran) dikirim ke `POST /api/dlp/activity/ingest`
(lihat `DLP-INTEGRASI.md` 4.6), bukan ke route ini.

## 6. Idempotensi dan kirim ulang

- Kirim `event_id` (64 karakter hex, mis. SHA-256 dari isi event + waktu) di tiap event.
  Event dengan `event_id` yang sama disimpan sekali per tenant selama 90 hari; kiriman
  ulang dihitung di `duplicates`.
- Tanpa `event_id`, server memakai sidik jari: PC, user, policy, tujuan, path,
  validators, playbook, dan blok waktu 6 jam dari `ts`. Event dengan sidik jari sama
  dalam blok 6 jam yang sama dihitung duplikat, jadi salinan berulang file yang sama
  ke tujuan yang sama hanya tercatat sekali. Kirim `event_id` bila tiap kejadian
  harus tercatat.
- Jika request gagal (`5xx`, timeout, `429`), kirim ulang batch yang sama. Event yang
  sudah tersimpan tidak tergandakan.

## 7. Kode error

| HTTP | Penyebab | Tindakan |
|---|---|---|
| `400` | `events` kosong dan `text` kosong; `channel` tidak valid | Isi `events`. |
| `401` | Token salah, dicabut, atau kedaluwarsa | Minta token baru. |
| `403` | Token milik PC lain; `channel` beda dengan token; token bersama lama ditolak | Pakai token PC itu. |
| `422` | Body bukan JSON yang benar, mis. `events` bukan daftar atau event bukan objek. `detail[].loc` menunjuk field-nya | Perbaiki bentuk body. |
| `429` | Batas per token terlampaui (default 600 request/menit, 20.000 event/menit) | Tunggu sesuai header `Retry-After`, lalu kirim ulang. |
| `5xx` | Gangguan server | Kirim ulang nanti; aman karena idempoten. |

Contoh `422`:

```json
{"detail":[{"type":"list_type","loc":["body","events"],"msg":"Input should be a valid list","input":"x"}]}
```

## 8. Batas

| Batas | Nilai |
|---|---|
| Event per request | 2.000 |
| Ukuran body (nginx) | 64 MB |
| Request per menit per token | 600 (bisa diubah admin) |
| Event per menit per token | 20.000 (bisa diubah admin) |
| Panjang teks | lihat tabel field; teks yang lebih panjang dipotong |
