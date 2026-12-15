# REVISI.md — Cakra Siaga DLP 2.5: Satu Rilis Besar

Status: **2.5.0 terkirim** (14 Desember 2026) — 116 test OK, 1 skipped;
zip `CakraDlpAgent-2.5.0-windows.zip` (SHA-256 ada di sidecar
`.sha256` di sebelah zip — hash bergeser karena file ini ikut terpaket).
Base: Cakra Siaga DLP Agent `2.4.1` (`ref-py`)
Zip dasar: `CakraDlpAgent-2.4.1-windows.zip`
SHA-256 dasar: `c04ec00ba3f8167839c6a993a3fd885d46512b8919a0c4728971de5fe534166f`
Dokumen pendamping: `FORCEPOINT-GAP.md`, `FORCEPOINT-INTEL.md`, `FLOW.md`

**Keputusan dokumen ini:** tidak ada rangkaian rilis fitur `2.4.2 → 2.5 → 2.6`.
Semua revisi, ide, desain, dan acceptance criteria ditumpahkan di sini. Rilis
fitur berikutnya adalah **satu paket `2.5.0`**, dengan feature flag dan gate
internal. `2.5.x` hanya untuk bugfix/security, bukan fitur baru. Kalau native
control belum lolos gate, fitur itu tetap `not_supported` di 2.5.0; tidak
dibuat rilis fitur baru bernama 2.6.

## Status implementasi 2.5.0 (per rilis ini)

| Workstream | Status |
|---|---|
| A. Trust & correctness | **Terkirim & wired** — A1–A12; `run_endpoint` jujur, chain atomik, event v2 |
| B. Channel guards | **B1 browser + B2 Outlook terkirim & diinstal installer** (native host manifest + per-user task); B3–B7 user-mode audit sebagian, native block menunggu D |
| C. Policy & ops | **C1 PolicyEngine WIRED ke `run_endpoint`** (signed, priority, exception, cumulative); C2 event v2; C4 heartbeat terkirim ke `panel_api.py`; C3 panel minimal ada |
| D. Native control | **D1 USB per-device terkirim** (enumerasi WMI/SetupAPI + read-only/offline via IOCTL, feature-flag `native_usb`); D2 print pre-spool = spool-entry cancel + spec driver; D3 fs minifilter = spec + reactive watchdog; D5 screen = audit + own-window exclusion. Block pre-op sejati menunggu driver signed |
| E. Discovery & content | **E1 discovery wired (`--discover`) + E2 fingerprint/EDM terkirim**; E3 DB fingerprint sebagian, E4 ML off |
| F. Platform & release | Version 2.5.0, schema 2, integrity 23 file, installer memasang browser/outlook/native modules, zip rebuild |

## Skor kalibrasi ulang vs Forcepoint (setelah wiring + native D1)

Bobot enforcement-first (channel 30%, timing 30%, granularitas 20%, content 10%, ops 10%):

| Dimensi | 2.4.1 | 2.5.0 | Forcepoint |
|---|---:|---:|---:|
| Cakupan channel | 4.0 | 6.5 | 9.0 |
| Timing/pencegahan | 3.5 | 5.5 | 9.0 |
| Granularitas policy | 4.0 | 7.5 | 8.5 |
| Content/classification | 7.0 | 8.5 | 9.0 |
| Audit/operasi | 7.0 | 8.0 | 8.5 |
| **Total** | **4.5** | **~6.9** | **8.9** |

Visibility + content context saja: **Cakra ~8.5/10 vs Forcepoint 8.5/10** —
setara. Enforcement: 6.9 vs 8.9 — mendekati, belum melampaui. Yang menahan:
block pre-operation sejati (minifilter/print filter) belum ada — spesifikasinya
ada di `native/fs_guard.py` dan `native/print_guard.py`, menunggu driver signed.

Dokumen ini bukan klaim marketing. Fokusnya: membuat perilaku agent jujur,
menutup channel yang paling terasa, menaikkan granularitas policy, lalu
menambah kontrol native yang memang butuh komponen native.

---

## 0. Posisi 2.4.1 dan Alasan Satu Rilis

Empat masukan client sudah dijawab 2.4.1:

1. Deteksi isi Word/Excel/PPT/PDF.
2. Validasi NIK/NPWP/kartu dengan konteks dan test negatif.
3. Visibilitas file, clipboard, USB, proses, aktivitas, idle.
4. Scoring S/J/P/W, incident gate, dan remote assist berbasis insiden.

Gap yang tersisa bukan “tidak ada agent”, tetapi:

- Kontrol endpoint **nyata tetapi reaktif**, bukan interception sebelum operasi.
- Channel breadth sempit: browser upload, Outlook/email, LAN/SMB, CD/DVD/WPD,
  application/file-access, screen capture belum ada.
- Granularitas masih global/channel-level: belum per-device, belum exception,
  belum cumulative/drip rule.
- Operasional belum enterprise: policy signing/versioning, heartbeat capability,
  queue health, case/risk grouping, inventory, rollback.

Status kontrol 2.4.1 yang harus dibaca jujur:

| Kontrol | Status 2.4.1 | Sifat | Target 2.5 |
|---|---|---|---|
| USB write-protect | Registry global `StorageDevicePolicies\WriteProtect=1` | Reaktif, global, admin | Per-device allowlist, read-only, encryption, native status |
| Clipboard clear | `ClipboardScanner.clear()` | Poll 2 detik, seluruh clipboard | Guard per operasi + source app + optional native context |
| Print suspend | `PrintScanner.suspend()` | Setelah spool, `.SPL` terbatas | Metadata + pre-spool native |
| Cloud/network | File dipindah ke quarantine | Lokal, bukan HTTP/SMB intercept | Browser upload guard + sync hold + LAN/SMB native |
| Browser upload | Tidak ada | Hanya folder sync + judul window | WebExtension + native host |
| Outlook/email | Tidak ada | Tidak ada | COM/VSTO add-in + SMTP gateway |
| Application/file access | Telemetry saja | Tidak memblokir | User-mode context + minifilter |
| Screen capture | Tidak ada | Remote screenshot view-only | Native block/audit |
| CD/DVD/WPD | Tidak ada | Hanya `DRIVE_REMOVABLE` | Native device class |
| Policy/exception | Config sederhana | Satu blok global | Policy engine + exception + cumulative |
| Audit | Hash-chain | Belum atomik | Chain head + `event_id` idempotency |

Skor pembanding di `FORCEPOINT-GAP.md` §4.1: enforcement **4.5 vs 8.9**;
visibility + content context **7.5 vs 8.5**. Angka itu rubrik diskusi, bukan
benchmark vendor.

---

## 1. Ruang Lingkup Satu Rilis

Semua workstream di bawah masuk `2.5.0`. Urutan eksekusi di dalam rilis
memakai gate internal, bukan nomor rilis terpisah.

| Workstream | Isi | Gate |
|---|---|---|
| A. Trust & correctness | action jujur, event encrypted, chain atomic, installer, quarantine, channel semantics | Wajib lulus |
| B. Channel guards | browser, Outlook, LAN/SMB, print, CD/DVD/WPD, email gateway | Feature flag |
| C. Policy & ops | policy engine, exception, cumulative, event v2, panel, heartbeat, SIEM | Wajib lulus |
| D. Native control | USB per-device/encryption, print pre-spool, minifilter, screen capture, LAN block | Signed/native gate |
| E. Discovery & content | local discovery, inventory, remediation, fingerprint/EDM, ML opsional | Feature flag |
| F. Platform & release | signing, installer, upgrade/uninstall, macOS/Linux, docs, test matrix | Wajib lulus |

**Aturan rilis:** semua workstream punya kode dan test di `2.5.0`. Fitur yang
belum lolos gate tetap ada di kode tetapi `disabled`/`not_supported` secara
default. Tidak ada rilis fitur terpisah setelahnya; hanya patch.

---

## 2. Prinsip dan Non-Goal

### 2.1 Prinsip

1. **Visibilitas ≠ enforcement.** Jangan menulis “block” kalau yang terjadi
   hanya deteksi, would-block, atau quarantine lokal.
2. **Default aman.** `mode=detect` tetap default. Prevent hanya aktif dengan
   policy server eksplisit, `--prevent`, dan confidence yang memenuhi ambang.
3. **Server otoritatif.** Agent boleh punya last-known-good policy, tetapi
   perubahan policy harus signed dan versioned.
4. **Jangan taruh PII mentah di agent.** Clipboard tidak disimpan; fingerprint
   memakai hash/salt; event membawa bukti minimal.
5. **Native hanya saat perlu.** Jangan menulis kernel driver untuk hal yang
   masih bisa diselesaikan user-mode dengan aman.
6. **Satu fitur, satu status.** Setiap channel punya status:
   `detected`, `would_block`, `blocked_local`, `blocked_preop`, atau
   `not_supported`.
7. **Regression contract.** Empat masukan client tidak boleh turun kualitasnya.
8. **Satu rilis, banyak feature flag.** Staging dilakukan lewat flag dan gate,
   bukan lewat rilis fitur berantai.
9. **Bisa direstore.** Quarantine, policy, dan device control harus punya
   rollback/undo yang jelas.
10. **Dokumentasi klaim = perilaku.** Setiap klaim di README/panel harus
    punya bukti test atau status `not_supported`.

### 2.2 Non-goal

- Bukan pengganti penuh Forcepoint (network DLP, CASB, AI/MCP, global analytics).
- Bukan MITM/TLS break untuk browser atau email.
- Bukan remote control; remote tetap view-only + consent + incident gate.
- Bukan menjadikan `prevent` default.
- Bukan menyimpan isi clipboard/body email/file penuh di log.
- Bukan menulis driver tanpa signing, WHQL/test, dan rollback.

---

## 3. Workstream A — Trust & Correctness

Ini pekerjaan yang harus selesai lebih dulu karena menyangkut kejujuran event
dan keamanan data. Tanpa ini, fitur baru hanya menambah klaim palsu.

### A1. Hapus komentar/dokumen “simulasi” yang stale

**Masalah:** `dlp_agent.py:25` dan `endpoint_control._catatan` mengatakan modul
hanya simulasi. Itu benar untuk `process_event(..., simulation=True)` lama,
tetapi salah untuk `run_endpoint()` 2.4.1.

**Perbaikan:**

- Ganti komentar `dlp_agent.py:25`: “decision policy; aksi OS nyata ada di
  `_apply_local_prevent`; `simulation=True` hanya dry-run.”
- Ganti `_catatan` di `dlp_config.json` dan `dlp_config.template.json`:
  “Kontrol endpoint dieksekusi lokal; aktif hanya mode prevent + `--prevent`.”
- Perbaiki deskripsi `dlp_service_windows.py`: service LocalSystem tidak
  memindai clipboard user.
- Perbaiki `README-PY-AGENT.md` bila ada kalimat yang menyiratkan clipboard
  selalu aktif di service.

**Acceptance:** `grep -R "simulasi"` tidak menghasilkan klaim yang
bertentangan dengan `run_endpoint`.

### A2. `action=block` harus berarti aksi lokal benar-benar dieksekusi

**Masalah:** `run_endpoint()` bisa menulis `action=block` lalu
`_apply_local_prevent()` menolak karena label tidak ada di
`block_*_for_labels`. Event tetap tercatat “block” padahal tidak ada file,
clipboard, USB, atau print job yang dihentikan.

**Perbaikan:**

- Pisahkan tiga konsep:
  - `policy_action`: `report | would_block | block`
  - `local_action`: `applied | not_applicable | denied | failed`
  - `effective_action`: `report | would_block | blocked_local | blocked_preop`
- `action=block` hanya dikirim bila `local_action=applied` atau
  `blocked_preop`.
- Bila label tidak masuk daftar blokir, tulis `would_block` +
  `local_reason=label_not_in_block_list`; jangan tulis `block`.
- Bila `apply_prevent=False`, tulis `would_block`; jangan mengaku memblokir.
- Tambahkan `prevent_capable` dan `prevent_enabled` di event/heartbeat.

**Titik sambung:** `dlp_agent.py:1866-1908`, `_apply_local_prevent()`,
`cakra_shipper.build_event()`.

**Acceptance:** unit test memastikan event tidak pernah `action=block` bila
`_apply_local_prevent()` mengembalikan `denied`/`failed`.

### A3. Event untuk dokumen terenkripsi/rusak

**Masalah:** branch `encrypted_or_error` memblokir file tetapi hanya menulis
`activity_log`; panel tidak menerima event.

**Perbaikan:**

- Setelah `action=block` pada branch uninspectable, panggil
  `shipper.build_event()` dengan finding sintetis:
  `validators=["encrypted"]`, `data_class="ENCRYPTED"`, `confidence=1.0`,
  `severity="high"`, `policy="endpoint-encrypted-doc"`.
- Tambahkan `extra={"encrypted_reason": ..., "inspect_status": ...}`.
- Enqueue ke batch yang sama; jangan `continue` tanpa event.
- Tampilkan status `inspect_failed` di panel, bukan “clean”.

**Titik sambung:** `dlp_agent.py:run_endpoint()` branch `uninspectable`.

**Acceptance:** file `.docx` terenkripsi yang diblokir muncul sebagai incident
dengan `policy=endpoint-encrypted-doc`, `action=block`, dan `inspect_status`.

### A4. Idempotensi event + batch

**Masalah:** retry queue bisa mengirim event yang sama lebih dari sekali;
panel bisa menggandakan incident.

**Perbaikan:**

- Tambahkan `event_id` UUID di `build_event()`.
- Tambahkan `batch_id` per flush.
- Retry memakai `event_id` yang sama; panel dedup by `event_id`.
- Tambahkan `agent_id` stabil (bukan hostname saja) dan `policy_version`.

**Titik sambung:** `cakra_shipper.build_event()`, queue envelope, panel ingest.

**Acceptance:** dua flush setelah timeout menghasilkan satu incident; retry
tidak menaikkan `summary.incidents`.

### A5. Hash-chain atomicity

**Masalah:** `insert_activity()` memilih `prev_hash` dengan query lalu insert
tanpa transaksi eksklusif. Dua writer bisa memilih `prev_hash` yang sama.

**Perbaikan:**

- `BEGIN IMMEDIATE` sebelum membaca head.
- Tabel `chain_head` satu baris sebagai sumber head.
- Atau dedicated writer thread/process dengan queue tunggal.
- `insert_activity()` mengembalikan `row_hash`/`id`.
- Test concurrency: 2 proses/thread menulis 100 baris; chain verify harus OK.

**Titik sambung:** `cakra_integrity.insert_activity()`.

**Acceptance:** tidak ada dua row dengan `prev_hash` sama; chain verify OK
setelah test paralel.

### A6. Kejujuran installer, service, dan clipboard

**Masalah:** `Install-PythonAgent.ps1` memaksa `mode=detect`; `-EnablePrevent`
hanya menambah `--prevent`; service LocalSystem tidak bisa clipboard user;
task clipboard tidak memakai `--prevent`; `daemon_vectors` tidak memuat
clipboard.

**Perbaikan:**

- `-EnablePrevent` menulis `prevent_enabled=true` ke config dan menambahkan
  `--prevent` ke task clipboard user, bukan hanya service.
- Service `DLPAgentService` tidak boleh mengklaim clipboard; clipboard hanya
  lewat task per-user.
- Bila service mode dipilih, installer tetap membuat task clipboard per-user;
  bila tidak bisa, heartbeat melaporkan `clipboard_guard_unavailable`.
- Installer tidak boleh mengubah `mode` server. Ia hanya menyiapkan capability;
  server tetap mengirim `mode=prevent`.
- Tambahkan `--prevent-status` untuk menampilkan mode, policy version, dan
  channel yang benar-benar bisa mencegah.

**Titik sambung:** `Install-PythonAgent.ps1:336`, `385-387`, `426-427`, `477`;
`dlp_service_windows.py`; `dlp_agent.py:run_daemon()`.

**Acceptance:** instalasi dengan `-EnablePrevent` menghasilkan
`prevent_status` yang cocok dengan perilaku nyata; tidak ada klaim clipboard
aktif dari service LocalSystem.

### A7. USB write-protect: status, cleanup, dan risiko lockout

**Masalah:** registry `WriteProtect=1` global. Kalau agent mati atau uninstall
tidak bersih, semua USB tetap read-only.

**Perbaikan:**

- Simpan `usb_write_protect_owned=true` + timestamp di state agent.
- CLI `--usb-status` dan `--usb-unblock` (butuh admin).
- Uninstaller membersihkan policy hanya jika agent yang memasang.
- Jangan auto-unblock saat crash; itu membuka jalan data keluar.
- Heartbeat membawa `usb_state=blocked|normal|unknown`.
- Dokumentasikan bahwa ini global, bukan per-device.

**Acceptance:** uninstall bersih mengembalikan USB normal; status akurat;
tidak ada auto-unblock diam-diam.

### A8. Quarantine cloud/network yang aman

**Masalah:** `ActionHandler._block` memindahkan file; untuk folder sync, file
bisa sedang di-upload; untuk share, move memutus akses tetapi bukan intercept
SMB.

**Perbaikan:**

- Tambahkan `block_action=move|copy` eksplisit; cloud/network memakai
  `copy` + tombstone/rename.
- Cek file lock/open handle sebelum move; retry dengan backoff.
- Jangan hapus file asli; simpan `content_hash`, `original_path`, `restore_hint`.
- Tandai `upload_may_have_started=true` untuk cloud; jangan klaim upload dicegah.
- Restore CLI: `--restore-quarantine <id>` dengan approval.

**Acceptance:** file cloud yang diblokir tetap bisa direstore; event memuat
`quarantine_id`; tidak ada kehilangan data.

### A9. Channel semantics: `destination_type` vs `channel`

**Masalah:** `_channel_for()` memetakan `cloud -> upload_web` dan
`network -> email_eksternal`. Itu label lama, bukan bukti intercept.

**Perbaikan:**

- Tambahkan `vector`: `local | removable | clipboard | print | cloud_sync |
  network_share | browser | email | lan | screen | optical | wpd`.
- `channel=upload_web` hanya bila browser guard benar-benar mencegat upload.
- `channel=email_eksternal` hanya bila Outlook/SMTP guard benar-benar mencegat.
- Panel menampilkan `vector` dan `channel` terpisah.
- Backward compatibility: `channel` lama tetap ada untuk query, tetapi
  `coverage=heuristic|intercepted|not_supported` wajib diisi.

**Titik sambung:** `dlp_agent.py:1979-1984`, `build_event()`.

**Acceptance:** tidak ada event folder sync berlabel `upload_web` tanpa
`coverage=heuristic`.

### A10. Config schema + migrasi

**Masalah:** config lama dan baru bercampur; `_catatan`/key lama bisa
menyesatkan; upgrade bisa menimpa setting user.

**Perbaikan:**

- `schema: 1` → `schema: 2` dengan migrasi idempoten.
- Pertahankan key lama sampai semua panel/client upgrade.
- Validasi tipe/range saat load; config invalid → fail closed untuk prevent,
  tetap detect dengan alert.
- `config_hash` dikirim di heartbeat.
- Jangan menulis token/secret ke log.

**Acceptance:** config 2.4.1 bisa dibaca 2.5; migrasi tidak menghilangkan
`panel_url`, token, watch path, atau policy user.

### A11. Queue, backpressure, dan observability

- Queue maksimum + drop policy untuk event non-kritikal.
- `queue_size`, `oldest_event_age`, `last_flush_ok`, `dropped_events` di
  heartbeat.
- Jangan menahan scan utama karena panel down; worker terpisah + backoff.
- `--doctor` melaporkan config, queue, DB, chain, policy, guard health.
- Log rotasi + redaction.

**Acceptance:** panel down 1 jam tidak membuat agent OOM; event kritikal tetap
terjaga; metrik terlihat.

### A12. Dokumentasi klaim

- `README.md`, `README-PY-AGENT.md`, `FORCEPOINT-GAP.md`, dan `REVISI.md`
  memakai status yang sama.
- Setiap channel punya tabel: `detected`, `blocked_local`, `blocked_preop`,
  `not_supported`.
- Klaim “Forcepoint parity” dihapus.
- `FORCEPOINT-GAP.md` §4.1 dipertahankan sebagai audit source.

**Acceptance:** tidak ada dokumen yang mengklaim browser/email/USB per-device
aktif sebelum fitur lulus test.

---

## 4. Workstream B — Channel Guards

Semua channel di bawah masuk 2.5.0. Fitur yang belum siap tetap disabled
dengan status `not_supported`.

### B1. Browser Upload Guard

**Tujuan:** mencegat upload file dari browser sebelum request keluar.

**Arsitektur:**

- WebExtension Chrome/Edge/Firefox.
- Native messaging host Python (`browser_guard.py`).
- Event dari extension: `change`, `drop`, `paste`, form submit dengan
  `input[type=file]`.
- Host memakai `ContentInspector`/`FileInspector` yang sama.
- File besar: host membaca path; extension tidak mengirim seluruh isi.
- Respons: `allow | block | justify | audit_only`.
- Bila extension tidak terpasang/disabled: heartbeat
  `browser_guard_missing`.
- Mode `shadow`: would-block tanpa menghentikan upload.
- Mode `enforce`: block submit + alasan.
- Fallback jika host timeout: file berlabel tinggi fail-closed; unknown audit
  + alert.

**Batasan yang wajib ditulis:**

- Tidak mencakup aplikasi desktop non-browser.
- Tidak mencakup upload WebSocket/blob tanpa file picker.
- Tidak menggantikan network DLP.
- Private/incognito/browser portable bisa bypass.
- Bukan MITM/TLS break.

**Acceptance:**

- Upload file uji NIK diblokir di Chrome/Edge/Firefox saat enforce.
- Exception user/folder allow.
- Extension missing terlihat di panel.
- Audit-only mencatat `would_block`.
- File > 100 MB tidak membuat browser freeze.

### B2. Outlook Email Guard

**Tujuan:** mencegat email keluar dengan attachment/body sensitif.

**Arsitektur:**

- Outlook COM/VSTO add-in; event `Application.ItemSend`.
- Add-in memanggil native host Python via named pipe.
- Payload: attachment paths, body text cap 1 MB, recipient domains, subject,
  `entry_id` hash.
- Host memakai `ContentInspector`; `block` membatalkan send dan menampilkan
  alasan.
- Jangan scan seluruh mailbox; hanya item yang dikirim.
- Add-in missing: `outlook_guard_missing`.
- Tanpa Outlook: SMTP gateway mode (B6).

**Batasan:**

- Bukan semua client email (Notes/Apple Mail belum).
- Bukan jaminan email lewat browser.
- Attachment terenkripsi mengikuti `inspect_failed`.

**Acceptance:**

- Email dengan NIK ke domain eksternal dibatalkan saat enforce.
- Email internal dengan exception lolos.
- Add-in missing terlihat.
- Waktu kirim < 2 detik untuk file < 10 MB.

### B3. LAN/SMB Share Guard

**Tujuan:** mendeteksi dan mencegah copy ke `\\server\share` atau mapped drive.

**Tahap user-mode:**

- `ReadDirectoryChangesW` pada share/mapped drive.
- Audit create/modify + path + user + process.
- Deteksi file besar: `large_file=true`, batas inspeksi, jangan silent skip.
- `coverage=heuristic` selama belum ada filter.

**Tahap native (D4):**

- Minifilter/redirector untuk block sebelum tulis.
- Allowlist share/user; exception policy.

**Acceptance:** share write terdeteksi; event memuat `share_path`; block hanya
aktif saat native gate lulus.

### B4. Print Guard

**Tahap Python:**

- Metadata job: printer, document, owner, size, page count.
- Suspend job setelah spool; batas `.SPL` dinaikkan dengan timeout.
- Fallback `.SPL` tanpa `job_id` → `would_block`, bukan `block`.
- Print-to-file/PDF dan Mac print channel ditandai `not_supported`.

**Tahap native (D2):**

- Print Filter Pipeline/XPSDrv atau port monitor untuk pre-spool.
- Cancel/block sebelum data mencapai printer.
- Audit metadata tanpa menyimpan isi dokumen.

**Acceptance:** print text NIK terdeteksi; suspend berhasil untuk job aktif;
job fallback tidak diklaim block.

### B5. Screen Capture Control

- Forcepoint memakai application control; Cakra belum.
- Tahap user-mode: audit process/title saat screenshot/print-screen terdeteksi
  (jangan polling screenshot sebagai block).
- Opsi aman: `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` hanya untuk
  window aplikasi sendiri.
- Block global butuh native hook/ETW; tulis batasnya.
- Jangan menyimpan frame screenshot ke server kecuali remote assist consent.

**Acceptance:** status `not_supported` sampai native gate; tidak ada klaim
block dari polling.

### B6. Email Gateway/SMTP

- Untuk lingkungan tanpa Outlook.
- SMTP proxy/gateway menerima email, ekstrak attachment/body, panggil
  classifier, lalu `allow | block | quarantine`.
- Bukan endpoint agent; deployment terpisah.
- Dukung TLS; jangan break end-to-end encryption tanpa kebijakan.
- Batas: email terenkripsi end-to-end tidak bisa diinspeksi.

**Acceptance:** email uji dengan attachment NIK diblokir di gateway; email
internal exception lolos.

### B7. CD/DVD/WPD

- Enumerasi device class optical/WPD, bukan hanya `DRIVE_REMOVABLE`.
- Audit burn/copy; block dengan native device control.
- WPD/Android memakai protocol MTP; butuh handler khusus.
- Jangan klaim per-device sebelum ada VID/PID/serial.

**Acceptance:** CD/DVD/WPD muncul di inventory; status kontrol sesuai native.

### B8. Clipboard Operation Context

- Clipboard content + sequence number + owner PID + foreground app.
- Operation: `copy|cut|paste`.
- Untuk browser: source URL bila tersedia.
- Jangan simpan isi clipboard; hanya hash/panjang/validators.
- Mode `clear` tetap ada; mode `block_paste` butuh native hook (D3).

**Acceptance:** event clipboard memuat source app/operation; isi tidak
tersimpan.

---

## 5. Workstream C — Policy, Event, Panel, Operasional

### C1. Policy Engine

**Tujuan:** mengganti logika `run_endpoint` bercabang dengan policy
deterministik dan bisa diuji.

**Schema minimal:**

```json
{
  "schema": 2,
  "policy_id": "idr-hr-usb",
  "version": 12,
  "priority": 100,
  "match": {
    "label": ["Rahasia", "Internal"],
    "vector": ["removable", "clipboard", "print"],
    "user": ["*"],
    "path_glob": ["*"],
    "destination": ["*"]
  },
  "exceptions": {
    "user": ["hr-admin"],
    "path_glob": ["D:\\Approved\\*"]
  },
  "threshold": {"score": 75, "confidence": 0.95},
  "window": {"seconds": 600, "hits": 5},
  "action": "block",
  "action_plan": ["notify", "incident", "quarantine"]
}
```

**Aturan evaluasi:**

- Policy pertama yang match menang; exception dievaluasi setelah match.
- `window/hits` untuk cumulative/drip DLP.
- Semua policy signed (`policy_signature`) dan versioned; unsigned ditolak.
- Last-known-good policy disimpan terenkripsi; server down →
  `policy_stale=true`.
- Jangan menaruh logika policy di `run_endpoint`; buat `PolicyEngine`.
- Feature flag per workstream: `off|shadow|enforce`.

**Acceptance:**

- Unit test prioritas, exception, cumulative, stale, signature invalid.
- Policy rollback tanpa restart service.
- Event membawa `policy_id`, `policy_version`, `exception_id`.

### C2. Event Envelope v2

Field baru:

```json
{
  "event_id": "uuid",
  "batch_id": "uuid",
  "agent_id": "stable-uuid",
  "policy_id": "idr-hr-usb",
  "policy_version": 12,
  "policy_action": "block",
  "local_action": "applied",
  "effective_action": "blocked_local",
  "vector": "removable",
  "channel": "endpoint",
  "coverage": "intercepted",
  "would_block": true,
  "blocked": true,
  "guard_status": "ok",
  "local_reason": "",
  "quarantine_id": "",
  "encrypted_reason": "",
  "source_app": "",
  "operation": ""
}
```

**Aturan:**

- `blocked=true` hanya bila aksi lokal/pre-op benar-benar terjadi.
- `would_block=true` untuk deteksi yang tidak dieksekusi.
- `coverage=heuristic|intercepted|not_supported`.
- Panel menyimpan `event_id` unik; retry tidak menggandakan incident.
- `channel` lama tetap ada untuk backward compatibility.

**Acceptance:** dashboard bisa memfilter “blocked”, “would block”, dan
“detected only” tanpa menebak dari `action`.

### C3. Panel dan UX Operasional

- **Capability heartbeat:** `prevent_capable`, `prevent_enabled`, `mode`,
  `policy_version`, `config_hash`, `browser_guard`, `outlook_guard`,
  `usb_state`, `queue_size`, `last_successful_ship`, `guard_health`.
- **Mode badge:** `detect-only`, `prevent`, `shadow`.
- **Coverage badge per channel:** `intercepted`, `heuristic`, `not_supported`.
- **Would-block view:** event yang tidak dieksekusi, untuk tuning.
- **Quarantine view:** restore dengan approval + audit.
- **Policy diff/rollback:** versi, signature, deployer, timestamp.
- **Visibility route terpisah:** jangan campur event visibility ke ingest DLP.
- **Guard health:** browser extension/Outlook add-in per endpoint.
- **Case/risk:** group incident by user/chain/destination; risk 0–10.
- **SIEM export:** syslog/CEF/JSON, signed audit export.
- **Endpoint inventory:** agent version, OS, guards, policy version, last seen.

**Acceptance:** operator bisa menjawab “endpoint ini memblokir atau hanya
mendeteksi?” dalam satu layar.

### C4. Heartbeat dan Agent Management

- Interval heartbeat + jitter.
- `agent_id` stabil; `host`, `user`, `os`, `version`, `config_hash`.
- `policy_version` + `policy_stale`.
- `queue_size`, `oldest_event_age`, `dropped_events`.
- `usb_state`, `print_state`, `browser_guard`, `outlook_guard`,
  `native_state`.
- Remote config pull signed; last-known-good.
- Jangan mengirim PII di heartbeat.

### C5. Panel API yang Perlu Disepakati

- `GET /api/dlp/agent/policy` — signed policy + ETag/version.
- `POST /api/dlp/agent/heartbeat` — capability/health.
- `POST /api/dlp/ingest` — dedup `event_id`.
- `GET /api/dlp/visibility` — route read-only token terpisah.
- `POST /api/dlp/quarantine/restore` — approval + audit.
- `POST /api/dlp/policy/rollback` — signed rollback.
- `GET /api/dlp/agents` — inventory/version/guard health.

**Acceptance:** kontrak API punya schema/test; agent tidak memakai endpoint
panel yang belum ada.

### C6. Policy Exceptions + Cumulative

- Exception by user/group/path/destination/time.
- Cumulative per `(user, policy, vector)` di SQLite dengan TTL.
- `window/hits` untuk drip DLP.
- Semua exception signed + audit.
- Jangan exception global tanpa expiry.

**Acceptance:** 5 file keluar dalam 10 menit memicu incident cumulative;
exception user HR tidak memblokir folder approved.

### C7. Case Grouping + Risk

- Incident ID stabil; `parent_incident_id` untuk chain.
- Group by user + host + policy + destination.
- Risk 0–10 dari scoring + chain + volume.
- Jangan mengubah skor event lama saat case merge; simpan history.

**Acceptance:** chain USB → cloud → email tampil sebagai satu case dengan
parent/child yang jelas.

---

## 6. Workstream D — Native Control

Fitur di sini butuh komponen native, signing, dan test lebih berat. Semua tetap
di 2.5.0 di balik feature flag; kalau gate gagal, status `not_supported`.

### D1. USB Device Control + Encryption

- Enumerasi VID/PID/serial/label/volume/filesystem.
- Allowlist/denylist per device, bukan registry global.
- Mount read-only per device; opsi block total.
- Encryption container untuk file yang keluar (profile key/user password).
- Audit connect/disconnect + file copy.
- Windows: native helper/service + `IOCTL_DISK_SET_DISK_ATTRIBUTES` atau
  filter driver; Linux: USBGuard + udev.
- Jangan roll crypto sendiri; gunakan CNG/DPAPI dan format container teruji.

**Acceptance:**

- USB A allowed read-only; USB B blocked; USB C encrypted.
- Uninstall cleanup; tidak ada lockout global.
- Status per device terlihat di panel.
- File copy ke device terenkripsi bisa dibuka di mesin lain dengan key/password.

### D2. Print Pre-Spool

- Python 2.5 tetap metadata + suspend pasca-spool.
- Native: Print Filter Pipeline/XPSDrv atau port monitor.
- Cancel/block sebelum data mencapai printer.
- Audit metadata tanpa menyimpan isi dokumen.
- Batas: print-to-file/PDF, Mac print channel.

**Acceptance:** job print NIK dibatalkan sebelum spool; event memuat
`blocked_preop`.

### D3. File-Access/Application Control

- Minifilter untuk mencegah open/copy/write ke destination terlarang.
- Prioritas: copy ke USB/share/cloud sync, bukan semua file I/O.
- User-mode hook untuk aplikasi tertentu bila minifilter terlalu berat.
- Butuh WHQL/signing, BSOD testing, rollback driver.
- Aplikasi allowlist/denylist + operation (`read|write|copy|print|upload`).

**Acceptance:** copy file rahasia ke USB/share diblokir sebelum tulis; aplikasi
lain tetap normal.

### D4. LAN/SMB Native Block

- Minifilter/network redirector untuk block sebelum tulis.
- Allowlist share/user; exception policy.
- File > 10 MB: batasi inspeksi, catat `large_file=true`.
- Jangan klaim block tanpa filter native.

**Acceptance:** write ke share terlarang diblokir; share approved lolos.

### D5. Screen Capture Native

- Opsi aman: `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` hanya window
  sendiri.
- Block global butuh hook/ETW/native; invasif, perlu gate.
- Jangan polling screenshot sebagai block; itu audit.
- Remote assist screenshot tetap consent + incident gate.

**Acceptance:** status `not_supported`/`audit`/`block` sesuai native gate;
tidak ada klaim berlebih.

### D6. Device Class CD/DVD/WPD

- Enumerasi optical/WPD/MTP.
- Audit burn/copy; block dengan device control.
- Butuh handler native per device class.

**Acceptance:** device muncul di inventory; status kontrol sesuai kemampuan.

### D7. Native Packaging

- Native helper sebagai service/EXE signed.
- Driver package + INF/CAT.
- Installer memilih mode user-mode/native.
- Uninstall/rollback driver + policy cleanup.
- Kill switch untuk filter/driver.
- Log ke ETW/Windows Event Log, bukan file PII.

---

## 7. Workstream E — Discovery, Content, Fingerprint

### E1. Local Discovery Tahap 1

- Scan drive lokal terjadwal, bukan hanya `watch_paths`.
- Inventory: path, size, mtime, label, top findings, last scan.
- Batas CPU/IO: worker prioritas rendah, jam kerja, pause/kill switch.
- Checkpoint + exclusion; jangan scan seluruh disk setiap menit.
- Remediation awal: quarantine dengan approval; delete/encrypt native (D3).

**Acceptance:** inventory 100 GB selesai dalam batas waktu tanpa membuat
endpoint tidak responsif; top findings akurat.

### E2. File Fingerprint

- Hash + chunk hash/SimHash; exact dan near-duplicate.
- Simpan partial hash, bukan file asli.
- Threshold per classifier; test false positive/negative.
- Update incremental saat file berubah.

**Acceptance:** known document terdeteksi meski di-rename; near-duplicate
terdeteksi dengan threshold yang disepakati.

### E3. Database Fingerprint/EDM

- Koneksi read-only; sampel minimal.
- Hash field dengan salt; jangan simpan raw PII.
- Threshold 1/2/3 field; test collision.
- Dukungan database umum: PostgreSQL/MySQL/SQL Server/Oracle (via driver).
- Jangan query database produksi tanpa izin/credential read-only.

**Acceptance:** record NIK/email/rekening cocok tanpa menyimpan raw record;
false positive di bawah ambang.

### E4. ML Classifier Opsional

- Model lokal kecil untuk klasifikasi dokumen; bukan pengganti regex.
- Feature flag `ml_classifier=off|shadow|enforce`.
- Dataset uji Indonesia; drift monitoring.
- Jangan kirim dokumen mentah ke cloud.

**Acceptance:** shadow mode mencatat precision/recall; enforce hanya setelah
target false positive terpenuhi.

### E5. Content Extraction

- Word/Excel/PPT/PDF/RTF/ODF/ZIP/EML.
- Batas ukuran + timeout; `inspect_failed` eksplisit.
- Ekstraksi tidak boleh mengeksekusi macro/JS.
- OCR untuk gambar? Tahap 2.5 opsional; kalau ada, biaya CPU tinggi.
- Jangan menyimpan teks penuh; simpan validators/hash.

**Acceptance:** file rusak/terenkripsi menghasilkan `inspect_failed`, bukan
clean.

---

## 8. Workstream F — Platform, Build, Release

### F1. Build + Signing

- Build reproducible; hash manifest.
- Code signing untuk native helper/driver.
- MSI/EXE installer dengan upgrade/rollback.
- Driver WHQL test; BSOD/rollback plan.
- SBOM + dependency pin.

### F2. Installer + Upgrade

- Deteksi Python/arsitektur/driver.
- Service vs task vs native helper.
- Migrasi config schema 1→2.
- `--prevent-status`, `--doctor`, `--usb-status`, `--restore-quarantine`.
- Uninstall cleanup policy USB/print/driver.
- Jangan menimpa config user tanpa backup.

### F3. Platform

- Windows 10/11 prioritas.
- macOS: system extension/endpoint security; bukan Python daemon biasa.
- Linux: fanotify/inotify + USBGuard + udev; clipboard X11/Wayland berbeda.
- Jangan klaim parity sebelum test matrix per platform.

### F4. Operasional

- Heartbeat + inventory.
- Log rotation + redaction.
- Queue/backpressure.
- Panel policy rollback.
- SIEM/syslog/JSON.
- Documentation/claim matrix.

### F5. Rilis

- `2.5.0` satu-satunya rilis fitur.
- `2.5.x` hanya bugfix/security.
- Release gate: unit + integration + Windows E2E + native gate + upgrade/
  uninstall.
- Tidak ada `2.6` feature train.

---

## 9. Kontrak Data dan IPC

### 9.1 Event v2

Lihat C2. Field wajib: `event_id`, `agent_id`, `policy_id`,
`policy_version`, `effective_action`, `vector`, `coverage`. Field opsional:
`quarantine_id`, `encrypted_reason`, `source_app`, `operation`,
`parent_incident_id`.

### 9.2 Browser Native Messaging

Request:

```json
{
  "v": 1,
  "request_id": "uuid",
  "event": "before_upload",
  "page_url": "https://example.test/upload",
  "file": {
    "path": "C:\\Users\\a\\file.docx",
    "name": "file.docx",
    "size": 12345,
    "mime": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
  },
  "sample_b64": ""
}
```

Response:

```json
{
  "v": 1,
  "request_id": "uuid",
  "action": "block",
  "reason": "NIK terdeteksi",
  "policy_id": "idr-upload",
  "incident_id": "...",
  "retry_after_ms": 0
}
```

Aturan:

- Named pipe hanya user saat ini; ACL ketat.
- Extension ID allowlist.
- Nonce + timestamp; tolak replay.
- Timeout 2 detik; file berlabel tinggi fail-closed, unknown audit + alert.
- Jangan kirim file penuh lewat pipe; path + sample terbatas.

### 9.3 Outlook Add-in

- Named pipe sama, event `before_send`.
- Attachment path + body cap 1 MB + recipient domains.
- `Cancel = True` saat block; tampilkan alasan.
- Timeout: attachment berlabel tinggi fail-closed; lainnya audit.
- Jangan simpan body email di disk.

### 9.4 Policy Signature

- Canonical JSON + SHA-256 + signature (RS256/EdDSA).
- Agent menyimpan public key; tolak unsigned.
- `policy_version` monotonik; rollback signed.
- `config_hash` di heartbeat.

### 9.5 Queue Envelope

```json
{
  "event_id": "uuid",
  "batch_id": "uuid",
  "agent_id": "uuid",
  "created_at": 0,
  "attempts": 0,
  "next_attempt_at": 0,
  "payload": {}
}
```

- Retry exponential + jitter.
- Dead-letter queue untuk event invalid.
- Jangan ubah `event_id` saat retry.

### 9.6 Quarantine

- `quarantine_id`, original path, hash, timestamp, user, policy, incident_id,
  restore hint.
- File terenkripsi at rest.
- Restore butuh approval + audit.
- Jangan auto-delete; retention terpisah.

### 9.7 Heartbeat

```json
{
  "agent_id": "uuid",
  "host": "PC-01",
  "user": "a",
  "os": "Windows 11",
  "version": "2.5.0",
  "mode": "detect",
  "prevent_enabled": false,
  "prevent_capable": true,
  "policy_version": 12,
  "policy_stale": false,
  "config_hash": "sha256",
  "queue_size": 0,
  "oldest_event_age": 0,
  "guards": {
    "browser": "missing",
    "outlook": "ok",
    "usb": "native",
    "print": "native",
    "file_access": "off"
  }
}
```

---

## 10. Security dan Risk Register

| Risiko | Dampak | Mitigasi |
|---|---|---|
| Extension/pipe spoofing | Bypass atau injection | Named pipe ACL user, extension ID allowlist, nonce/timestamp, HMAC |
| Policy tamper | Blokir/allow tidak sah | Signed policy, public key, rollback signed, config hash |
| Raw PII di log | Kebocoran data | Hash/validators saja, redaction, retention, encrypted queue |
| Quarantine loss | Data hilang | Copy-first, tombstone, restore, audit, no auto-delete |
| USB global lockout | Operasional lumpuh | Status/undo, ownership state, no auto-unblock on crash, native per-device |
| Driver BSOD | Endpoint mati | WHQL, test matrix, kill switch, rollback driver |
| False positive | User tidak bisa kerja | Context gating, shadow mode, exception, confidence threshold |
| Panel down | Event hilang | Queue/backpressure, last-known-good policy, alert |
| Browser/Outlook disabled | Bypass | Heartbeat guard health, tidak klaim coverage |
| Admin bypass | Agent dimatikan | Tamper detection, service protection, audit, policy |
| Replay IPC | Duplikasi/abuse | Nonce + timestamp + request_id |
| Clock skew | Retry/expiry salah | Monotonic time + server time sync |
| Uninstall residue | USB/print/driver tertinggal | Cleanup manifest, uninstall test |
| Remote abuse | Privasi | Consent, incident gate, view-only, audit |

**Prinsip security:** fail closed untuk content policy yang eksplisit; fail
safe untuk endpoint availability. Jangan pernah auto-unblock device atau
auto-delete quarantine hanya karena agent crash.

---

## 11. Test Matrix

### 11.1 Unit

- Validator NIK/NPWP/kartu: positif, negatif, konteks, collision.
- Policy engine: prioritas, exception, cumulative, stale, invalid signature.
- Event: `blocked` vs `would_block` vs `detected`.
- Hash-chain concurrency.
- Quarantine restore/collision.
- Config migration 1→2.

### 11.2 Integration

- Panel down: queue offline, retry, no duplicate incident.
- Policy rollback.
- Browser extension missing.
- Outlook add-in disabled.
- USB write-protect status/undo.
- Encrypted doc event.
- Clipboard task user vs service.
- Queue dead-letter.

### 11.3 Windows E2E

- Windows 10/11, user non-admin, admin.
- Service mode, task mode, native helper mode.
- Reboot, logoff/logon, fast user switching.
- USB flash, USB HDD, CD/DVD, WPD/Android.
- Printer lokal/jaringan, print-to-PDF.
- Chrome/Edge/Firefox upload.
- Outlook 2016/2019/365.
- File terkunci, path Unicode, symlink/junction, SMB share.
- Agent crash/restart; policy USB tidak lockout.
- Upgrade 2.4.1 → 2.5.0; uninstall.

### 11.4 Browser/Outlook

- Upload file kecil/besar; multiple file; drag/drop/paste.
- Form submit vs fetch/axios; file picker.
- Private/incognito (expected gap).
- Outlook attachment, body, external/internal recipient, S/MIME.
- Add-in disabled/missing.

### 11.5 Native

- USB allow/deny/read-only/encrypt.
- Print pre-spool vs post-spool.
- Minifilter copy/open/write.
- LAN share block.
- Screen capture block/audit.
- Driver install/rollback/BSOD test.
- Code signing verification.

### 11.6 Regression Client Feedback

- Word/Excel/PPT/PDF masih terdeteksi.
- NIK/NPWP/kartu masih butuh konteks; test negatif tidak terdeteksi.
- Dedup tidak menggandakan incident.
- Visibility file/clipboard/USB/process/activity/idle masih jalan.
- Remote assist tetap view-only + score >= 70 + consent.

### 11.7 Performance

- Scan 1.000 file < 60 detik pada endpoint referensi.
- CPU idle < 2%; peak scan < 25% selama < 60 detik.
- Memory < 200 MB; queue < 100 MB.
- Browser/Outlook guard < 300 ms untuk file < 5 MB.
- Minifilter < 5% overhead pada copy file normal.

### 11.8 Commands

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall -q .
py dlp_agent.py --doctor
py dlp_agent.py --prevent-status
py dlp_agent.py --usb-status
```

---

## 12. Urutan Eksekusi dan Gate Internal

Semua gate di bawah adalah bagian dari satu rilis `2.5.0`, bukan rilis
terpisah.

### Gate 0 — Scope dan kontrak

- Freeze event v2, policy schema, heartbeat, IPC.
- Siapkan feature flag.
- Siapkan test fixture.
- Siapkan migration config.

### Gate 1 — Trust & correctness

- A1–A12 selesai.
- Unit + integration lulus.
- `action=block` jujur.
- Encrypted event muncul.
- Chain concurrency OK.

### Gate 2 — Channel shadow

- Browser/Outlook guard audit-only.
- Panel would-block view.
- Guard health heartbeat.
- False positive tuning.

### Gate 3 — Policy & panel

- Policy engine + exception + cumulative.
- Event v2 + dedup.
- Policy rollback.
- Visibility route terpisah.

### Gate 4 — Enforce pilot

- Browser/Outlook enforce untuk pilot group.
- Exception + rollback siap.
- Incident volume stabil.

### Gate 5 — Native

- USB per-device/encryption.
- Print pre-spool.
- Minifilter/file-access.
- LAN/SMB block.
- Screen capture.
- Signing/WHQL/rollback.

### Gate 6 — Release

- Windows E2E lengkap.
- Upgrade/uninstall bersih.
- Documentation claim matrix.
- Performance/security review.
- `2.5.0` release.

**Aturan:** kalau Gate 5 gagal, fitur native tetap `disabled/not_supported`
di 2.5.0; tidak ada rilis fitur 2.6. Patch berikutnya hanya bugfix/security.

---

## 13. File-by-File Change Map

| File | Perubahan |
|---|---|
| `dlp_agent.py` | `action` semantics, `PolicyEngine` hook, event v2, `vector/channel`, guard status, installer status |
| `cakra_shipper.py` | `event_id`, `batch_id`, queue envelope, dedup, heartbeat payload |
| `cakra_integrity.py` | `chain_head`, `BEGIN IMMEDIATE`, concurrency test |
| `endpoint_vectors.py` | USB status/undo, clipboard context, print metadata, optical/WPD inventory |
| `endpoint_visibility.py` | source app/operation context, guard health, ETW fallback |
| `dlp_config.json` / template | schema 2, feature flags, policy block, stale note fix |
| `Install-PythonAgent.ps1` | `--prevent` clipboard task, cleanup, `--prevent-status`, native mode |
| `dlp_service_windows.py` | service reality, clipboard caveat, native helper launch |
| `browser_guard.py` (baru) | native messaging host, policy bridge |
| `extension/` (baru) | Chrome/Edge/Firefox extension |
| `outlook_guard.py` (baru) | COM/named-pipe bridge |
| `outlook-addin/` (baru) | VSTO/COM add-in |
| `policy_engine.py` (baru) | match/exception/cumulative |
| `native/usb/` (baru) | device control/encryption helper |
| `native/print/` (baru) | print filter/port monitor |
| `native/fsfilter/` (baru) | minifilter file-access |
| `native/screen/` (baru) | screen capture control |
| `tests/` | unit/integration/E2E/native |
| `README.md`, `README-PY-AGENT.md` | claim matrix, mode, limitations |
| `FORCEPOINT-GAP.md` | audit source tetap; update status implementasi |
| `REVISI.md` | dokumen ini; satu backlog |

**Panel (di luar repo agent):** policy endpoint, heartbeat, event dedup,
visibility route, quarantine restore, policy rollback, inventory, guard health.

---

## 14. Yang Jangan Dilakukan

- Jangan klaim “setara Forcepoint” atau “mencegah semua channel”.
- Jangan jadikan `prevent` default.
- Jangan memakai registry USB global sebagai “per-device control”.
- Jangan memakai MITM/TLS break untuk browser/email.
- Jangan menyimpan isi clipboard, body email, atau PII mentah di agent.
- Jangan auto-delete file quarantine.
- Jangan mencampur event visibility ke `/api/dlp/ingest`.
- Jangan menulis kernel driver sebelum ada test/rollback/signing.
- Jangan memakai polling screenshot sebagai “screen capture block”.
- Jangan membuat rilis fitur 2.6; semua fitur di 2.5.0 dengan flag.
- Jangan menambah fitur sebelum A1–A12 lulus.
- Jangan menulis `block` kalau hanya `would_block`.
- Jangan menaikkan versi untuk perubahan dokumen saja; simpan di `2.5.x`
  changelog.
- Jangan mengubah zip 2.4.1 yang sudah dirilis; build 2.5.0 terpisah.

---

## 15. Definition of Done

Sebuah revisi dianggap selesai bila:

- Perilaku nyata cocok dengan `action`/`blocked`/`would_block` di event.
- Ada test unit + integration + Windows E2E untuk fitur tersebut.
- Panel bisa membedakan `intercepted`, `heuristic`, `not_supported`.
- Tidak ada PII mentah di log/queue.
- Ada kill switch/rollback.
- Dokumentasi klaim diperbarui, termasuk batas yang belum didukung.
- Upgrade dan uninstall tidak meninggalkan policy USB/print/driver.
- `--doctor`, `--prevent-status`, `--usb-status` melaporkan keadaan sebenarnya.
- Feature flag default sesuai gate.
- `2.5.0` lulus release gate; `2.5.x` hanya bugfix/security.

---

## 16. Prioritas dan Checklist

| Prioritas | Item | Dampak | Risiko |
|---|---|---|---|
| P0 | A1–A12 trust & correctness | Kepercayaan client | Rendah |
| P0 | Browser upload guard | Gap paling terasa | Sedang |
| P0 | Outlook guard | Gap paling terasa | Sedang |
| P1 | Policy engine + exception + cumulative | Enterprise readiness | Sedang |
| P1 | Event v2 + panel UX + heartbeat | Operasional | Rendah |
| P1 | Local discovery tahap 1 | Data at rest | Sedang |
| P1 | USB per-device/encryption | Kontrol fisik | Tinggi |
| P1 | Print metadata/pre-spool | Kontrol print | Tinggi |
| P2 | File-access minifilter | Kontrol native | Tinggi |
| P2 | LAN/SMB block | Parity | Tinggi |
| P2 | Screen capture | Parity | Tinggi |
| P2 | Fingerprint/EDM | Kualitas deteksi | Tinggi |
| P2 | macOS/Linux | Platform | Tinggi |

Checklist ringkas:

- [ ] A1–A12 selesai dan lulus.
- [ ] Event v2 + `event_id` + dedup panel.
- [ ] Policy engine signed + rollback.
- [ ] Browser/Outlook shadow → enforce.
- [ ] USB per-device + encryption + cleanup.
- [ ] Print pre-spool.
- [ ] File-access minifilter.
- [ ] LAN/SMB block.
- [ ] Screen capture native.
- [ ] Local discovery/inventory.
- [ ] Fingerprint/EDM.
- [ ] Windows E2E + native signing.
- [ ] Upgrade/uninstall bersih.
- [ ] Dokumentasi klaim final.
- [ ] `2.5.0` release; `2.5.x` bugfix only.
