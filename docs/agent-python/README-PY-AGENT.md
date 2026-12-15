# Agent DLP Python — Cakra

Agent endpoint DLP dalam Python murni. Memindai enam vektor (clipboard, removable/USB,
print spool, cloud sync, network share, local watch path), mendeteksi data sensitif,
menerapkan kebijakan prevent bila diminta, dan melapor ke panel Cakra lewat
`/api/dlp/ingest` dengan antrean offline.

## Merge 2026-12-15 — referensi 2.5.0

Modul dari `CakraDlpAgent-2.5.0-windows.zip` ditambahkan ke paket 2.6.0:
`policy_engine.py`, `browser_guard.py` (+`extension/`), `outlook_guard.py`
(+`outlook-addin/`), `dlp_discovery.py`, `dlp_fingerprint.py`, `panel_api.py`,
`native/`, `REVISI.md`, `FLOW.md`, plus perbaikan `endpoint_vectors.py`
(clipboard context + USB state) dan `cakra_integrity.py` (hash-chain atomik).
Core 2.6.0 (`dlp_agent.py`, `dlp_document.py`, `cakra_shipper.py`,
`remote_agent.py`, visibility 24x7, C5 installer) tidak diturunkan ke 2.5.0.
Wiring lanjutan 2026-12-15: `dlp_agent.py` sekarang memuat
`policy_engine` (signed/local dev sesuai `policy_engine.*`), consult sebelum
legacy list tanpa melemahkan gate `strength=strong` 2.6.0; removable/USB bisa
memakai per-device native (`features.native_usb=on`) dengan fallback registry
global; C5 memasang browser native host (`extension\com.cakra.dlp.json` +
`browser_guard.cmd`) dan task `CakraDlpOutlookGuard`.

## Isi paket

| File | Fungsi |
|---|---|
| `dlp_agent.py` | Agent utama: classifier, policy, vektor, daemon, CLI |
| `cakra_shipper.py` | Transport ke panel: ingest, antrean offline terenkripsi, config pull, verifikasi playbook RS256, verifikasi TLS + pin sertifikat |
| `cakra_crypto.py` | Manajemen kunci lokal: bungkus DPAPI di Windows, fallback file 0600 di POSIX |
| `cakra_scoring.py` | Skor Siaga (S/J/P/W), aturan insiden, lookup insiden read-only untuk remote gating |
| `cakra_integrity.py` | Baseline SHA-256 file agent (`integrity.json`) dan verifikasi `--verify-integrity` |
| `cakra_canary.py` | Canary Mesh: file jebakan + registry token/hash/path |
| `cakra_chain.py` | Exfil Storyline: korelasi activity_log + visibility.db |
| `policy_engine.py` | [merge 2.5.0] PolicyEngine signed: priority, exception, cumulative window |
| `browser_guard.py` | [merge 2.5.0] Native host WebExtension + folder `extension/` |
| `outlook_guard.py` | [merge 2.5.0] Named-pipe bridge ItemSend + folder `outlook-addin/` |
| `dlp_discovery.py` | [merge 2.5.0] Inventory drive terjadwal bounded |
| `dlp_fingerprint.py` | [merge 2.5.0] SimHash near-duplicate + EDM salted hash |
| `panel_api.py` | [merge 2.5.0] Referensi panel API 2.5 (ingest/config/heartbeat/visibility) |
| `native/` | [merge 2.5.0] Helper USB/print/fs/screen user-mode |
| `endpoint_vectors.py` | Scanner 6 vektor + USB write-protect + clipboard clear + print suspend |
| `endpoint_visibility.py` | Telemetri lokal real-time: file create/modify/delete/rename, USB connect/disconnect, clipboard change/clear, process start/stop, foreground activity/idle, logon/lock/unlock |
| `visibility_agent.py` | CLI/daemon visibility; query/summary dari `visibility.db` |
| `dlp_service_windows.py` | Wrapper Windows service (pywin32), menjalankan `--daemon` |
| `remote_agent.py` | Kanal remote-assist: WS `/ws/dlp/remote/agent`, snapshot/frame/proses/koneksi/chat |
| `dlp_config.json` | Konfigurasi (panel_url + token diisi installer) |
| `Install-PythonAgent.ps1` | Installer Windows: copy, dependency, service/task DLP, task clipboard + visibility + remote |
| `Get-DlpEndpointState.ps1` | Audit read-only endpoint + ringkasan `visibility.db` |
| `Test-DlpEndpointVisibility.ps1` | Probe file/clipboard/process + query visibility |
| `Deploy-PythonVisibility.ps1` | Update visibility saja: copy file, merge config, recreate `CakraDlpVisibility` dan watchdog opsional |
| `VisibilityWatchdog.ps1` | Supervisor SYSTEM: restart visibility bila proses/heartbeat mati |
| `Test-DlpVisibilityFull.ps1` | Uji E2E file/process/activity/idle/USB/lock visibility |
| `requirements.txt` | Dependency Python |

## Instal Windows (ringkas)

Prasyarat: Windows 10/11, Python 3.10+, PowerShell sebagai Administrator.

```powershell
# dari folder hasil ekstrak zip
Set-ExecutionPolicy -Scope Process Bypass -Force
.\Install-PythonAgent.ps1 -PanelUrl "http://157.20.159.35:8080" -Token "cakra_dlp_..."

# opsi: tentukan folder yang dipantau + izinkan prevent lokal
.\Install-PythonAgent.ps1 -PanelUrl "http://157.20.159.35:8080" -Token "cakra_dlp_..." `
  -WatchPaths "C:\Users\Public\Documents","D:\Kerja" -EnablePrevent

# dengan remote-assist (token dari panel: Settings / Remote Agents)
.\Install-PythonAgent.ps1 -PanelUrl "http://157.20.159.35:8080" -Token "cakra_dlp_..." `
  -RemoteToken "eyJ...remote-agent-token..."
```

Default watch path bila tidak diberikan: `Documents`, `Desktop`, `Downloads` milik
user yang menjalankan installer, plus `C:\DLPTest`. `-EnablePrevent` menyalakan
aksi lokal, tetapi tetap hanya berjalan bila `mode` dari server = `prevent` dan
destination diizinkan.

Yang dilakukan installer:

1. Menyalin agent ke `C:\Program Files\CakraDlpAgent`.
2. `pip install -r requirements.txt` (termasuk `cryptography`, pywin32, pyperclip, pembaca dokumen, websocket-client).
3. Menulis `panel_url` + token ke `dlp_config.json`.
4. Memilih mode background otomatis:
   - Python di `C:\Program Files` / system-wide: service `DLPAgentService` (auto-start).
   - Python di profil user (`%LOCALAPPDATA%`): task `CakraDlpAgentSystem` at-logon
     dengan RunLevel Highest. LocalSystem tidak bisa memuat Python di profil user,
     jadi service akan gagal start pada setup seperti ini.
5. Membuat scheduled task `CakraDlpAgentClipboard` tiap 5 menit di sesi user
   (clipboard, folder cloud sync, dan mapped drive milik user tidak terlihat
   dari sesi SYSTEM). Config user ditulis ke `%LOCALAPPDATA%\CakraDlp\config-user.json`
   agar task tidak perlu akses tulis ke Program Files.
6. Membuat task `CakraDlpVisibility` on-logon di sesi user (RunLevel Highest)
   memakai `pythonw.exe`. Task ini menjalankan kolektor file/USB/clipboard/process/activity/user
   dan menulis `visibility.db` lokal. Task berjalan terpisah dari scanner DLP;
   kegagalan visibility tidak menghentikan inspeksi konten.
7. Membuat task `CakraDlpVisibility-Watchdog` sebagai SYSTEM untuk restart task
   `CakraDlpVisibility` bila proses/heartbeat mati. Bila script tidak ada, tahap ini dilewati.
8. Bila `-RemoteToken` diisi: membuat task `CakraDlpRemoteAgent` on-logon di sesi
   user memakai `pythonw.exe` (tanpa console). Proses ini memegang WebSocket remote
   dan meminta consent endpoint (`remote_consent: prompt`) sebelum sesi aktif;
   sesi hanya dilayani bila `incident_id` lokal terverifikasi dan skornya memenuhi
   `remote_min_incident_score`. Server minimum: agent Python 2.2.0.

Paksa mode bila perlu: `-UseTask` atau `-UseService`. `-UseService` hanya valid
untuk Python yang bisa dibaca LocalSystem (mis. `C:\Program Files\Python312`).

Uninstall:

```powershell
.\Install-PythonAgent.ps1 -Uninstall
```

## Uji manual

```powershell
# E2E visibility; cabut flashdisk dulu bila sudah terpasang
.\Test-DlpVisibilityFull.ps1 -TestUsb -UsbWaitSeconds 60
cd "C:\Program Files\CakraDlpAgent"
py dlp_agent.py --endpoint                 # scan semua vektor, kirim ke panel
py dlp_agent.py --endpoint --no-ship       # deteksi lokal saja
py dlp_agent.py --endpoint --endpoint-vector clipboard
py dlp_agent.py --daemon --interval 60     # mode service di foreground
```

Buat file uji di `data\`:

```text
NIK 3201010101900001 kartu 4532015112830366
```

Lalu cek `Detections` di panel. Event akan berisi `path`, `validators`, `data_class`,
`confidence`, `dest_type`, dan `policy`.

## Vektor dan perilaku

| Vektor | Detect | Prevent (jika destination diizinkan server & confidence >= block) |
|---|---|---|
| clipboard | lapor | clipboard dikosongkan |
| removable | lapor | USB write-protect via registry (butuh admin) |
| print | lapor | job print disuspend (pywin32) |
| cloud | lapor | file dipindah keluar folder sync ke karantina |
| network | lapor | file dipindah ke karantina (putus akses share) |
| local | lapor | - |

Prevent hanya aktif bila:
- `mode` dari server = `prevent`, dan
- `dest_type` ada di `prevent_destinations` server, atau Skor Siaga finding
  mencapai ambang `scoring.thresholds.block` untuk destination eksternal, dan
- `confidence` finding >= `confidence_block` server, dan
- installer dijalankan dengan `-EnablePrevent` (task memakai `--prevent`; service
  memakai `CAKRA_DLP_PREVENT=1`) atau CLI `--prevent`.
Tanpa itu, agent hanya melapor (default aman).

Ekstensi bukan penentu tunggal: untuk USB/cloud/network, file tanpa ekstensi
dikenal ikut dipindai dan formatnya ditebak dari magic bytes (`sniff_extension`:
PDF, RTF, OLE, ZIP/OOXML, teks). File dokumen yang terenkripsi/rusak/terlalu
besar dicatat sebagai `inspect_failed` (sekali per dedup window) dan dihitung
di `summary.uninspectable`, bukan dilewati diam-diam.

## Endpoint visibility (lokal)

Visibility mengumpulkan bukti aktivitas endpoint tanpa mengirim event baru ke
`/api/dlp/ingest`. Event visibility disimpan lokal agar classifier DLP tidak
tercemar dan server tidak perlu diubah.

```powershell
$cfg = "C:\ProgramData\CakraDlpAgent\config.json"   # service mode
# task mode: "$env:LOCALAPPDATA\CakraDlp\system\visibility.db"

py "C:\Program Files\CakraDlpAgent\visibility_agent.py" --config $cfg --summary
py "C:\Program Files\CakraDlpAgent\visibility_agent.py" --config $cfg --query file.create --since-hours 1 --json
py "C:\Program Files\CakraDlpAgent\visibility_agent.py" --config $cfg --query process.start --limit 50

# live stream event baru (Ctrl+C untuk berhenti)
py "C:\Program Files\CakraDlpAgent\visibility_agent.py" --config $cfg --follow --since-hours 0.1

# hanya aktivitas user: foreground window + idle/active
py "C:\Program Files\CakraDlpAgent\visibility_agent.py" --config $cfg --query user.activity --follow
```

Kolektor:

- `file`: watchdog + fallback polling; create/modify/delete/rename; SHA-256
  sampai 64MB; state file untuk catch-up setelah agent mati.
- `usb`: volume removable atau volume fixed di bus USB (mis. SSD/enclosure USB),
  label/serial/filesystem/capacity; connect/disconnect; file watcher otomatis untuk root USB.
- `clipboard`: perubahan/clear, hash + panjang + owner PID; isi clipboard tidak
  disimpan.
- `process`: psutil polling 1s; start/stop, command line, publisher, session.
- `activity`: foreground window polling 2s; `user.activity` saat window berubah,
  plus `user.idle`/`user.active` setelah 60 detik tanpa input. Title window bisa
  dimatikan lewat `user_capture_titles=false`.
- `user`: Security log 4624/4625/4634/4647/4648/4672/4688/4689/4800/4801;
  logon/logoff/lock/unlock/network/remote/privilege/process create-exit.
  Collector menyalakan audit policy Logon + Other Logon/Logoff lewat `auditpol`
  saat start (bisa dimatikan dengan `user_enable_audit_policy=false`).

Default retention 30 hari / 500.000 event. `visibility.db` berada di
`agent_state_dir` (service: `C:\ProgramData\CakraDlpAgent`; task:
`%LOCALAPPDATA%\CakraDlp\system`).

`ship_to_server` sengaja `false`. Untuk menampilkan visibility di panel, perlu
route server read-only terpisah dan token khusus; jangan mengirim event
visibility sebagai event DLP.

Update visibility tanpa menghentikan scanner DLP:

```powershell
.\Deploy-PythonVisibility.ps1
```

Uji cepat di endpoint:

```powershell
cd "C:\Program Files\CakraDlpAgent"
powershell -ExecutionPolicy Bypass -File .\Test-DlpEndpointVisibility.ps1
```

## Canary Mesh dan Exfil Storyline

`cakra_canary.py` membuat file jebakan sintetis dengan token unik
`CAKRA-CANARY-<12hex>`. Registry berada di `state/canary_registry.json`; file
default ada di `data/canary`. Buat ulang dengan:

```powershell
python dlp_agent.py --canary-init --canary-count 3
```

Canary dicocokkan lewat token di teks, SHA-256 file, atau path. Temuan canary
langsung menjadi insiden skor 100 (validator `canary`) dan tetap tercatat saat
mode detect; mode prevent memblokir kanal eksternal yang diizinkan server.

2.4.0 menambahkan:

- jumlah canary sampai `canary.max_files` (default 50), bukan hanya 4 nama
  default; file tambahan tetap masuk registry;
- `canary.rotate_days` (default 30) mengabaikan entri kedaluwarsa saat load;
- `canary.repeat_hours` (default 1) mencegah alert canary yang sama setiap
  siklus scan;
- folder canary dipindai tanpa whitelist ekstensi, jadi canary yang di-rename
  ke `.dat` tetap tertangkap lewat token;
- `canary.hash_scan=false` (default) memakai path/token lebih dulu; set `true`
  bila ingin hash SHA-256 semua kandidat (lebih mahal);
- `--doctor` menampilkan health registry canary (ok/missing/empty/error).

Registry ditulis dengan permission `0600` di POSIX. `--canary-init` tidak
menghapus file lama; entri yang sudah lewat `expires_at` tidak lagi aktif.
Config lama tanpa section `canary` tidak mengaktifkan canary sampai operator
menambahkan section tersebut.

2.4.1 membuat decoy lebih realistis: isi file tidak lagi menyebut "canary",
nama file tambahan memakai pola arsip bisnis, dan `canary.token_prefix` bisa
diganti (mis. `FIN-`). Token lama `CAKRA-CANARY-*` tetap dikenali agar
registry lama tidak mati setelah upgrade.

`cakra_chain.py` membaca `activity_log` + `visibility.db` dalam window
`chain.window_seconds` (default 900 detik). Rantai yang dicatat:

1. file sensitif disentuh/dibuka (label Rahasia/Sangat Rahasia atau skor >= 55),
2. file/arsip staging dibuat atau proses arsip terlihat (7z/WinRAR/tar/dll.),
3. tujuan eksternal terlihat (USB/upload/email/print/clipboard).

Rantai disimpan sebagai channel `chain`, `detected_types=chain`, dan
`chain_id=CHAIN-<16hex>`; event ke panel membawa `chain_stages` dan
`parent_incident_id`. Baris chain memakai `incident_id` induk sehingga satu
exfil tidak dihitung dua kali. Rantai tanpa tahap staging tidak dibuat, dan
telemetri user berbeda tidak digabung.

2.4.0 menambahkan `chain.include_direct` (default `false`) untuk membuat rantai
2 tahap pada upload langsung; `chain.staging_same_dir` (default `true`) agar
arsip bernama netral di folder sumber tetap dikenali; serta batas
`max_activity_events` / `max_visibility_events` / `max_sensitive_events`.
Jika `visibility.db` tidak ada/terkunci, `run_endpoint()` mengembalikan
`chain_status` degraded, menulis event `telemetry_gap`, dan `--doctor`
menampilkan WARN `chain_visibility`. Config lama tanpa section `chain` membuat
fitur chain tetap nonaktif sampai operator opt-in.

2.4.1 memakai `chain.cloud_titles`: event `user.activity`/`process.start` yang
judulnya mengandung Gmail/Drive/Dropbox/ChatGPT/dsb. setelah tahap staging
dicatat sebagai tujuan `upload_web`. Ini inferensi dari telemetry foreground,
bukan intercept payload HTTPS.

## Audit DB hash-chain (2.4.1)

`activity_log` dimigrasi dengan kolom `prev_hash` dan `row_hash`. Setiap
`write_log()` menghitung:

```text
row_hash = SHA256(prev_hash || NUL || canonical_json(row_fields))
```

`cakra_integrity.verify_activity_chain(conn)` memverifikasi seluruh baris yang
sudah ber-hash; baris lama tanpa hash dilaporkan `legacy`. `--doctor` menambah
`activity_chain` (PASS/WARN/FAIL). Nonaktifkan hanya untuk kompatibilitas
dengan `activity_hash_chain=false`.

## Dokumen terenkripsi fail-closed (2.4.1)

Sniffing dokumen membedakan OOXML terenkripsi (signature OLE2 dengan ekstensi
`.docx/.xlsx/.pptx`) dari file legacy `.doc`; statusnya `encrypted_or_error`.
Di mode `prevent`, `block_encrypted_docs=true` membuat dokumen seperti ini
diblock pada kanal yang punya aksi lokal (USB/clipboard/print/cloud/network)
dan dicatat sebagai insiden. Status rusak/`missing_library` tetap dicatat
`inspect_failed`, bukan diblokir.

## Remote assist

Prasyarat: remote assist aktif di server (`ENABLE_REMOTE_ASSIST=true`) dan agent
sudah diprovisikan di panel (Remote Agents) sehingga punya `remote_token`.

```powershell
# cek koneksi + hello dari server
py "C:\Program Files\CakraDlpAgent\remote_agent.py" --config "$env:LOCALAPPDATA\CakraDlp\config-user.json" --check

# jalankan foreground untuk debugging (biasanya dijalankan task pythonw)
py "C:\Program Files\CakraDlpAgent\remote_agent.py" --config "$env:LOCALAPPDATA\CakraDlp\config-user.json"
```

Yang ditangani: `snapshot`, `frame` (JPEG live), `processes`, `connections`, `chat`.
Consent memunculkan dialog di endpoint; chat tetap silent.
Tidak ada shell, transfer file, inject input, atau akses filesystem arbitrer.
Reconnect otomatis dengan backoff; ping tiap 25 detik; satu instance per sesi
lewat mutex/lock.

Di panel: buka `http://157.20.159.35:8080/remote.html`, pilih agent, buat sesi.
Endpoint menampilkan dialog consent berisi admin, tujuan, incident ID, dan 8 karakter
pertama session ID. Sesi baru `active` setelah endpoint menekan Ya. `remote_consent`
di config: `prompt` (default), `auto` (uji tanpa dialog), atau `deny` (uji penolakan).

Remote gating berbasis insiden (default aktif):

- Sesi wajib membawa `incident_id` dari event berisiko tinggi yang tercatat lokal
  (`activity_log.incident_id`). Agent memverifikasi lewat `cakra_scoring.verify_incident`
  ke DB aktivitas (`remote_incident_db` atau `actions_config.log_db_path`).
- Ditolak bila insiden tidak ada (`incident_not_found`), tidak ditandai insiden
  (`incident_not_flagged`), atau skornya di bawah `remote_min_incident_score`
  (default 70, `incident_score_low`). Tanpa `incident_id` → `incident_required`.
- `remote_allow_legacy=true` hanya untuk panel lama yang belum mengirim `incident_id`;
  `remote_require_incident=false` mematikan gating (tidak disarankan).
- Command yang datang sebelum sesi diterima lokal dijawab error
  `session belum diotorisasi (incident gate)`; agent tetap mendengarkan sesi baru.
- Bila scan insiden ditulis oleh daemon service ke DB mesin, set
  `remote_incident_db` ke `C:\ProgramData\CakraDlpAgent\activity.db`; default
  mengikuti `actions_config.log_db_path` pada config user.

Saat command pertama diterima (termasuk snapshot/chat), endpoint menampilkan
notifikasi informasi 8 detik: admin, tujuan, dan 8 karakter pertama session ID.
Notifikasi dikirim setelah hasil command agar snapshot pertama tidak tertutup
popup, tampil sekali per sesi, bukan dialog consent (consent sudah
ditangani sebelum sesi aktif), dan tidak menghentikan sesi. Matikan dengan
`"remote_alert": false` di config.

## Sinkronisasi server

Agent menarik `GET /api/dlp/agent/config` tiap `--config-refresh` detik:

- `mode` server menimpa mode lokal.
- `confidence_min`, `confidence_block`, `risk_min`, `volume_hits` disimpan di `server_policy`.
- `prevent_destinations` / `report_destinations` menentukan aksi.
- Playbook hanya diterapkan bila tanda tangan RS256 (PKCS#1 v1.5 + SHA-256) valid;
  payload yang dimodifikasi ditolak (fail closed).

## Offline queue

Event yang gagal terkirim masuk `state/queue.jsonl` (rotasi pada `queue_max_mb`).
Antrean dienkripsi Fernet (`enc:` prefix) dengan kunci `state/queue.key` yang
dibungkus DPAPI di Windows; baris lama tanpa prefix tetap terbaca. `flush()`
mengirim ulang saat panel kembali; daemon memanggil flush tiap siklus.
Dedup `state/dedup.json` mencegah event sama terkirim berulang dalam `dedup_hours`.

## Skor Siaga dan insiden
Setiap temuan dihitung dengan `Skor = 0.40*S + 0.25*J + 0.20*P + 0.15*W`:

- `S` sensivitas label (`Publik 0 / Internal 30 / Rahasia 70 / Sangat Rahasia 100`)
  plus bonus 10 per validator PII, cap 100.
- `J` risiko tujuan (`network/local 10`, `document 20`, `print 40`, `clipboard 50`,
  `email_eksternal/upload_web 60`, `usb 80`, `cloud 90`).
- `P` profil user: 20 per insiden dalam 30 hari (atau `profile_overrides`).
- `W` waktu: 10 dalam jam kerja, 60 di luar jam, 80 weekend/hari libur.

Ambang aksi: `monitor 0`, `warn 30` (peringatkan), `justify 55` (minta
justifikasi), `block 75`. Insiden dicatat bila skor >= `incident_min_score`
(default 55) atau bila aksi blokir disarankan dan `incident_on_block=true`.
Event server membawa `risk_score`, `risk_breakdown`, `recommended_action`,
`risk_reasons`, `incident`, dan `incident_id`.

## Integritas file agent

Installer menulis `integrity.json` berisi SHA-256 setiap file agent. Verifikasi:

```powershell
py "C:\Program Files\CakraDlpAgent\dlp_agent.py" --verify-integrity
```

Agent juga memverifikasi baseline saat start bila `integrity.json` ada dan
`integrity_enforce=true` (default); file berubah/hilang = start ditolak (exit 3).
Exit 0 = cocok, exit 3 = ada file berubah/hilang. Ini tamper-evidence, bukan
pengganti code signing; ACL Program Files (SYSTEM/Administrators) tetap barrier
utama. Deploy ulang (`Deploy-PythonDocumentFix.ps1`) me-refresh baseline.

## Konfigurasi penting

```json
{
  "panel_url": "http://157.20.159.35:8080",
  "dlp_token": "cakra_dlp_...",
  "mode": "detect",
  "verify_tls": true,
  "tls_ca_file": "",
  "tls_pin_sha256": "",
  "dedup_hours": 24,
  "ship_timeout_seconds": 20,
  "queue_max_mb": 20,
  "agent_state_dir": "./state",
  "watch_paths": ["./data"],
  "cloud_paths": [],
  "network_paths": [],
  "remote_require_incident": true,
  "remote_min_incident_score": 70,
  "canary": {"enabled": true, "directory": "./data/canary",
              "hash_scan": false, "repeat_hours": 1, "rotate_days": 30,
              "max_files": 50},
  "chain": {"enabled": true, "window_seconds": 900, "lookback_seconds": 3600,
             "include_direct": false, "staging_same_dir": true,
             "max_activity_events": 5000, "max_visibility_events": 10000,
             "max_sensitive_events": 2000}
}
```

`panel_url` kosong = mode standalone (tidak mengirim ke server).
Token harus token channel `endpoint` dari panel (Settings → DLP tokens).
`verify_tls` default `true`; untuk panel HTTPS dengan CA internal isi `tls_ca_file`,
atau kunci sertifikat panel dengan `tls_pin_sha256` (64 hex). `verify_tls=false`
hanya untuk lab dan akan menulis peringatan ke log.

## Catatan operasional

- Jika memakai mode service, proses berjalan sebagai LocalSystem dan tidak bisa
  membaca clipboard user; task clipboard terpisah menangani vektor itu.
- Pada mode scheduled task, daemon DLP berjalan sebagai user yang sama dengan
  RunLevel Highest. Task clipboard dan remote berjalan Limited agar melihat
  clipboard/desktop sesi user.
- Python yang di-install per-user (`%LOCALAPPDATA%\Python`) tidak bisa dipakai
  service LocalSystem. Installer otomatis memakai task; jangan paksa `-UseService`.
- Print suspend dan USB write-protect butuh hak Administrator (service/task Highest).
- `python-docx`, `pdfplumber`, `openpyxl` diperlukan untuk membaca `.docx/.pdf/.xlsx`;
  tanpa itu file tersebut dicatat `inspect_failed status=missing_library`.
- DB aktivitas memakai WAL + `busy_timeout`; `activity_retention_days` (default
  180) memangkas log lama sekali sehari agar DB tidak tumbuh tanpa batas.
- Service berjalan sebagai LocalSystem; nama user untuk skor/log diambil dari
  sesi console aktif (WTS), bukan `SYSTEM`.
- `watchdog` internal diperlukan untuk visibility file real-time; tanpa itu kolektor
  memakai polling 120 detik. Task `CakraDlpVisibility-Watchdog` adalah supervisor
  terpisah dan hanya memasang ulang task visibility, bukan mengubah konfigurasi DLP.
  Mode DLP `--endpoint/--daemon` tidak membutuhkannya.
- Panel HTTP mengirim token plaintext; batasi akses jaringan ke host tepercaya.
