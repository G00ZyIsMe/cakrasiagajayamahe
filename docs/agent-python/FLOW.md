# FLOW.md — Cakra Siaga DLP Agent 2.5.0

Dokumen ini menggantikan `FLOW-2.4.1.md`. Isinya peta runtime lengkap 2.5.0:
boot, trust boundary, pipeline `run_endpoint()` dengan policy engine + action
truthfulness, guard browser/Outlook, native device control, panel API, chain
detector, shipper, remote assist, visibility, dan degradasi.

Konvensi: status aksi memakai vocabulary event v2 —
`report | would_block | blocked_local | blocked_preop | inspect_failed`.
`action=block` hanya berarti aksi OS benar-benar dieksekusi.

---

## 1. Peta Runtime

```
+----------------------------- agent (pythonw, per-user + SYSTEM service) ----+
|                                                                             |
|  CLI / service / tasks                                                      |
|   |                                                                         |
|   v                                                                         |
|  DLPAgent                                                                   |
|   |-- ContentInspector   (dlp_document.py)                                  |
|   |-- DataClassifier                                                        |
|   |-- SignedPolicyEngine (policy_engine.py)   <-- wired 2.5                 |
|   |-- ScoringEngine      (cakra_scoring.py)                                 |
|   |-- ActionHandler        (quarantine / encrypt)                           |
|   |-- EndpointControl    (legacy block lists, fallback)                     |
|   |-- OSEndpointEnforcer (global USB write-protect, fallback)               |
|   |-- CanaryRegistry     (cakra_canary.py)                                  |
|   |-- ChainDetector      (cakra_chain.py)                                   |
|   |-- CakraShipper       (cakra_shipper.py) -> panel                        |
|   |-- DiscoveryScanner   (dlp_discovery.py)  --discover                     |
|   |-- FingerprintIndex   (dlp_fingerprint.py)                               |
|                                                                             |
|  vectors (endpoint_vectors.py):                                             |
|   clipboard | removable | print | cloud | network | document | local        |
|                                                                             |
|  guards (proses terpisah, feature-flagged):                                 |
|   browser_guard.py  <stdio>  extension/ (Chrome/Edge/Firefox)               |
|   outlook_guard.py  <pipe>   outlook-addin/ (ItemSend)                      |
|                                                                             |
|  native (native/, feature-flagged):                                         |
|   usb_devices.py   per-device enum (WMI/SetupAPI) + IOCTL read-only/offline |
|   print_guard.py   spool-entry cancel + XPSDrv driver spec                  |
|   fs_guard.py      reactive watchdog + minifilter spec                      |
|   screen_guard.py  own-window exclusion + capture-tool audit                |
+-----------------------------------------------------------------------------+
        |                                        ^
        v                                        |
  panel_api.py (FastAPI) ------------------------+
   POST /api/dlp/ingest        (dedup event_id)
   GET  /api/dlp/agent/config  (policy payload, RS256-signed)
   POST /api/dlp/agent/heartbeat
   GET  /api/dlp/visibility    (token read-only terpisah)
   POST /api/dlp/quarantine/restore
   GET  /api/dlp/agents
        |
        v
   cakra_panel.db (SQLite/WAL): events, agents, visibility, quarantine_restore
```

Boundary kepercayaan:

- **Agent -> panel**: `X-DLP-Token` + TLS pin (bila diisi). Visibility dibaca
  dengan token terpisah (`X-Visibility-Token`).
- **Panel -> agent**: policy hanya diterapkan bila payload RS256 valid
  (`verify_policy_set`); signature invalid -> fail closed (policy lokal/lama
  tetap dipakai).
- **Browser extension -> host**: native messaging; host membatasi ukuran frame
  dan origin extension.
- **Outlook add-in -> bridge**: named pipe ACL ke user saja.
- **Aksi OS**: hanya berjalan saat `mode=prevent` + `--prevent` + confidence
  >= `confidence_block`, dan statusnya dilaporkan apa adanya
  (`applied|denied|failed|not_applicable`).

---

## 2. Boot dan Trust Boundary

Urutan start (`main()`):

1. `--verify-integrity` / `--doctor` / `--version` / status commands
   (`--prevent-status`, `--usb-status`, `--usb-list`, `--restore-quarantine`)
   berjalan lebih dulu, tanpa membangun agent.
2. Integrity gate: bila `integrity.json` ada dan file berubah -> exit 3
   (fail closed). Sumber dev tanpa manifest -> lanjut.
3. `load_config()` -> schema 2 (legacy keys tetap dibaca).
4. `init_db()` -> SQLite WAL + migrasi kolom + tabel `chain_head`.
5. Komponen inti: inspector, classifier, legacy policy, **signed policy
   engine** (`_reload_policy_engine`), action handler, scoring, shipper,
   canary, chain.
6. Vectors dibangun; `UsbWriteProtect.set_state_path(state_dir)`.
7. Mode berjalan: `--endpoint`, `--daemon`, `--clipboard-watch`,
   `--discover`, atau guard process.

Trust boundary spesifik 2.5:

- Policy engine dibangun **setelah** `state_dir` ada (butuh cumulative DB).
- Signed payload dari panel diverifikasi sebelum dipakai; unsigned local
  policies hanya diizinkan bila `policy_engine.allow_unsigned_local=true`
  (mode pengembangan, terdokumentasi).
- Canary dan chain dimatikan otomatis bila modulnya tidak ada; agent tetap
  berjalan.

---

## 3. Pipeline Utama `run_endpoint()`

```mermaid
sequenceDiagram
    participant D as run_daemon
    participant R as run_endpoint
    participant V as Vector scanner
    participant C as CanaryRegistry
    participant X as ContentInspector
    participant PE as SignedPolicyEngine
    participant S as ScoringEngine
    participant L as _apply_local_prevent
    participant DB as activity.db
    participant SH as CakraShipper
    participant P as panel_api

    D->>R: scan vectors
    R->>V: candidates()
    V-->>R: path/text/dest_type/destination
    R->>R: exclude + size + allowlist
    R->>C: match(path, text, hash)
    alt canary hit
        R->>S: score=100 + incident
        R->>R: policy_action (prevent + is_allowed)
        R->>L: apply (only if policy_action=block)
        L-->>R: status applied|denied|failed
        R->>DB: write_log(effective_action, hash-chain)
        R->>SH: build_event(vector, coverage, blocked, would_block)
    else normal text
        R->>X: inspect_rich(text)
        X-->>R: verdict/validators/confidence
        R->>S: evaluate(S,J,P,W)
        R->>PE: _policy_decision(label,vector,user,path,dest,score,conf)
        alt engine has rule
            PE-->>R: PolicyDecision(action/exception/cumulative)
            R->>R: policy_action = block|report (policy:<id>)
        else engine no_match / disabled
            R->>R: legacy endpoint_control lists
        end
        R->>L: apply (only if policy_action=block + conf ok)
        L-->>R: status
        R->>R: effective_action = blocked_local | would_block | report
        R->>DB: write_log(effective_action, hash-chain)
        R->>SH: build_event(policy_action/local_action/effective_action/...)
    else uninspectable document
        R->>X: document_status(path)
        alt encrypted + prevent + eligible
            R->>L: apply -> blocked_local | would_block
            R->>SH: build_event(endpoint-encrypted-doc)  <-- 2.5: ke panel
        else
            R->>DB: inspect_failed
        end
    end
    R->>R: ChainDetector.detect()
    R->>SH: enqueue(batch)  (event_id per event)
    SH->>P: POST /api/dlp/ingest (batch_id)
    P-->>SH: accepted/deduped
```

### 3.1 Action truthfulness (A2)

Tiga konsep terpisah dan tidak pernah dicampur:

| Field | Arti | Sumber |
|---|---|---|
| `policy_action` | `report` atau `block` — apa yang policy minta | policy engine / legacy lists / score threshold |
| `local_action` | `applied` / `denied` / `failed` / `not_applicable` / `not_attempted` | `_apply_local_prevent` |
| `effective_action` | `report` / `would_block` / `blocked_local` / `blocked_preop` | kombinasi keduanya |

Aturan keras:

- `action=block` di event **hanya** bila `local_action=applied`.
- `policy_action=block` tanpa eksekusi (detect mode, label di luar daftar,
  `--prevent` off) -> `effective_action=would_block`, `blocked=false`.
- `write_log(action_taken=effective_action)` — log lokal jujur seperti event.

### 3.2 SignedPolicyEngine di dalam loop

`_policy_decision()` dipanggil untuk setiap finding normal **sebelum** legacy
`endpoint_control` dievaluasi:

- Engine menemukan rule -> keputusan engine dipakai; `rule_name =
  "policy:<policy_id>"`; event membawa `policy_id`, `policy_version`,
  `exception_id`, `cumulative_hits`, `policy_reason`.
- Engine menjawab `no_match` -> fallback ke legacy lists (engine tidak boleh
  melemahkan policy lama).
- Engine `None` (disabled / signature invalid / tanpa rules) -> fallback.

Cumulative/drip: counter per `(user, policy_id, vector)` di
`state/cumulative.db`; window/hit dari policy; window habis -> counter lama
dihapus.

### 3.3 Vektor dan bentuk kandidat

Tidak berubah dari 2.4.1: clipboard, removable, print, cloud, network,
document, local — dengan dua perbaikan:

- Clipboard candidate membawa konteks (sequence number + foreground
  app/title) via `ClipboardScanner.context()` — tanpa menyimpan isi.
- Channel scoring jujur: `cloud -> cloud` (J=90), `network -> network`;
  `upload_web`/`email_eksternal` hanya dipakai guard browser/Outlook.

### 3.4 Guard channels (proses terpisah)

Browser dan Outlook tidak berjalan di dalam `run_endpoint`; mereka guard
tersendiri yang memakai inspector yang sama:

- **Browser**: extension -> `background.js` -> native messaging ->
  `browser_guard.py` -> `ContentInspector` -> `allow|block|justify|
  audit_only`. Event yang di-block akan masuk event flow dengan
  `vector=browser`, `coverage=intercepted`, `channel=upload_web`.
- **Outlook**: add-in `ItemSend` -> named pipe -> `outlook_guard.py` ->
  inspector -> cancel atau lanjut. `vector=email`, `coverage=intercepted`,
  `channel=email_eksternal`.

Guard down -> extension/add-in menjawab `audit_only` dengan alasan
`native_host_unavailable`, dan heartbeat melaporkan `browser_guard_missing` /
`outlook_guard_missing`. Tidak ada klaim block saat guard mati.

### 3.5 Native device control

`_apply_local_prevent` untuk `removable`:

```
features.native_usb == "on" ?
   yes -> enumerate_usb_devices() (WMI, fallback SetupAPI)
          device untuk drive tujuan ketemu ?
             yes -> apply_device_policy(device, "read_only")   [IOCTL per-disk]
             no  -> UsbWriteProtect.set(True)                  [global fallback]
   no  -> UsbWriteProtect.set(True)
```

`IOCTL_DISK_SET_DISK_ATTRIBUTES` menandai physical drive read-only per-disk;
`IOCTL_VOLUME_OFFLINE` melepas volume dari namespace sampai dibawa online lagi.
Keduanya reversible dan dicatat di `state/usb_state.json`. Enkripsi
device-level dinyatakan `not_supported` — enkripsi tetap per-file (Fernet).

Print: `PrintGuard` (native/print_guard.py) menangkap job saat spool-entry
dan `JOB_CONTROL_CANCEL`; status intercept jujur `spool_entry`, bukan
`pre_spool`.

File access: `FileAccessWatchdog` meng-karantina file sensitif begitu mendarat
di folder tujuan; status `reactive_watchdog`, bukan pre-op.

Screen: `protect_own_window()` (WDA_EXCLUDEFROMCAPTURE) + audit proses
capture-tool; block OS-level = `not_supported`.

---

## 4. Chain Detector

Tidak berubah mekanismenya: korelasi `activity_log` + `visibility.db` menjadi
rantai staging -> exfil. Event chain dikirim dengan `parent_incident_id`,
`chain_stages`, `chain_stage_count`. Perubahan 2.5: chain events ikut event v2
(`event_id`, `vector=chain`, `coverage=heuristic`).

---

## 5. Shipper, Antrean, dan Heartbeat

- Setiap event mendapat `event_id` (UUID) dan `agent_id` (UUID stabil per
  instalasi, `state/agent.id`); `batch_id` per flush.
- Antrean offline tetap JSONL terenkripsi Fernet; retry memakai `event_id`
  yang sama, sehingga panel bisa dedup.
- Daemon mengirim heartbeat per `config_refresh`:
  `POST /api/dlp/agent/heartbeat` dengan mode, guard health, policy version,
  queue stats, config hash. Kegagalan route (404 pada panel lama) non-fatal.
- `apply_server_config()` tetap fail closed terhadap signature playbook.

---

## 6. Panel API (panel_api.py)

Server referensi untuk kontrak 2.5:

| Endpoint | Fungsi | Catatan |
|---|---|---|
| `POST /api/dlp/ingest` | terima batch event | PK `event_id` -> dedup; balas `{accepted, deduped, batch_id}` |
| `GET /api/dlp/agent/config` | kirim policy | `playbook_payload`+`playbook_signature`+`playbook_pubkey` bila kunci penandatangan terpasang |
| `POST /api/dlp/agent/heartbeat` | inventory agent | upsert per `agent_id` |
| `GET /api/dlp/visibility` | baca visibility | token terpisah, read-only |
| `POST /api/dlp/quarantine/restore` | approval restore | audit `approver`, `approved`, `note` |
| `GET /api/dlp/agents` | daftar agent | host/user/version/mode/guards/queue/last_seen |

Storage: `cakra_panel.db` (SQLite WAL). Self-test: heartbeat -> ingest ->
dedup -> agents -> visibility token separation -> bad-token 401.

---

## 7. Remote Assist Gate

Tidak berubah: view-only, gate `incident required + score >=
remote_min_incident_score (>=70)` + consent. Tidak ada remote control.

## 8. Visibility Collector

Tidak berubah mekanismenya; tetap telemetry-only (tidak pernah menulis
sebagai event DLP). 2.5 menambah token pembaca terpisah di panel.

## 9. Degradasi dan Fail-Closed

| Kondisi | Perilaku |
|---|---|
| Policy signature invalid | engine tidak dibangun dari payload itu; legacy lists tetap aktif; log `[policy] signature INVALID` |
| Browser host mati | extension menjawab `audit_only` + alasan; heartbeat `browser_guard_missing` |
| Outlook bridge mati | add-in tidak membatalkan send (fail visible via heartbeat); tidak pernah klaim block |
| Native USB flag on tapi device tidak ketemu | fallback registry global, `detail` menyebut "global" |
| `usb_state.json` menunjukkan policy bukan milik agent | `--usb-unblock` menolak (exit 3) |
| Queue penuh | rotasi separuh terlama; heartbeat melaporkan `dropped_events` bila ada |
| Panel down | event antre terenkripsi; heartbeat gagal non-fatal |
| Integrity mismatch | agent menolak start (exit 3) |

## 10. Batas Teknis 2.5.0 (tidak diklaim)

- Block **pre-operation sejati** (minifilter FS, print filter XPSDrv) butuh
  driver signed/WHQL; spec lengkap di `native/fs_guard.py` dan
  `native/print_guard.py`. User-mode Python tidak bisa mendaftarkan filter.
- Screen capture OS-level (PrintScreen/DXGI) `not_supported`.
- USB device-level encryption `not_supported` (file-level Fernet jalan).
- Browser guard hanya file picker/drop/paste; tidak ada MITM/TLS break.
- Native modules belum diuji di Windows nyata pada mesin ini (Linux dev box);
  IOCTL path dikompilasi dan diuji bentuk-statusnya, bukan efek perangkatnya.

## 11. Peta File

| File | Peran 2.5 |
|---|---|
| `dlp_agent.py` | orkestrasi; policy engine wired; action truthfulness; CLI |
| `policy_engine.py` | signed rules, exception, cumulative |
| `cakra_shipper.py` | event v2, queue, heartbeat |
| `cakra_integrity.py` | baseline + chain_head atomik |
| `browser_guard.py`, `extension/` | guard browser |
| `outlook_guard.py`, `outlook-addin/` | guard email |
| `native/usb_devices.py` | enumerasi + IOCTL per-device |
| `native/print_guard.py` | spool-entry cancel + driver spec |
| `native/fs_guard.py` | watchdog + minifilter spec |
| `native/screen_guard.py` | own-window exclusion + audit |
| `dlp_discovery.py`, `dlp_fingerprint.py` | inventory + SimHash/EDM |
| `panel_api.py` | panel referensi (ingest/config/heartbeat/visibility/restore/agents) |
| `Install-PythonAgent.ps1` | pasang guards, clipboard `--prevent`, status native |

## 12. Ringkasan Satu Baris

2.5.0 mengubah fondasi (kejujuran aksi, event v2, chain atomik, policy
signed yang tersambung ke loop), menambah guard browser/Outlook dan kontrol
USB per-device via IOCTL, panel API dengan dedup + heartbeat, dan menyatakan
batas pre-operation secara eksplisit — enforcement score 4.5 -> 6.9 vs
Forcepoint 8.9, visibility/content setara.
