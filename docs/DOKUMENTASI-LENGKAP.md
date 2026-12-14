# CAKRA SIAGA — Dokumentasi Lengkap

**Versi dokumen:** 1.0
**Rilis kode:** `v0.9-finalist` (commit terakhir: UI/nav + cache-bust)
**Tanggal:** 8 November 2026
**Kategori:** Defensive Shield + Core Infrastructure — Kartika Cyber Hackathon 2026 (PUSSIBERAD × CODEPOLITAN)
**Basis kode:** `/home/glorys/.opencode/bin/GarudaOpsec/GarudaOpsec`

---

## Daftar Isi

1. [Ringkasan Eksekutif](#1-ringkasan-eksekutif)
2. [Masalah yang Diselesaikan](#2-masalah-yang-diselesaikan)
3. [Prinsip Desain](#3-prinsip-desain)
4. [Arsitektur Sistem](#4-arsitektur-sistem)
5. [Tech Stack & Skala](#5-tech-stack--skala)
6. [Struktur Repositori](#6-struktur-repositori)
7. [Referensi Modul Inti](#7-referensi-modul-inti)
8. [Pipeline 4-Agent](#8-pipeline-4-agent)
9. [Autentikasi, RBAC, dan Audit](#9-autentikasi-rbac-dan-audit)
10. [Fleet, Vault, dan Terminal](#10-fleet-vault-dan-terminal)
11. [EDR — Endpoint Detection & Response](#11-edr--endpoint-detection--response)
12. [SIEM — Ingest, Indeks, Insiden](#12-siem--ingest-indeks-insiden)
13. [Detection Engineering](#13-detection-engineering)
14. [SOAR — Otomasi dengan Rem](#14-soar--otomasi-dengan-rem)
15. [Threat Hunting](#15-threat-hunting)
16. [Case Management](#16-case-management)
17. [UEBA](#17-ueba)
18. [Deception](#18-deception)
19. [OT / ICS Monitoring](#19-ot--ics-monitoring)
20. [Source Health](#20-source-health)
21. [Vulnerability Management](#21-vulnerability-management)
22. [Threat Intel, MISP, STIX, Radar](#22-threat-intel-misp-stix-radar)
23. [Malware Sandbox](#23-malware-sandbox)
24. [C2 Lab](#24-c2-lab)
25. [Identity / LDAP](#25-identity--ldap)
26. [Antarmuka Web](#26-antarmuka-web)
27. [Referensi API](#27-referensi-api)
28. [Model Data](#28-model-data)
29. [Konfigurasi](#29-konfigurasi)
30. [Deployment & Operasi](#30-deployment--operasi)
31. [Runbook Operasional](#31-runbook-operasional)
32. [Testing & QA](#32-testing--qa)
33. [Model Keamanan](#33-model-keamanan)
34. [Batasan & Roadmap](#34-batasan--roadmap)
35. [Troubleshooting](#35-troubleshooting)
36. [Glosarium](#36-glosarium)
37. [Indeks Bukti](#37-indeks-bukti)

---

## 1. Ringkasan Eksekutif

CAKRA SIAGA adalah **control plane SecOps defensif terintegrasi** yang menggabungkan
deteksi endpoint (EDR), korelasi log (SIEM), orkestrasi respons (SOAR), threat hunting,
manajemen kasus, analitik perilaku (UEBA), deception, pemantauan OT/ICS, manajemen
kerentanan, dan pelaporan — dalam satu panel dengan **kendali manusia (HITL)** dan
**scope-lock ROE di kode**.

Sistem ini adalah *rebuild hardened* dari GarudaSecOps, menggabungkan praktik terbaik
dari TERMOS (vault kredensial, known-host SSH) dan sisi defensif shb (web terminal,
fleet grid). Semua kapabilitas ofensif yang tidak perlu untuk demo defensif tidak
dibawa ke pipeline utama; subsistem C2 hanya ada sebagai **lab pengujian deteksi**
yang terpisah dan ter-scope.

### Snapshot angka

| Metrik | Nilai |
|---|---|
| Route HTTP | **163** |
| Tabel SQLite | **51** |
| Template web | **11** |
| Tampilan halaman | **14** (+ dokumen `/report`) |
| Detection rule native | **17** |
| Detection rule Sigma | **6** |
| Total rule | **23** |
| MITRE ATT&CK | **13/14 taktik**, **23 teknik** |
| E2E check | **58/58 lulus** (~3–6 detik) |
| Unit test | **28/28 lulus** |
| FP corpus | **301 event → 0 detection** |
| Load test | **100.000 event, 0 hilang, 0 error** (609,7 s) |
| Clean install | **98 detik** (target < 5 menit) |

### Posisi

CAKRA SIAGA bukan pengganti Splunk/Elastic untuk skala enterprise. Posisinya adalah
**SOC-in-a-box** yang bisa hidup offline, deterministik untuk demo, diaudit, dan
aman dijalankan di bawah ROE — cocok untuk satuan, lab, atau lingkungan terbatas
yang butuh alur *detect → decide → act → prove* tanpa membangun tumpukan tool
terpisah.

---

## 2. Masalah yang Diselesaikan

| Masalah | Dampak | Pendekatan CAKRA SIAGA |
|---|---|---|
| Tool terfragmentasi (EDR, SIEM, SOAR, ticketing terpisah) | Operator kehilangan konteks, MTTR tinggi | Satu panel, satu database, satu audit trail |
| Alert fatigue | Alert banjir, tim mengabaikan sinyal | Dedup/cooldown, allowlist, ambang ketat, korpus FP |
| Otomasi tanpa rem | Aksi destruktif tak sengaja | HITL: aksi berisiko `pending` sampai disetujui |
| Target di luar wewenang | Pelanggaran ROE | `scope.enforce()` menolak + audit `SCOPE_VIOLATION` |
| Kredensial plaintext | DB bocor = kunci bocor | Vault Argon2id→HKDF→XChaCha20 |
| SSH tanpa verifikasi host | MITM | TOFU host-key pinning; perubahan key = tolak |
| LLM menjadi pengemudi | Demo mati saat provider down | LLM = analis; fallback rules-only |
| Tidak ada bukti audit | Sulit investigasi/pertanggungjawaban | Audit append-only SQLite + JSONL |

---

## 3. Prinsip Desain

1. **Manusia memegang gerbang (HITL).** Aksi berisiko berhenti di status `proposed`/
   `pending` sampai operator menyetujui. SOAR tidak pernah menyetujui aksinya sendiri.
2. **Scope-lock di kode, bukan dokumen.** `scope.enforce()` dipanggil sebelum paket
   atau perintah pertama; target di luar manifest → `ScopeViolation` + audit.
3. **LLM adalah analis, bukan pengemudi.** Gateway punya circuit-breaker dan fallback
   rules-only; pipeline tetap hidup tanpa internet.
4. **Deterministik.** Seed 42, playback mode, `make reset` mengembalikan state awal.
5. **Zero destructive primitives di action space.** Hanya isolasi, patch, rollback,
   dan aksi respons yang di-allowlist.
6. **Fail closed.** Input rusak tidak menghasilkan garbage; error menghasilkan respons
   jelas (400/403), bukan 500 yang ambigu.
7. **Append-only audit.** Setiap aksi operator, agent, dan callback implant dicatat.
8. **Defense-in-depth.** Auth + RBAC + page guard + scope + allowlist + validasi
   target + path protection.
9. **Offline-capable.** Tanpa API key intel/LLM, fitur inti tetap berjalan.
10. **Satu sumber kebenaran.** SQLite WAL menjadi state panel; JSONL menjadi mirror
    audit yang mudah di-*tail* dan diarsipkan.

---

## 4. Arsitektur Sistem

### 4.1 Diagram

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                              BROWSER / OPERATOR                              │
│  Dashboard · Fleet · Terminal · Hunting · SIEM · EDR · SOAR · Ops · C2       │
└───────────────────────────────┬──────────────────────────────────────────────┘
                                │ HTTPS (reverse proxy / ngrok / langsung)
┌───────────────────────────────▼──────────────────────────────────────────────┐
│                         FASTAPI CONTROL PLANE (app.py)                       │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌──────────────────┐  │
│  │ Page guard   │  │ Bearer auth  │  │ Source/agent │  │ WebSocket auth   │  │
│  │ cookie/token │  │ RBAC         │  │ key ingress  │  │ terminal         │  │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘  └────────┬─────────┘  │
│         └─────────────────┴─────────────────┴───────────────────┘            │
│                                   │                                          │
│  ┌────────────┬────────────┬───────┴──────┬────────────┬────────────┐        │
│  │ EDR        │ SIEM       │ SOAR         │ Hunting/   │ Intel/Vuln │        │
│  │ endpoint   │ ingest +   │ playbook +   │ Case/UEBA/ │ KEV/EPSS/  │        │
│  │ response   │ detection  │ trigger      │ Deception  │ NVD/MISP   │        │
│  └─────┬──────┴─────┬──────┴──────┬───────┴─────┬──────┴─────┬──────┘        │
│        │            │             │             │            │               │
│  ┌─────▼────────────▼─────────────▼─────────────▼────────────▼──────┐        │
│  │              SQLite WAL (garuda.db) + audit.jsonl                │        │
│  │              51 tabel · append-only audit mirror                 │        │
│  └──────────────────────────────────────────────────────────────────┘        │
└───────┬───────────────────────┬───────────────────────┬──────────────────────┘
        │                       │                       │
┌───────▼────────┐   ┌──────────▼─────────┐   ┌─────────▼──────────────┐
│ Lab Merah      │   │ Fleet SSH          │   │ External (opsional)    │
│ (target demo)  │   │ known-host verify  │   │ LLM · NVD · KEV · EPSS │
│ port 18001     │   │ patrol · patch     │   │ MISP · VT · LeakIX     │
└────────────────┘   └────────────────────┘   └────────────────────────┘
```

### 4.2 Alur request

**Halaman HTML**

1. Browser meminta `GET /ops`.
2. `_page_guard` memeriksa cookie sesi (HttpOnly).
3. Valid → template dibaca dari disk dan dikirim. Tidak valid → `303` ke `/`.
4. `/` dan `/dashboard` dikecualikan agar overlay login klien bisa tampil
   (menghindari redirect loop).

**API**

1. Browser mengirim `Authorization: Bearer <token>`.
2. `Depends(auth.require_auth)` memvalidasi hash token + masa berlaku.
3. Endpoint menjalankan logika; aksi berisiko menulis ke antrean HITL.
4. Setiap aksi penting menulis audit (`events.audit`).

**Ingest telemetri**

1. Agent EDR / sumber SIEM mengirim event dengan kunci ingress.
2. `siem.ingest()` menormalisasi, menyimpan ke `siem_events`.
3. Engine mengevaluasi event 10 menit terakhir (agar threshold lintas-batch akurat).
4. Detection lolos dedup/cooldown → `siem_detections` → hook SOAR.
5. SOAR membuat insiden/playbook; aksi sistem masuk antrean HITL EDR.

### 4.3 Thread latar belakang

| Thread | Interval | Tugas |
|---|---|---|
| `patrol-loop` | `PATROL_INTERVAL` (default 30 s) | Patroli semua server fleet; satu server gagal tidak menghentikan siklus |
| `ops-scheduler` | 30 s | `hunts.scheduler_tick()` + `sourcehealth.check()`; UEBA setiap 10 tick (300 s) |

Keduanya daemon thread; error dicatat ke audit (`PATROL_LOOP_ERROR`,
`HUNT_LOOP_ERROR`, `SOURCE_HEALTH_ERROR`, `UEBA_ERROR`) dan tidak mematikan proses.

### 4.4 Penyimpanan

| Artefak | Lokasi default | Isi |
|---|---|---|
| Database | `$DATA_DIR/garuda.db` | 51 tabel, WAL mode |
| Audit mirror | `$DATA_DIR/audit.jsonl` | Append-only JSONL |
| Vault | `$DATA_DIR/vault.enc` | KDF params, salt, nonce, ciphertext |
| SSH key | `$SSH_DIR/id_ed25519` | Keypair panel (private key terenkripsi di vault) |
| Laporan | `$REPORTS_DIR/latest.html` | Laporan HTML |
| Artefak EDR | `$DATA_DIR` (via DB + file) | ZIP, memory dump, evidence |
| Implant C2 | `$DATA_DIR/c2_implants` | Artefak implant yang dibangun |

---

## 5. Tech Stack & Skala

| Lapisan | Teknologi |
|---|---|
| Bahasa | Python 3.11+ (runtime diuji 3.13) |
| Web framework | FastAPI 0.121.0, Uvicorn 0.40.0 |
| Template | HTML + CSS + JS vanilla (tanpa build step) |
| Database | SQLite (WAL) |
| SSH | Paramiko 3.5.1 |
| WebSocket | websockets 14.1 |
| Kriptografi | argon2-cffi 23.1.0, PyNaCl 1.5.0 |
| LDAP | ldap3 2.9.1 |
| YAML | PyYAML 6.0.3 |
| HTTP client | httpx 0.28.1 |
| Sandbox | Docker worker terisolasi |
| Deploy | Docker Compose / Python lokal |

**Skala saat ini**

- 163 route, 51 tabel, 11 template, 14 tampilan.
- 17 rule native + 6 Sigma.
- 100.000 event Zeek dalam 10 menit: 0 loss, 0 error, throughput 164 event/s,
  p50 601,6 ms, p95 2.508,7 ms.
- Bukan target untuk 100k EPS; lihat [Batasan](#34-batasan--roadmap).

---

## 6. Struktur Repositori

```
.
├── server/
│   ├── app.py                     # FastAPI: 163 route, startup, loop, page guard
│   ├── agents/                    # scout, analyst, soc, infra, radar_agent, secops_agent
│   ├── core/                      # 30+ modul inti (lihat §7)
│   │   ├── detect.py              # 17 rule + MITRE map
│   │   ├── siem.py                # ingest, detections, incidents, allowlist
│   │   ├── soar.py                # playbook, trigger, run, hub
│   │   ├── edr.py                 # endpoint, FIM, inventory, action, artifact
│   │   ├── edr_agent.tpl          # template agent EDR
│   │   ├── c2.py + c2_implant.tpl # lab C2
│   │   └── tests/                 # 28 unit test
│   ├── web/
│   │   ├── templates/             # 11 template HTML
│   │   └── static/                # garuda.css, garuda.js
│   └── requirements.txt
├── rules/sigma/                   # 6 rule Sigma YAML
├── tools/
│   ├── e2e.py                     # 58 check E2E
│   ├── fp_corpus.py               # korpus false positive
│   ├── load_zeek.py               # load test
│   ├── mock_misp.py               # MISP mock untuk lab
│   └── scope.manifest.json        # ROE
├── lab/                           # Lab Merah (app + stream generator)
├── fleet/node/                    # node simulasi fleet
├── sandbox/                       # worker + aturan sandbox
├── agent/garuda-agent.py          # agent standalone
├── docs/                          # dokumentasi
├── docker-compose.yml             # 5 service
├── Makefile                       # control plane
├── install.sh / update.sh / uninstall.sh
├── .env                           # konfigurasi (tidak di-commit)
└── data/ reports/                 # runtime state
```

---

## 7. Referensi Modul Inti

| Modul | Tujuan | Titik masuk penting | Batas / catatan |
|---|---|---|---|
| `events.py` | Schema + event store SQLite + audit JSONL | `init_db`, `db`, `insert`, `rows`, `audit` | Whitelist tabel/kolom; WAL; audit append-only |
| `scope.py` | Scope-lock ROE | `enforce`, `ScopeViolation` | Manifest di-cache dengan cek mtime |
| `auth.py` | Token Bearer, Argon2id, RBAC, user CRUD | `login`, `require_auth`, `require_superadmin` | TTL 28.800 s; hash token SHA-256 |
| `vault.py` | Vault kredensial | `put`, `get`, `exists` | Argon2id→HKDF-SHA256→XChaCha20-Poly1305 |
| `fleet.py` | SSH fleet, patrol, patch | `enroll`, `patrol`, `propose_patch`, `verify_patch`, `apply_patch` | Known-host TOFU; rollback |
| `terminal.py` | Web SSH PTY | WebSocket `/ws/terminal/{id}` | Hanya node ter-enroll + in-scope; audit open/close |
| `gateway.py` | LLM gateway | `ask`, `classify`, `analyze`, `prose` | Circuit-breaker; fallback `None` |
| `agent_loop.py` | ReAct tool loop | `run` | `AGENT_MAX_STEPS`; tools whitelist |
| `tools.py` | Tool registry agent | `TOOLS`, `call` | Scope + whitelist |
| `edr.py` | EDR core | `build_agent`, `ingest_telemetry`, `queue_action`, `approve` | 8 jenis aksi; path terlindungi |
| `edr_agent.tpl` | Agent EDR | register, telemetry, FIM, inventory, action-result | Stdlib-only; Python 3.8+ |
| `siem.py` | SIEM | `ingest`, `store_detection`, `search_events`, `create_incident` | Evaluasi window 10 menit; dedup/cooldown |
| `detect.py` | Rule engine | `evaluate`, `_det`, `mitre_matrix` | 17 rule; allowlist context |
| `sigma.py` | Loader Sigma | `init_db`, `reload`, `state`, `toggle` | Field map terbatas; hot reload |
| `soar.py` | SOAR | `create_playbook`, `create_trigger`, `run_playbook`, `on_detection` | 10 jenis langkah; dedup run |
| `hunts.py` | Saved hunt | `save`, `run`, `scheduler_tick` | Jadwal 30..86.400 s; threshold |
| `casemgmt.py` | Case management | observables, evidence, timeline | Evidence ≤ 2 MB; SHA-256 |
| `ueba.py` | Behavior analytics | `recompute` | Baseline 30 hari; min 20 event auth |
| `deception.py` | Honeytoken/canary | `add_token`, `check_event` | 2 jenis; deteksi DECEPTION-001/002 |
| `sourcehealth.py` | Kesehatan feed | `state`, `check` | Silent > 900 s; event_count ≥ 5 |
| `otparse.py` | OT/ICS parser | `parse_events`, `devices` | Modbus 502; DNP3 20000 |
| `vulnmgmt.py` | Vulnerability mgmt | `sync_kev`, `sync_epss`, `sync_nvd`, `priority` | Prioritas severity×EPSS+KEV |
| `misp.py` | MISP/STIX | `push`, `pull`, `stix_export`, `stix_import` | Body ≤ 2 MB |
| `radar.py` / `radar_v2.py` | 0-Day Radar | CVE, threat IP, leaks, feed | Sumber eksternal opsional |
| `sandbox_service.py` | Sandbox | `submit_sample`, `run_analysis`, `verify_custody` | Container disposable, network none |
| `c2.py` | C2 lab | listener, implant, session, task, loot | Plant key 128-bit; audit |
| `identity.py` | LDAP identity | `lookup`, `disable`, `enable` | Degradasi → 400, bukan 500 |
| `netparse.py` | Parser jaringan | `parse` | Zeek, Suricata, JSON; 8 MB / 20k baris |

---

## 8. Pipeline 4-Agent

Pipeline demo: **Scout → Analyst → SOC → Infra**.

| Agen | Peran | Output |
|---|---|---|
| Scout | Probe target in-scope, kumpulkan sinyal | Temuan mentah, bukti |
| Analyst | Klasifikasi, korelasi, severity | Analisis + rekomendasi |
| SOC | Keputusan respons, buat aksi HITL | Aksi `proposed` / insiden |
| Infra | Eksekusi yang disetujui + laporan | Perubahan + laporan HTML |

Prinsip:

- LLM opsional; tanpa LLM, aturan deterministik tetap menghasilkan alur yang sama.
- Setiap langkah agent dapat dilihat (`/api/agents/progress/{run_id}`) dan diaudit.
- Tool agent dibatasi whitelist dan scope; tidak ada eksekusi kode arbitrer.
- `POST /api/run` memicu pipeline; `GET /api/state` memberi status.

---

## 9. Autentikasi, RBAC, dan Audit

### 9.1 Login

`POST /api/login` dengan `{"username": "...", "password": "..."}`.

- Password disimpan sebagai hash **Argon2id**.
- Token sesi dibuat acak; **yang disimpan di DB hanya SHA-256 dari token**.
- Access token paling lama 1 jam (`PAM_ACCESS_TTL`), diperbarui otomatis. Login ulang wajib
  setelah 30 hari (`PAM_LOGIN_MAX_AGE`).
- Respons berisi `token` dan profil user.

### 9.2 RBAC

| Role | Hak |
|---|---|
| `superadmin` | Semua, termasuk semua tenant dan kelola tenant |
| `admin` | Seperti operator, plus kelola user di tenant sendiri, audit, dan pengaturan global |
| `operator` | Operasi harian: respons, SOAR, DLP, EDR, fleet, C2, terminal SSH |
| `supervisor` | Baca, kerja kasus, dan atur alur SOAR/DLP |
| `investigator` | Baca dan kerja kasus (insiden, catatan, bukti, hunting) |
| `auditor` | Hanya baca |
| `user` | Hanya halaman `/my` |

Grup role ada di `server/core/access.py`. Setiap route `/api` baru wajib memakai salah satu
dependency di sana; `test_access` gagal jika ada route tanpa cek role.

Setiap user terikat ke satu tenant (`users.tenant_id`, bawaan `default`). Hanya `superadmin`
yang boleh membuka tenant lain. Data instalasi yang tidak punya tenant (fleet, EDR, C2, hub SOAR,
audit) hanya untuk user tenant `default` dan `superadmin`.

### 9.3 Rate limit & lockout

- Limiter progresif per **IP** dan per **IP+username**.
- Terlalu banyak gagal → `429` dan audit `LOGIN_LOCKED`.
- Mencegah brute force panel.

### 9.4 Page guard

- Halaman dilindungi cookie sesi (HttpOnly, SameSite=Strict, Secure saat HTTPS).
- Tanpa sesi valid → `303` ke `/`.
- `/` dan `/dashboard` sengaja terbuka agar overlay login tampil.
- Semua `/api/*` tetap wajib Bearer (kecuali endpoint ingress tertentu).

### 9.5 Audit

- `events.audit(actor, action, detail)` menulis ke SQLite **dan** `audit.jsonl`
  dalam satu lock.
- Baris audit tidak pernah di-update/delete (append-only by convention).
- Contoh aksi: `LOGIN`, `LOGIN_LOCKED`, `TOKEN_ISSUED`, `SCOPE_VIOLATION`,
  `TERM_OPEN`, `TERM_CLOSE`, `C2_TASK`, `EDR_ACTION`, `HUNT_SAVE`, `DECEPTION_ADD`.

### 9.6 Mode dev

Jika `GARUDA_ADMIN_PASSWORD` kosong, auth dimatikan dan startup menulis audit
`AUTH_DISABLED`. Hanya untuk demo lokal/playback.

---

## 10. Fleet, Vault, dan Terminal

### 10.1 Fleet

- Enroll server: `POST /api/fleet/enroll` (nama, host, port, user).
- Keypair panel ed25519 dibuat saat startup (`fleet.ensure_keypair()`).
- **Known-host verification (TOFU):** fingerprint host key direkam saat enroll;
  perubahan key → koneksi ditolak + audit `HOST_KEY_MISMATCH`.
- Patroli periodik: cek konektivitas, inventori, kondisi.
- Patch: propose → verify (`nginx -t`, `py_compile`, `bash -n`) → apply →
  backup + md5 + rollback bila gagal.
- Semua aksi menyentuh host harus lolos `scope.enforce()`.

### 10.2 Vault

- Master key: `Argon2id(passphrase, salt)`.
- Encryption key: `HKDF-SHA256(master, info="garuda-vault")`.
- Box: `XChaCha20-Poly1305`.
- Disimpan: parameter KDF, salt, nonce, ciphertext. Passphrase tidak disimpan.
- DB hanya menyimpan `cred_ref` (pointer), bukan secret.

### 10.3 Terminal

- Browser ↔ WebSocket ↔ FastAPI ↔ Paramiko SSH channel (PTY).
- Hanya node ter-enroll **dan** in-scope.
- Auth WebSocket via token.
- Audit `TERM_OPEN` / `TERM_CLOSE`.
- Bukan C2: tidak ada listener, reverse shell, atau persistence.

---

## 11. EDR — Endpoint Detection & Response

### 11.1 Build & enroll

- `POST /api/edr/agents` membangun agent dari `edr_agent.tpl` dengan:
  `SERVER_URL`, `AGENT_KEY`, `AGENT_NAME`, `INTERVAL`, `WATCH_PATHS`, `LOG_PATHS`,
  `ENABLE_RESPONSE`.
- Agent didownload via `GET /api/edr/agents/{build_id}/download`.
- Agent register: `POST /api/edr/register` dengan `X-Agent-Key`.
- Agent telemetry: `POST /api/edr/telemetry`.
- Agent mengirim hasil aksi: `POST /api/edr/action-result`.

### 11.2 Telemetri

- Inventory: paket, service, port, user, OS.
- FIM: perubahan file pada `WATCH_PATHS` (hash lama/baru, proses, user).
- Auth log: login sukses/gagal.
- Rootkit: `ld.so.preload`, path rootkit dikenal, hidden process.
- Vulnerabilities: pencocokan paket/versi dengan `edr_vulndb.json`.

### 11.3 Aksi respons (HITL)

Jenis aksi (`_ACTION_KINDS`):

```
block_ip · unblock_ip · disable_user · enable_user
kill_process · quarantine_file · collect_artifacts · memory_dump
```

- Aksi masuk status `pending`; operator menyetujui via
  `POST /api/edr/actions/{id}/approve`.
- Aksi yang belum disetujui **tidak dikirim** ke agent.
- Target divalidasi: IP valid, nama user aman, path tidak menyentuh prefix
  terlindungi (`/etc`, `/bin`, `/sbin`, `/usr`, `/lib`, `/lib64`, `/boot`,
  `/proc`, `/sys`, `/dev`, `/var/lib/cakra`).

### 11.4 Artefak

- `collect_artifacts`: ZIP (≤ 8 MB) berisi system info, proses, file konfigurasi,
  log; Windows: registry/Prefetch/$MFT best-effort.
- `memory_dump`: `/proc/kcore` dibatasi 8 MB; fallback metadata proses.
- Upload base64 ≤ 4 MB (`content_b64`), disimpan dengan SHA-256.
- Unduh: `GET /api/edr/artifacts/{id}/download`.

---

## 12. SIEM — Ingest, Indeks, Insiden

### 12.1 Sumber data

- `POST /api/siem/sources` membuat sumber + token.
- Ingest via `POST /api/siem/ingest` dengan header `X-Source-Token`.
- Token tidak valid/nonaktif → `403`.
- Batas per sumber: `GARUDA_SIEM_INGEST_MAX_EVENTS` (20000 event per request → `413`),
  `GARUDA_SIEM_INGEST_RPM` (1200) dan `GARUDA_SIEM_INGEST_EPM` (300000) per menit →
  `429` + `Retry-After`. Request yang ditolak tidak disimpan sama sekali, aman dikirim ulang.
- `ts` di masa depan (>60 detik) atau lebih tua dari 365 hari diganti waktu terima;
  nilai asli ada di `client_ts`. Event yang terlambat tetap diterima dan dideteksi.
- Sumber punya `kind`, `enabled`, `event_count`, `last_event`.

### 12.2 Format ingest

| Format | Endpoint | Catatan |
|---|---|---|
| JSON event list | `POST /api/siem/ingest` | `{"events": [...]}` |
| Zeek/Suricata/JSON teks | `POST /api/siem/ingest/net` | `netparse.parse`; 8 MB / 20k baris |

`netparse` mendeteksi format dari isi/ekstensi: `zeek`, `suricata`, `json`.

### 12.3 Normalisasi

Field event yang dipakai rule antara lain: `type`, `ts`, `src_ip`, `dst_ip`,
`src_port`, `dst_port`, `proto`, `service`, `host`, `user`, `action`, `path`,
`method`, `status`, `query`, `body`, `qname`, `qtype`, `sha256`, `bytes_in`,
`bytes_out`, `share`, `function_code`, `authorized`, `signals`, `process`.

Event non-dict/rusak dibuang sebelum evaluasi.

### 12.4 Deteksi & dedup

- Engine mengevaluasi event **10 menit terakhir** setiap ingest, sehingga
  threshold lintas-batch tetap akurat.
- **Cooldown per rule+entity** mencegah alert berulang dari satu kejadian.
- **Allowlist** (IP, path, proses, domain) + default loopback dimuat ke engine.
- Detection tersimpan di `siem_detections`; hook SOAR dipanggil.

### 12.5 Insiden

- `POST /api/siem/incidents` membuat insiden.
- `GET /api/siem/incidents/{id}` detail.
- `POST .../note`, `.../status`, `.../assign` untuk kolaborasi.
- `GET /api/siem/incidents/{id}/timeline` menggabungkan insiden + catatan +
  observables + evidence + deteksi terkait.

### 12.6 Pencarian

- `GET /api/siem/search?q=...&source=...&type=...&limit=...`
- Query substring pada `raw_json` (LIKE), dibatasi.
- `GET /api/siem/state` ringkasan.
- `GET /api/siem/mitre` matriks coverage.

---

## 13. Detection Engineering

### 13.1 Prinsip anti-false-positive

1. **Ambang ketat** — brute force ≥ 8 gagal/60 s; port scan ≥ 15 port/30 s;
   DNS tunnel butuh label ≥ 45 + entropy; exfil butuh volume + rasio.
2. **Konteks allowlist** — IP/path/proses/domain yang dikenal tidak memicu.
3. **Pengecualian operasional** — upgrade paket (`apt/dpkg`) tidak dianggap FIM;
   backup ke 2 host ADMIN$ tidak dianggap lateral.
4. **Dedup + cooldown** — satu kejadian tidak menghasilkan alert berulang.
5. **Korpus FP** — 301 event benign diuji; target 0 detection.
6. **Ambang minimum sumber** — feed dengan < 5 event tidak dianggap "mati".

### 13.2 17 rule native

| ID | Nama | Kategori | Severity | Logika inti | Kontrol FP |
|---|---|---|---|---|---|
| `AUTH-BRUTE-001` | Brute force | auth | high/medium | ≥ 8 gagal/60 s per IP; high jika ≥ 20 | Allowlist IP; hanya `fail/failed/failure/invalid` |
| `WEB-SQLI-001` | SQL injection | web | high | Pola kuat: UNION SELECT, time-based, metadata, file, tautology, DDL | Hanya parameter query/body; pola wajib bentuk serangan |
| `NET-SCAN-001` | Port scan | network | medium/high | ≥ 15 port unik/30 s; high jika ≥ 40 | Allowlist IP |
| `FIM-SENS-001` | File integrity | fim | high/medium | Perubahan file sensitif; hash berubah | Ignore globs; proses paket; mtime-only touch |
| `ROOTKIT-001` | Rootkit | endpoint | high/medium | `ld.so.preload` non-kosong, path dikenal, hidden process | File kosong = normal; allowlist path |
| `MALWARE-HASH-001` | Hash malware | malware | critical | SHA-256 ada di `GARUDA_MALWARE_HASHES` | Hanya hash yang diketahui |
| `MALWARE-BEHAV-001` | Perilaku malware | malware | high/medium | ≥ 2 sinyal risiko per host | Host yang hanya proses paket dikecualikan |
| `NET-DNS-C2-001` | DNS C2 | network | high/medium | Label ≥ 45 + entropy/TXT; atau ≥ 60; atau 12 subdomain; beacon 8 query/60 s CV ≤ 0.35 | Suffix benign (`.arpa`, `.local`); allowlist domain |
| `NET-LATERAL-001` | Lateral SMB | network | high/medium | ≥ 8 host; atau ADMIN$ ≥ 3 host; atau admin+fail ≥ 3; atau fail ≥ 6 + host ≥ 3 | ADMIN$ 2 host dianggap wajar (backup) |
| `NET-EXFIL-001` | Exfiltrasi | network | high | ≥ 50 MB; atau ≥ 10 MB + ≥ 5 koneksi; rasio out/in ≥ 4; domain baru | Tujuan internal dikecualikan; domain berulang tidak alert |
| `IOC-MATCH-001` | IoC match | intel | high | IP/domain ada di feed intel | Hanya IoC terdaftar; dedup per (IoC, src) |
| `HUNT-ALERT-001` | Hunt alert | hunting | medium | Hasil hunt ≥ threshold | Dijadwalkan; dedup SIEM |
| `SOURCE-SILENT-001` | Sumber diam | telemetry | medium | Sumber aktif > 900 s tanpa event | event_count ≥ 5; sekali/jam |
| `DECEPTION-001` | Canary path | deception | high | Canary file dibaca | Hanya token aktif |
| `DECEPTION-002` | Honeytoken user | deception | high | Kredensial umpan dipakai auth | Hanya token aktif |
| `UEBA-ANOMALY-001` | Anomali user | ueba | medium/high | Skor ≥ 70 | Baseline 30 hari; min 20 event; high jika ≥ 85 |
| `OT-ANOMALY-001` | OT write tidak sah | ot | high | Modbus/DNP3 write (FC 5/6/15/16) + `authorized=false` | Hanya write tak sah |

Catatan: 13 rule dievaluasi langsung di `detect.evaluate()`; 4 rule dipicu modul
lain (`HUNT-ALERT-001`, `SOURCE-SILENT-001`, `DECEPTION-001/002`).

### 13.3 6 rule Sigma

| File | Judul | Level |
|---|---|---|
| `certutil-download.yml` | Certutil URL cache download | high |
| `dns-long-label.yml` | DNS label panjang mencurigakan | high |
| `mimikatz-execution.yml` | Mimikatz credential dumping | critical |
| `powershell-encoded.yml` | PowerShell encoded command | high |
| `ssh-authorized-keys.yml` | Penulisan authorized_keys | high |
| `web-union-select.yml` | Pola UNION SELECT pada request web | high |

Loader Sigma:

- Membaca `rules/sigma/*.yml` (default `GARUDA_SIGMA_DIR`).
- Field map ke schema internal (`Image`→`process`, `CommandLine`→`detail`,
  `DestinationIp`→`dst_ip`, dst).
- Tag `attack.*` dipetakan ke taktik MITRE.
- Hot reload: `POST /api/sigma/reload`; enable/disable: `POST /api/sigma/toggle`.
- State: `GET /api/sigma/state`.

### 13.4 MITRE ATT&CK

- 14 taktik didefinisikan; **13 tercakup**.
- **23 teknik** tercakup.
- Taktik belum tercakup: **Resource Development (TA0042)** — belum ada rule yang
  memetakan ke sana.
- Matriks lengkap: `GET /api/siem/mitre`.

---

## 14. SOAR — Otomasi dengan Rem

### 14.1 Komponen

- **Playbook** — daftar langkah.
- **Trigger** — rule_id/kategori/severity → playbook.
- **Run** — eksekusi playbook untuk satu detection.
- **Hub** — konektor (webhook/syslog) untuk notifikasi.

### 14.2 Langkah yang diizinkan (`STEP_KINDS`)

```
create_incident · add_note · enrich · block_ip · disable_user
notify_webhook · syslog · ack_detection · close_incident · delay
```

Tidak ada eksekusi kode arbitrer; langkah di luar allowlist ditolak.

### 14.3 Rem pengaman

- Playbook hanya dipicu detection yang sudah lolos dedup/cooldown SIEM.
- Run di-dedup unik per `(playbook, detection)` — satu detection tidak memicu
  playbook dua kali.
- Aksi `block_ip` / `disable_user` masuk antrean HITL EDR (`pending`); SOAR tidak
  menyetujui aksinya sendiri.
- Worker pool dibatasi `GARUDA_SOAR_WORKERS` (default 8, maks 200). Playbook yang
  memakai mail, webhook, atau delay punya pool sendiri, dan antrean dibatasi.
- Run yang terputus karena restart berstatus `interrupted` (sudah berjalan) atau
  `dropped` (belum berjalan), dan tidak dijalankan ulang otomatis.
- Langkah yang bergantung pada langkah lain dilewati kalau langkah itu tidak
  berhasil: catatan dan ack butuh insiden, email "dikarantina" butuh karantina.
  Atur sendiri lewat field `requires` (contoh `"requires": "quarantine_email"`,
  kosong = tidak bergantung).
- `notify_email` ke alamat dari event hanya dikirim ke `internal_domains`, satu
  penerima. Alamat yang ditulis di playbook dipakai apa adanya.

### 14.4 Endpoint

`GET /api/soar/state`, `POST /api/soar/playbooks`, `POST /api/soar/triggers`,
`POST /api/soar/runs`, `POST /api/soar/hubs`, `POST /api/soar/hubs/{id}/test`,
`POST /api/soar/generate`, `GET /api/soar/indexer`.

---

## 15. Threat Hunting

- Hunt tersimpan di `hunt_saved`: nama, query, source, type, jadwal, threshold,
  enabled, last_run, last_count.
- Jadwal **30..86.400 detik**.
- Query adalah pencarian substring pada event (`siem.search_events`).
- Jika jumlah hasil ≥ threshold → detection `HUNT-ALERT-001` lewat jalur
  dedup/cooldown SIEM.
- Scheduler berjalan di `ops-scheduler` setiap 30 s.
- API: `GET/POST /api/hunts`, `POST /api/hunts/{id}/run`,
  `POST /api/hunts/{id}/enabled`, `DELETE /api/hunts/{id}`.
- Hanya lewat API; halaman `/ops` sudah dihapus.

Contoh query yang berguna:

| Tujuan | Query |
|---|---|
| Login gagal | `"action":"fail"` |
| PowerShell | `powershell` |
| Akses ADMIN$ | `ADMIN$` |
| Domain panjang | `qname` |
| User tertentu | `svc-backup` |

---

## 16. Case Management

- **Observable** — tipe: `ip`, `domain`, `hash`, `url`, `user`, `file`, `process`,
  `email`, `other`.
- **Evidence** — nama + isi, maks **2 MB**, disimpan dengan **SHA-256**; dapat
  diunduh.
- **Timeline** — gabungan insiden, catatan, observables, evidence, dan detection
  terkait.
- API:
  - `GET/POST /api/siem/incidents/{id}/observables`
  - `DELETE /api/siem/observables/{id}`
  - `GET/POST /api/siem/incidents/{id}/evidence`
  - `GET /api/siem/evidence/{id}/download`
  - `GET /api/siem/incidents/{id}/timeline`
- Hanya lewat API; halaman `/ops` sudah dihapus.

---

## 17. UEBA

- Baseline **30 hari** (`_WINDOW`), event auth.
- Minimum **20 event** per user agar baseline dianggap valid.
- Skor per event (maks 100):
  - Jam login langka (< 2% baseline): **+30**
  - IP baru: **+40**
  - Lonjakan frekuensi (> max(6, avg_daily×3)): **+20**
- Skor ≥ **70** → detection `UEBA-ANOMALY-001` (high jika ≥ 85).
- Recompute manual: `POST /api/ueba/recompute`; daftar: `GET /api/ueba/users`.
- Scheduler: setiap 10 tick (300 s).

---

## 18. Deception

- Jenis token: `honeytoken_user`, `canary_path`.
- Seed default: user `svc-backup`, file canary di `$DATA_DIR/canary.txt`.
- Jika kredensial umpan dipakai auth → `DECEPTION-002`.
- Jika canary file dibaca → `DECEPTION-001`.
- Token bisa ditambah/hapus via API.
- API: `GET /api/deception/state`, `POST /api/deception/tokens`,
  `DELETE /api/deception/tokens/{id}`.

---

## 19. OT / ICS Monitoring

- Protokol: **Modbus TCP (502)**, **DNP3 (20000)**.
- Parser:
  - Modbus: payload ≥ 8 byte; unit id, function code, register.
  - DNP3: payload ≥ 12 byte, header `0x05 0x64`; destination, function code.
- Ingest JSON: `POST /api/ot/ingest` dengan `{"format":"json","events":[...]}`.
- Ingest teks/Zeek: `POST /api/ot/ingest` dengan format yang didukung `netparse`.
- Write function code **5, 6, 15, 16** + `authorized=false` → `OT-ANOMALY-001`.
- Inventori device: `GET /api/ot/devices`; state: `GET /api/ot/state`.
- Hanya lewat API; halaman `/ops` sudah dihapus.

---

## 20. Source Health

- Status sumber: `active` (≤ 5 menit), `idle` (5–15 menit), `silent` (> 15 menit),
  `disabled`.
- `SILENT_SEC = 900`.
- Sumber `silent` dengan `event_count ≥ 5` → `SOURCE-SILENT-001` (sekali per jam
  per sumber).
- Sumber dengan < 5 event diabaikan (feed uji/sekali pakai).
- API: `GET /api/siem/sources/health`, `POST /api/siem/sources/health/check`.
- Hanya lewat API; halaman `/ops` sudah dihapus.

---

## 21. Vulnerability Management

- Sumber: **CISA KEV**, **FIRST EPSS**, **NVD API 2.0**.
- Bobot severity: critical 10, high 7, medium 4, low 1.
- Prioritas:

```
priority = bobot_severity × (0.4 + EPSS) + bonus_KEV(3.0)
```

- EPSS di-clamp 0..1.
- Sinkronisasi: `POST /api/vuln/sync` (`source=kev|epss|nvd`), state:
  `GET /api/vuln/state`, scan: `POST /api/vuln/scan`.
- Top-10 prioritas ditampilkan di dashboard.
- `GARUDA_NVD_KEY` opsional untuk rate limit NVD yang lebih tinggi.

---

## 22. Threat Intel, MISP, STIX, Radar

### 22.1 MISP

- Push/pull IoC: `POST /api/misp/push`, `POST /api/misp/pull`.
- STIX 2.0 export/import: `GET /api/misp/stix`, `POST /api/misp/stix/import`.
- State: `GET /api/misp/state`.
- Batas body 2 MB; tipe IoC: ip, ipv4, ipv6, domain, hostname, sha256, md5, url, email.
- Diuji dengan `tools/mock_misp.py` (port 18099) karena Docker daemon tidak aktif.

### 22.2 0-Day Radar

- v1: CVE lookup, threat IP, leak search, chat.
- v2: agregator multi-sumber:
  - NVD API 2.0 (CVSS, CWE, CPE, referensi)
  - CISA KEV (flag dieksploitasi)
  - Exploit-DB (public exploit)
  - GitHub Search (PoC terbaru)
  - EPSS (probabilitas)
- Endpoint v2: `/api/radar/v2/feed`, `/cve`, `/poc-fresh`, `/vendors`,
  `/vendor-cves`, `/agent`, `/agent/models`.
- Semua sumber eksternal opsional; tanpa key tetap ada fallback.

---

## 23. Malware Sandbox

- **Static** — analisis file tanpa eksekusi.
- **Dynamic** — container disposable per job:
  - `network_mode=none`
  - non-root, read-only, `cap_drop=ALL`
  - tanpa mount/secret
  - limit memori/CPU, timeout 30 s
  - sample via stdin, hasil via stdout
- **VirusTotal** — hash lookup bila key tersedia.
- **AI enrichment** — opsional, asynchronous.
- **Chain of custody** — hash sample dan hash hasil.
- API: `GET /api/sandbox/health`, `GET /api/sandbox/jobs`,
  `POST /api/sandbox/analyze/{job_id}`, `GET /api/sandbox/result/{job_id}`,
  `GET /api/sandbox/verify/{job_id}`.
- Worker image: `garuda-sandbox-worker:latest`.

---

## 24. C2 Lab

> **Penting:** subsistem C2 adalah **lab pengujian deteksi**, bukan bagian dari
> alur respons defensif. Jangan diekspos ke internet publik. Gunakan hanya di
> jaringan lab/ROE.

- Model: `listener → implant (session|beacon) → session → tasking → loot`.
- Protokol listener: `mtls`, `http`, `https`, `dns`, `wg`.
- Implant:
  - Dibangun per-target dari `c2_implant.tpl`.
  - `plant_key` 128-bit unik sebagai autentikasi.
  - Mode `session` (poll cepat) / `beacon` (sleep + jitter).
  - Stdlib-only, cross-platform.
- Ingress:
  - `POST /api/c2/register`
  - `GET/POST /api/c2/poll`
  - `POST /api/c2/result`
- Operator:
  - `GET /api/c2/state`
  - `POST /api/c2/listeners`, `DELETE /api/c2/listeners/{id}`
  - `POST /api/c2/implants`, `GET /api/c2/implants/{id}/download`
  - `GET /api/c2/sessions/{sid}/tasks`, `POST /api/c2/sessions/{sid}/task`
  - `POST /api/c2/sessions/{sid}/kill`, `DELETE /api/c2/sessions/{sid}`
  - `GET /api/c2/loot/{id}/download`
- Semua aksi dan callback dicatat ke audit.
- Output task dibatasi 200.000 karakter.

---

## 25. Identity / LDAP

Konfigurasi environment:

| Variabel | Default | Fungsi |
|---|---|---|
| `GARUDA_LDAP_URL` | — | URL LDAP (mis. `ldap://dc:389`) |
| `GARUDA_LDAP_BIND_DN` | — | Bind DN |
| `GARUDA_LDAP_BIND_PASSWORD` | — | Password bind |
| `GARUDA_LDAP_BASE_DN` | — | Base DN |
| `GARUDA_LDAP_USER_ATTR` | `sAMAccountName` | Atribut user |
| `GARUDA_LDAP_STARTTLS` | `0` | StartTLS |
| `GARUDA_LDAP_CA_CERT` | — | CA cert |
| `GARUDA_LDAP_INSECURE` | `0` | Skip verifikasi TLS |
| `GARUDA_LDAP_DRY_RUN` | `0` | Mode uji tanpa perubahan |

API: `GET /api/identity/state`, `POST /api/identity/lookup`,
`POST /api/identity/disable`, `POST /api/identity/enable`.

Degradasi: jika LDAP tidak tersedia, platform tetap `200`; lookup/disable
menjawab **400** dengan pesan `LDAP tidak tersedia: ...` (bukan 500).
Dokumentasi: `docs/ldap-degradation.md`.

---

## 26. Antarmuka Web

### 26.1 Template & tampilan

| Template | Halaman |
|---|---|
| `index.html` | `/`, `/index.html`, `/dashboard` |
| `dlp.html` | `/dlp` |
| `playbooks.html` | `/playbooks` |
| `remote.html` | `/remote` |
| `report.html` | `/report.html` |
| `my.html` | `/my` |
| `admin.html` | `/admin` |
| `users.html` | `/users` |

Template ada di `server/web/templates/ui/`. Setiap halaman juga terbuka dengan
akhiran `.html`.

Halaman `unified`, `fleet`, `terminal`, `agents`, `hunting`, `secops`, `ops`,
`radar`, `c2`, `sandbox`, dan `edr` sudah dihapus. Alamat lamanya, dengan atau
tanpa `.html`, dialihkan (`302`) ke `/dlp.html`. API modulnya tetap ada.

`/report` mengembalikan `reports/latest.html` (FileResponse).

### 26.2 Navigasi

Top navigation dirender `garuda.js` dari `menuGroups`:

- **DLP** — DLP, Playbook Builder, Remote Assist
- **Akses** — Akses Server
- **Pemantauan** — Dashboard, Laporan
- **Admin** — Admin, Pengguna, Pengaturan (hanya superadmin dan admin)
- **Akun** — Portal Saya
- **Panduan** — Panduan

Menu menyembunyikan halaman yang tidak boleh dibuka oleh peran pengguna
(lihat `PAGE_ROLES` di `server/core/access.py`). Halaman SIEM dan SOAR (dengan tab
EDR dan ATT&CK) sudah dihapus; alamatnya dialihkan ke `/dlp.html`, API tetap ada.

### 26.3 Guard halaman

URL langsung tanpa sesi akan `303` ke `/?next=...`, lalu kembali ke halaman itu
setelah login (perilaku guard, bukan error).

### 26.4 Cache

- `garuda.js` memakai query versi (`?v=...`) untuk cache-busting.
- Semua respons `text/html` diberi `Cache-Control: no-store, max-age=0` agar
  perubahan UI langsung terlihat setelah reload.

---

## 27. Referensi API

**Legenda auth**

| Kode | Arti |
|---|---|
| `public` | Tanpa Bearer (login/health/halaman) |
| `bearer` | `Authorization: Bearer <token>` |
| `superadmin` | Bearer + role admin/superadmin |
| `source-token` | Header `X-Source-Token` |
| `agent-key` | Header `X-Agent-Key` |
| `plant-key` | Body/plant key implant |
| `ws-token` | Token pada WebSocket |
| `page-guard` | Halaman: cookie sesi (HttpOnly) |

#### Halaman

| Method | Path | Handler | Auth |
|---|---|---|---|
| `GET` | `/` | `dashboard` | `page-guard` |
| `GET` | `/admin` | `admin_dashboard_page` | `page-guard` |
| `GET` | `/dashboard` | `dashboard` | `page-guard` |
| `GET` | `/dlp` | `dlp_page` | `page-guard` |
| `GET` | `/my` | `user_dashboard_page` | `page-guard` |
| `GET` | `/playbooks` | `playbooks_page` | `page-guard` |
| `GET` | `/remote` | `remote_page` | `page-guard` |
| `GET` | `/report` | `report` | `bearer` |
| `GET` | `/users` | `users_page` | `page-guard` |
| `WEBSOCKET` | `/ws/terminal/{server_id}` | `ws_terminal` | `ws-token` |

#### /api/agent

| Method | Path | Handler | Auth |
|---|---|---|---|
| `POST` | `/api/agent/intel` | `api_intel` | `bearer` |
| `POST` | `/api/agent/run` | `api_agent_run` | `bearer` |
| `GET` | `/api/agent/tools` | `api_agent_tools` | `bearer` |

#### /api/agents

| Method | Path | Handler | Auth |
|---|---|---|---|
| `GET` | `/api/agents` | `api_agents` | `bearer` |
| `GET` | `/api/agents/progress` | `api_agent_progress_list` | `bearer` |
| `GET` | `/api/agents/progress/{run_id}` | `api_agent_progress` | `bearer` |
| `POST` | `/api/agents/secops` | `api_secops` | `bearer` |
| `POST` | `/api/agents/test` | `api_agents_test` | `bearer` |

#### /api/approve

| Method | Path | Handler | Auth |
|---|---|---|---|
| `POST` | `/api/approve/{action_id}` | `approve` | `bearer` |

#### /api/c2

| Method | Path | Handler | Auth |
|---|---|---|---|
| `POST` | `/api/c2/implants` | `api_c2_implant_create` | `bearer` |
| `GET` | `/api/c2/implants/{implant_id}/download` | `api_c2_implant_download` | `bearer` |
| `POST` | `/api/c2/listeners` | `api_c2_listener_create` | `bearer` |
| `DELETE` | `/api/c2/listeners/{listener_id}` | `api_c2_listener_delete` | `bearer` |
| `GET` | `/api/c2/loot/{loot_id}/download` | `api_c2_loot_download` | `bearer` |
| `GET` | `/api/c2/poll` | `api_c2_poll` | `plant-key` |
| `POST` | `/api/c2/poll` | `api_c2_poll` | `plant-key` |
| `POST` | `/api/c2/register` | `api_c2_register` | `plant-key` |
| `POST` | `/api/c2/result` | `api_c2_result` | `source-token` |
| `DELETE` | `/api/c2/sessions/{sid}` | `api_c2_session_delete` | `bearer` |
| `POST` | `/api/c2/sessions/{sid}/kill` | `api_c2_kill` | `bearer` |
| `POST` | `/api/c2/sessions/{sid}/task` | `api_c2_task` | `bearer` |
| `GET` | `/api/c2/sessions/{sid}/tasks` | `api_c2_tasks` | `bearer` |
| `GET` | `/api/c2/state` | `api_c2_state` | `bearer` |

#### /api/deception

| Method | Path | Handler | Auth |
|---|---|---|---|
| `GET` | `/api/deception/state` | `api_deception_state` | `bearer` |
| `POST` | `/api/deception/tokens` | `api_deception_add` | `bearer` |
| `DELETE` | `/api/deception/tokens/{token_id}` | `api_deception_del` | `bearer` |

#### /api/edr

| Method | Path | Handler | Auth |
|---|---|---|---|
| `POST` | `/api/edr/action-result` | `api_edr_action_result` | `agent-key` |
| `POST` | `/api/edr/actions` | `api_edr_action` | `bearer` |
| `POST` | `/api/edr/actions/{action_id}/approve` | `api_edr_approve` | `bearer` |
| `POST` | `/api/edr/actions/{action_id}/cancel` | `api_edr_cancel` | `bearer` |
| `POST` | `/api/edr/agents` | `api_edr_build` | `bearer` |
| `GET` | `/api/edr/agents/{build_id}/download` | `api_edr_download` | `bearer` |
| `GET` | `/api/edr/artifacts` | `api_edr_artifacts` | `bearer` |
| `POST` | `/api/edr/artifacts` | `api_edr_artifact_upload` | `agent-key` |
| `GET` | `/api/edr/artifacts/{artifact_id}` | `api_edr_artifact` | `bearer` |
| `GET` | `/api/edr/artifacts/{artifact_id}/download` | `api_edr_artifact_download` | `bearer` |
| `DELETE` | `/api/edr/endpoints/{endpoint_id}` | `api_edr_endpoint_delete` | `bearer` |
| `POST` | `/api/edr/register` | `api_edr_register` | `agent-key` |
| `GET` | `/api/edr/state` | `api_edr_state` | `bearer` |
| `POST` | `/api/edr/telemetry` | `api_edr_telemetry` | `agent-key` |

#### /api/fleet

| Method | Path | Handler | Auth |
|---|---|---|---|
| `POST` | `/api/fleet/analyze` | `fleet_analyze` | `bearer` |
| `POST` | `/api/fleet/capture/{capture_id}/analyze` | `fleet_analyze` | `bearer` |
| `POST` | `/api/fleet/enroll` | `fleet_enroll` | `bearer` |
| `POST` | `/api/fleet/patch/propose` | `patch_propose` | `bearer` |
| `POST` | `/api/fleet/patch/{patch_id}/apply` | `patch_apply` | `bearer` |
| `POST` | `/api/fleet/patch/{patch_id}/verify` | `patch_verify` | `bearer` |
| `POST` | `/api/fleet/patrol` | `fleet_patrol` | `bearer` |
| `POST` | `/api/fleet/patrol/{server_id}` | `fleet_patrol` | `bearer` |
| `POST` | `/api/fleet/recon/{server_id}` | `fleet_recon_one` | `bearer` |
| `DELETE` | `/api/fleet/server/{server_id}` | `fleet_delete` | `bearer` |
| `PUT` | `/api/fleet/server/{server_id}` | `fleet_update` | `bearer` |
| `GET` | `/api/fleet/state` | `fleet_state` | `bearer` |
| `POST` | `/api/fleet/test` | `fleet_test` | `bearer` |

#### /api/health

| Method | Path | Handler | Auth |
|---|---|---|---|
| `GET` | `/api/health` | `health` | `public` |

#### /api/hunting

| Method | Path | Handler | Auth |
|---|---|---|---|
| `GET` | `/api/hunting/plugins` | `api_hunting_plugins` | `bearer` |
| `GET` | `/api/hunting/providers` | `api_hunting_providers` | `bearer` |
| `POST` | `/api/hunting/search` | `api_hunting` | `bearer` |

#### /api/hunts

| Method | Path | Handler | Auth |
|---|---|---|---|
| `GET` | `/api/hunts` | `api_hunts` | `bearer` |
| `POST` | `/api/hunts` | `api_hunt_save` | `bearer` |
| `DELETE` | `/api/hunts/{hunt_id}` | `api_hunt_delete` | `bearer` |
| `POST` | `/api/hunts/{hunt_id}/enabled` | `api_hunt_toggle` | `bearer` |
| `POST` | `/api/hunts/{hunt_id}/run` | `api_hunt_run` | `bearer` |

#### /api/identity

| Method | Path | Handler | Auth |
|---|---|---|---|
| `POST` | `/api/identity/disable` | `api_identity_disable` | `bearer` |
| `POST` | `/api/identity/enable` | `api_identity_enable` | `bearer` |
| `POST` | `/api/identity/lookup` | `api_identity_lookup` | `bearer` |
| `GET` | `/api/identity/state` | `api_identity_state` | `bearer` |

#### /api/login

| Method | Path | Handler | Auth |
|---|---|---|---|
| `POST` | `/api/login` | `login` | `public` |

#### /api/me

| Method | Path | Handler | Auth |
|---|---|---|---|
| `GET` | `/api/me` | `api_me` | `bearer` |

#### /api/misp

| Method | Path | Handler | Auth |
|---|---|---|---|
| `POST` | `/api/misp/pull` | `api_misp_pull` | `bearer` |
| `POST` | `/api/misp/push` | `api_misp_push` | `bearer` |
| `GET` | `/api/misp/state` | `api_misp_state` | `bearer` |
| `GET` | `/api/misp/stix` | `api_misp_stix` | `bearer` |
| `POST` | `/api/misp/stix/import` | `api_misp_stix_import` | `bearer` |

#### /api/ot

| Method | Path | Handler | Auth |
|---|---|---|---|
| `GET` | `/api/ot/devices` | `api_ot_devices` | `bearer` |
| `POST` | `/api/ot/ingest` | `api_ot_ingest` | `bearer` |
| `GET` | `/api/ot/state` | `api_ot_state` | `bearer` |

#### /api/radar

| Method | Path | Handler | Auth |
|---|---|---|---|
| `POST` | `/api/radar/chat` | `api_radar_chat` | `bearer` |
| `GET` | `/api/radar/chat/sessions` | `api_radar_chat_sessions` | `bearer` |
| `GET` | `/api/radar/chat/{session_id}` | `api_radar_chat_get` | `bearer` |
| `POST` | `/api/radar/cve` | `api_radar_cve` | `bearer` |
| `POST` | `/api/radar/leaks` | `api_radar_leaks` | `bearer` |
| `POST` | `/api/radar/threat-ip` | `api_radar_ip` | `bearer` |
| `POST` | `/api/radar/v2/agent` | `api_radar2_agent` | `bearer` |
| `POST` | `/api/radar/v2/agent/models` | `api_radar2_agent_models` | `bearer` |
| `POST` | `/api/radar/v2/cve` | `api_radar2_cve` | `bearer` |
| `POST` | `/api/radar/v2/feed` | `api_radar2_feed` | `bearer` |
| `POST` | `/api/radar/v2/poc-fresh` | `api_radar2_poc` | `bearer` |
| `POST` | `/api/radar/v2/vendor-cves` | `api_radar2_vendor_cves` | `bearer` |
| `POST` | `/api/radar/v2/vendors` | `api_radar2_vendors` | `bearer` |

#### /api/report

| Method | Path | Handler | Auth |
|---|---|---|---|
| `GET` | `/api/report` | `report` | `bearer` |

#### /api/run

| Method | Path | Handler | Auth |
|---|---|---|---|
| `POST` | `/api/run` | `run` | `bearer` |

#### /api/sandbox

| Method | Path | Handler | Auth |
|---|---|---|---|
| `POST` | `/api/sandbox/analyze/{job_id}` | `api_sandbox_analyze` | `bearer` |
| `GET` | `/api/sandbox/health` | `api_sandbox_health` | `bearer` |
| `GET` | `/api/sandbox/jobs` | `api_sandbox_jobs` | `bearer` |
| `GET` | `/api/sandbox/result/{job_id}` | `api_sandbox_result` | `bearer` |
| `POST` | `/api/sandbox/submit` | `api_sandbox_submit` | `bearer` |
| `GET` | `/api/sandbox/verify/{job_id}` | `api_sandbox_verify` | `bearer` |

#### /api/siem

| Method | Path | Handler | Auth |
|---|---|---|---|
| `POST` | `/api/siem/allow` | `api_siem_allow` | `bearer` |
| `DELETE` | `/api/siem/allow/{allow_id}` | `api_siem_allow_delete` | `bearer` |
| `POST` | `/api/siem/detections/{det_id}/status` | `api_siem_detection_status` | `bearer` |
| `GET` | `/api/siem/evidence/{evidence_id}/download` | `api_case_evidence_download` | `bearer` |
| `POST` | `/api/siem/incidents` | `api_siem_incident_create` | `bearer` |
| `GET` | `/api/siem/incidents/{incident_id}` | `api_siem_incident` | `bearer` |
| `POST` | `/api/siem/incidents/{incident_id}/assign` | `api_siem_incident_assign` | `bearer` |
| `GET` | `/api/siem/incidents/{incident_id}/evidence` | `api_case_evidence` | `bearer` |
| `POST` | `/api/siem/incidents/{incident_id}/evidence` | `api_case_evidence_add` | `bearer` |
| `POST` | `/api/siem/incidents/{incident_id}/note` | `api_siem_incident_note` | `bearer` |
| `GET` | `/api/siem/incidents/{incident_id}/observables` | `api_case_observables` | `bearer` |
| `POST` | `/api/siem/incidents/{incident_id}/observables` | `api_case_observable_add` | `bearer` |
| `POST` | `/api/siem/incidents/{incident_id}/status` | `api_siem_incident_status` | `bearer` |
| `GET` | `/api/siem/incidents/{incident_id}/timeline` | `api_case_timeline` | `bearer` |
| `POST` | `/api/siem/ingest` | `api_siem_ingest` | `source-token` |
| `POST` | `/api/siem/ingest/net` | `api_siem_ingest_net` | `bearer` |
| `GET` | `/api/siem/mitre` | `api_siem_mitre` | `bearer` |
| `DELETE` | `/api/siem/observables/{obs_id}` | `api_case_observable_del` | `bearer` |
| `GET` | `/api/siem/search` | `api_siem_search` | `bearer` |
| `POST` | `/api/siem/sources` | `api_siem_source_create` | `bearer` |
| `GET` | `/api/siem/sources/health` | `api_source_health` | `bearer` |
| `POST` | `/api/siem/sources/health/check` | `api_source_health_check` | `bearer` |
| `DELETE` | `/api/siem/sources/{source_id}` | `api_siem_source_delete` | `bearer` |
| `POST` | `/api/siem/sources/{source_id}/enabled` | `api_siem_source_enabled` | `bearer` |
| `GET` | `/api/siem/state` | `api_siem_state` | `bearer` |

#### /api/sigma

| Method | Path | Handler | Auth |
|---|---|---|---|
| `POST` | `/api/sigma/reload` | `api_sigma_reload` | `bearer` |
| `GET` | `/api/sigma/state` | `api_sigma_state` | `bearer` |
| `POST` | `/api/sigma/toggle` | `api_sigma_toggle` | `bearer` |

#### /api/soar

| Method | Path | Handler | Auth |
|---|---|---|---|
| `POST` | `/api/soar/generate` | `api_soar_generate` | `bearer` |
| `POST` | `/api/soar/hubs` | `api_soar_hub_create` | `bearer` |
| `DELETE` | `/api/soar/hubs/{hub_id}` | `api_soar_hub_delete` | `bearer` |
| `POST` | `/api/soar/hubs/{hub_id}/test` | `api_soar_hub_test` | `bearer` |
| `GET` | `/api/soar/indexer` | `api_soar_indexer` | `bearer` |
| `POST` | `/api/soar/playbooks` | `api_soar_playbook_create` | `bearer` |
| `DELETE` | `/api/soar/playbooks/{playbook_id}` | `api_soar_playbook_delete` | `bearer` |
| `POST` | `/api/soar/runs` | `api_soar_run` | `bearer` |
| `GET` | `/api/soar/state` | `api_soar_state` | `bearer` |
| `POST` | `/api/soar/triggers` | `api_soar_trigger_create` | `bearer` |
| `DELETE` | `/api/soar/triggers/{trigger_id}` | `api_soar_trigger_delete` | `bearer` |

#### /api/state

| Method | Path | Handler | Auth |
|---|---|---|---|
| `GET` | `/api/state` | `state` | `bearer` |

#### /api/ueba

| Method | Path | Handler | Auth |
|---|---|---|---|
| `POST` | `/api/ueba/recompute` | `api_ueba_recompute` | `bearer` |
| `GET` | `/api/ueba/users` | `api_ueba_users` | `bearer` |

#### /api/users

| Method | Path | Handler | Auth |
|---|---|---|---|
| `GET` | `/api/users` | `api_list_users` | `superadmin` |
| `POST` | `/api/users` | `api_create_user` | `superadmin` |
| `DELETE` | `/api/users/{user_id}` | `api_delete_user` | `superadmin` |
| `PUT` | `/api/users/{user_id}` | `api_update_user` | `superadmin` |

#### /api/vuln

| Method | Path | Handler | Auth |
|---|---|---|---|
| `POST` | `/api/vuln/scan` | `api_vuln_scan` | `bearer` |
| `GET` | `/api/vuln/state` | `api_vuln_state` | `bearer` |
| `POST` | `/api/vuln/sync` | `api_vuln_sync` | `bearer` |

---

## 28. Model Data

51 tabel, dikelompokkan:

| Domain | Tabel |
|---|---|
| Inti & audit | `audit`, `tokens`, `users`, `credentials` |
| Pipeline | `patrols`, `actions`, `findings`, `assets`, `alerts`, `captures`, `chat_session`, `chat_message` |
| Fleet | `servers`, `patches` |
| EDR | `edr_builds`, `edr_endpoints`, `edr_fim`, `edr_inventory`, `edr_vulns`, `edr_actions`, `edr_artifacts` |
| SIEM | `siem_sources`, `siem_events`, `siem_detections`, `siem_incidents`, `siem_incident_notes`, `siem_allowlist`, `siem_cooldown`, `sigma_rules` |
| SOAR | `soar_playbooks`, `soar_triggers`, `soar_runs`, `soar_hub` |
| Hunting | `hunt_saved` |
| Case | `case_observables`, `case_evidence` |
| UEBA | `ueba_scores` |
| Deception | `deception_tokens` |
| Intel | `iocs`, `misp_sync`, `vuln_db`, `vuln_sync` |
| Sandbox | `sandbox_jobs`, `sandbox_results` |
| C2 | `c2_listeners`, `c2_implants`, `c2_sessions`, `c2_tasks`, `c2_loot` |
| Identitas | `identity_audit`, `identity_overrides` |

Catatan: nama tabel C2 mengikuti implementasi (`c2_listeners`, `c2_implants`,
`c2_sessions`, `c2_tasks`, `c2_loot`); daftar agregat di atas adalah kelompok
domain, bukan pengganti skema.

---

## 29. Konfigurasi

### 29.1 Variabel utama

| Variabel | Default | Fungsi |
|---|---|---|
| `DATA_DIR` | `/app/data` | Database, audit, vault, artefak |
| `REPORTS_DIR` | `/app/reports` | Laporan HTML |
| `SCOPE_MANIFEST` | `tools/scope.manifest.json` | ROE |
| `SCOPE_STRICT` | `1` | Mode ketat scope |
| `SSH_DIR` | `$DATA_DIR/ssh` | Keypair panel |
| `GARUDA_ADMIN_PASSWORD` | — | Password admin untuk pemasangan pertama. Lupa password/MFA: `python -m server.core.auth reset-admin` |
| `PAM_LOGIN_MAX_AGE` | `2592000` | Umur paling lama satu login (detik) |
| `GARUDA_RELAXED_LOGIN` | — | `1` hanya di server demo: password `.env` selalu berlaku, superadmin tanpa MFA |
| `CAKRA_LEGACY_MODULES` | — (mati) | `1` menyalakan lagi API modul lama (C2, fleet, EDR, radar, hunting, sandbox, sebagian SIEM/SOAR) beserta patrol fleet, hunt terjadwal, dan kesehatan sumber SIEM. Mati: route itu menjawab 404 untuk semua role. Daftar: `server/core/legacy.py` |
| `GARUDA_VAULT_PASSPHRASE` | — | Passphrase vault |
| `PATROL_INTERVAL` | `30` | Interval patrol (detik) |
| `DEMO_MODE` | `playback` | Mode demo |
| `GARUDA_DEMO_MODE` | — | Flag demo |
| `GARUDA_SIGMA_DIR` | `rules/sigma` | Direktori Sigma |
| `GARUDA_SOAR_WORKERS` | `8` | Worker SOAR (maks 200) |
| `GARUDA_SOAR_IO_WORKERS` | `4` | Worker playbook yang memakai mail, webhook, atau delay |
| `GARUDA_SOAR_QUEUE_MAX` | `500` | Run yang boleh mengantre per pool; sisanya berstatus `dropped` |
| `GARUDA_SOAR_RUN_TIMEOUT` | `300` | Batas waktu satu run (detik) |
| `GARUDA_SOAR_NOTIFY_PER_MIN` | `30` | Batas email notifikasi per hub per menit |
| `GARUDA_SOAR_RETENTION_DAYS` | `0` | Umur riwayat run; `0` = tidak pernah dihapus |
| `GARUDA_DLP_ACTIONS_RETENTION_DAYS` | `0` | Umur log aksi DLP; `0` = tidak pernah dihapus |
| `GARUDA_HUB_ALLOW` | — | Host, IP, atau CIDR internal yang boleh jadi tujuan hub webhook/syslog (pisah koma) |
| `GARUDA_MALWARE_HASHES` | — | Daftar hash malware |
| `GARUDA_NVD_KEY` | — | API key NVD |
| `AGENT_MAX_STEPS` | — | Batas langkah agent loop |
| `AGENT_UNRESTRICTED` | `0` | Mode agent tanpa batas (hati-hati) |
| `JOB_TIMEOUT` | — | Timeout job sandbox |

### 29.2 Variabel LLM (opsional)

`KELONTONGAI_API_KEY`, `KELONTONGAI_BASE_URL`, `ROUTER_MODEL_CLASSIFY`,
`ROUTER_MODEL_ANALYZE`, `ROUTER_MODEL_PROSE`, `LLM_TIMEOUT_SECONDS`,
`LLM_TEMPERATURE`, `LLM_MAX_TOKENS`, `GARUDA_LLM_URL`.

Tanpa key → rules-only.

### 29.3 Variabel intel (opsional)

`VT_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `INTELX_API_KEY`,
`LEAKIX_APIKEY`, `IPINFO_API_KEY`, `RAPIDAPI_KEY`, `RAPIDAPI_HOST`,
`VIT_API_KEY`, `THREATFOX_AUTH_KEY`, `SHODAN_API_KEY`, `FOFA_API_KEY`.

### 29.4 Port

| Mode | Dashboard | Lab |
|---|---|---|
| Docker Compose | `18000` | `18001` |
| Local (`make up-local`) | `18000` (default `PORT_DASH`) | `18001` (`PORT_LAB`) |
| Instance dev saat ini | `8080` | — |

---

## 30. Deployment & Operasi

### 30.1 Docker Compose

Service: `portal-data-satuan`, `attack-stream`, `orchestrator`, `fleet-echo`,
`fleet-solus`.

```bash
cp .env.example .env      # isi password + passphrase
make doctor
make up                   # Docker bila aktif, fallback local
make demo                 # attack stream + pipeline
```

Buka `http://localhost:18000`, login, setujui HITL.

### 30.2 Local tanpa Docker

```bash
make up-local
# Dashboard: http://localhost:18000
# Lab:       http://localhost:18001
make down-local
```

Makefile mendeteksi `.venv` yang tidak executable dan jatuh ke `python3`/`uvicorn`
sistem.

### 30.3 Clean install

`install.sh` menyiapkan Docker/Compose, membuat `.env` baru dengan password &
passphrase acak, build image, menjalankan service, dan memverifikasi dashboard.

Hasil uji clean clone: **98 detik** dari `doctor → reset → up-local → demo`
(target < 5 menit). Dokumentasi: `docs/clean-install.md`.

### 30.4 Migrasi & restore

- `MIGRASI.md` — zip bundle (bawa `.env`) atau install bersih.
- `RESTORE.md` — restore data.
- `update.sh` — update/restart.
- `uninstall.sh [--purge]` — hapus service; `--purge` hapus data & `.env`.

### 30.5 ngrok

- Tunnel dijalankan ke port dashboard.
- Free tier dapat membatasi/ flapping; URL publik bisa berubah.
- Untuk demo lokal, `127.0.0.1` adalah sumber kebenaran.
- Jangan ekspos panel + C2 lab ke internet tanpa kontrol tambahan.

---

## 31. Runbook Operasional

### 31.1 Start / stop

```bash
make up            # atau make up-local
make down          # atau make down-local
make reset         # hapus state demo
```

### 31.2 Cek kesehatan

```bash
curl -s http://127.0.0.1:18000/api/health
```

Respons: `{"status":"ok","service":"garuda-opsec","mode":"...","auth_enabled":true,...}`.

### 31.3 Login & token

```bash
TOKEN=$(curl -s -X POST http://127.0.0.1:18000/api/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<password>"}' | jq -r .token)
```

### 31.4 Menjalankan pipeline

```bash
curl -s -X POST http://127.0.0.1:18000/api/run -H "Authorization: Bearer $TOKEN"
```

### 31.5 Menyetujui aksi HITL

```bash
curl -s -X POST http://127.0.0.1:18000/api/edr/actions/<id>/approve \
  -H "Authorization: Bearer $TOKEN"
```

### 31.6 Backup

- `garuda.db` + `audit.jsonl` + `vault.enc` + `$SSH_DIR` + `reports/`.
- Hentikan proses atau gunakan SQLite backup API untuk konsistensi.

### 31.7 Log

- Audit: `$DATA_DIR/audit.jsonl`.
- Server: `data/orchestrator.log` (local) atau `docker compose logs`.
- Lab: `data/lab.log`.

---

## 32. Testing & QA

### 32.1 E2E

`make e2e` → `tools/e2e.py` → **58/58 lulus**, ~3–6 detik.

Cakupan: login, page guard, build/download agent, register, telemetry benign,
vuln match, brute force, SOAR run, insiden, aksi HITL (queued/approved/dispatched/
result), source + token, SQLi, generator playbook, endpoint, FIM, DNS C2, SMB
lateral, LDAP degradation, kill process, exfil, Sigma load/match, hunt, case
observable/evidence/timeline, source health, deception, OT write, UEBA, artifact
b64, memory dump, vuln sync/priority.

### 32.2 False-positive corpus

`make fp` → `tools/fp_corpus.py` → **301 event → 0 detection**.

| Komponen | Jumlah |
|---|---|
| Benign umum | 131 |
| SQL benign | 63 |
| DNS acak | 100 |
| Backup allowlist | 7 |

### 32.3 Load test

`make bench` → `tools/load_zeek.py` → `benchmark.md`.

| Metrik | Nilai |
|---|---|
| Durasi | 609,7 s |
| Target rate | 10.000 event/menit |
| Terkirim | 100.000 |
| Diterima | 100.000 |
| Hilang | 0 (0,0000%) |
| Throughput | 164,0 event/s |
| Latensi p50 / p95 / max | 601,6 / 2.508,7 / 14.045,8 ms |
| Deteksi selama load | 0 |

Kriteria lulus: loss = 0 dan tidak ada error HTTP.

### 32.4 Unit test

```bash
python3 -m unittest discover -s server/core/tests
```

**28 test lulus** (`test_xdr.py` 24, `test_sandbox_ai.py` 4).

### 32.5 Degradasi LDAP

LDAP diarahkan ke port tertutup (`ldap://127.0.0.1:1`):

- Health tetap **200**.
- Lookup/disable → **400** dengan pesan `LDAP tidak tersedia: ... Connection refused`.
- Tidak ada 500.

### 32.6 Clean install

`docs/clean-install.md`: 98 detik.

---

## 33. Model Keamanan

### 33.1 Kontrol

| Lapisan | Kontrol |
|---|---|
| Panel | Argon2id, token hash-only, TTL, rate limit, lockout |
| Otorisasi | RBAC, `require_auth`, `require_superadmin` |
| Halaman | Page guard cookie/query; `303` tanpa sesi |
| Target | Scope-lock ROE; audit pelanggaran |
| SSH | Known-host TOFU; key change ditolak |
| Kredensial | Vault XChaCha20-Poly1305; `cred_ref` |
| Ingest | Source token / agent key / plant key |
| Aksi | HITL; allowlist; validasi target; path terlindungi |
| Audit | Append-only SQLite + JSONL |
| Sandbox | Container disposable, network none, non-root, read-only, cap drop |
| Input | Parser batas ukuran; SQL identifier whitelist; JSON validation |
| Cache | `no-store` untuk HTML; versi query untuk aset |
| Header | CSP di setiap halaman HTML (lihat 33.3); `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, HSTS di HTTPS |

### 33.3 Content-Security-Policy (CAKRA-56, temuan M8)

Setiap respons HTML membawa satu kebijakan, konstanta `CSP_POLICY` di `server/app.py`:

```
default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:;
media-src 'self' blob:; font-src 'self' data:; connect-src 'self'; worker-src 'self'; frame-src 'none';
object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'
```

- `script-src 'self'`: tanpa `'unsafe-inline'` dan tanpa `'unsafe-eval'`. Semua JS halaman ada di
  `server/web/ui/assets/js/pages/<halaman>.js`; tema awal (sebelum cat pertama) di `cakra-boot.js`.
- Tidak ada atribut `on*=`. Tombol memakai `data-on-click="namaFungsi" data-args='[1,"x"]'`
  (juga `data-on-change`, `data-on-input`, `data-on-submit`, `data-prevent`). `cakra-boot.js`
  memanggil hanya fungsi yang didaftarkan halaman lewat `CakraAct.allow(...)`. Di HTML buatan JS
  tulis `data-args="${CakraAct.args(a, b)}"`.
- `style-src` masih `'unsafe-inline'` karena atribut `style=""` dan `<style>` xterm. Ini tidak
  mengizinkan skrip. Langkah berikutnya: pindahkan atribut style ke kelas CSS.
- `connect-src 'self'` mencakup `ws:`/`wss:` asal yang sama (terminal PAM, Remote Assist live).
  `data:`/`blob:` untuk gambar (tangkapan layar, frame live) dan `blob:` untuk rekaman.
- Respons non-HTML (JSON, unduhan) tetap membawa `frame-ancestors 'none'; base-uri 'self'`.
- `CAKRA_CSP_REPORT_ONLY=1` mengirim kebijakan halaman sebagai `Content-Security-Policy-Report-Only`
  (hanya dicatat browser, tidak memblokir). Bawaan: memblokir.
- `server/core/tests/test_cakra56_csp.py` menjaga: header ada, tidak ada skrip inline / `on*=` /
  `javascript:` / `eval` di halaman mana pun.

### 33.2 Residual risk (jujur)

- **Belum ada MFA.**
- Token tidak bisa dibaca JS, tetapi XSS pada origin yang sama tetap bisa
  mengirim request atas nama user. Request yang mengubah data dari browser wajib
  `Sec-Fetch-Site: same-origin` atau header `X-Cakra-CSRF`.
- **TLS tidak built-in**; terminasi di reverse proxy/ngrok.
- **SQLite single-writer**; bukan untuk skala multi-node/HA.
- **C2 lab** harus diisolasi; jangan diekspos publik.
- **Sigma subset**: field map terbatas; rule di luar field map tidak cocok.
- **LLM opsional**; kualitas analisis turun ke rules-only saat provider mati.
- **UEBA** butuh baseline minimal 20 event auth; user baru belum dinilai.
- **Sandbox dynamic** butuh Docker; tanpa Docker hanya static.

---

## 34. Batasan & Roadmap

### Batasan saat ini

- 100.000 event / 10 menit (≈ 164 event/s) dengan 0 loss; p95 ≈ 2,5 s.
- Satu node, SQLite WAL.
- Belum ada HA/clustering.
- Belum ada MFA/SSO.
- Belum ada TLS built-in.
- Cakupan MITRE 13/14 (Resource Development belum).
- 23 rule; Sigma loader subset.
- Sandbox dynamic memerlukan Docker.

### Roadmap

1. **Skala**: PostgreSQL + queue (Redis/NATS) untuk ingest multi-node.
2. **Auth**: MFA/TOTP, SSO/OIDC, CSRF token, cookie `HttpOnly` + `SameSite`.
3. **Deteksi**: rule pack lebih luas, Sigma field map lengkap, tuning per lingkungan.
4. **MITRE**: tambah taktik Resource Development.
5. **HA**: replikasi state, health check, failover.
6. **Observability**: metrics Prometheus, tracing, dashboard SLO.
7. **Case**: SLA, assignment queue, integrasi ticketing.
8. **Sandbox**: antrean job, worker pool, laporan perilaku lebih kaya.
9. **Deploy**: Helm chart, image signing, SBOM.
10. **C2 lab**: tombol kill-switch + isolasi jaringan default.

---

## 35. Troubleshooting

| Gejala | Sebab | Solusi |
|---|---|---|
| `/siem` → `303` ke `/` | Belum login / token invalid | Login dulu |
| Menu lama masih terlihat | Cache JS lama | Hard reload (Ctrl+Shift+R) |
| `401` di API | Token tidak dikirim/kedaluwarsa | Kirim `Authorization: Bearer`; login ulang |
| `403` ingest | Source token salah/nonaktif | Cek `X-Source-Token`, aktifkan sumber |
| `429` login | Rate limit | Tunggu; cek audit `LOGIN_LOCKED` |
| Docker tidak aktif | Daemon mati | `make up-local` |
| `.venv` error | Venv OS lain | Makefile fallback ke `python3` |
| LDAP 400 | Server LDAP mati | Nyalakan LDAP; cek URL/bind; lihat `docs/ldap-degradation.md` |
| Sandbox error | Docker/worker tidak ada | Build `garuda-sandbox-worker:latest`; cek Docker |
| Report 404 | Belum ada pipeline | `POST /api/run` dulu |
| Port dipakai | Proses lain | `make doctor`; ganti `PORT_DASH`/`PORT_LAB` |
| DB locked | Proses ganda | Hentikan instance lain; WAL timeout 10 s |
| MISP gagal | Instance tidak ada | Pakai `tools/mock_misp.py` untuk lab |
| ngrok flapping | Free tier | Gunakan URL lokal untuk demo |

---

## 36. Glosarium

| Istilah | Arti |
|---|---|
| **HITL** | Human-in-the-loop; manusia menyetujui aksi berisiko |
| **ROE** | Rules of Engagement; batas target yang sah |
| **Scope-lock** | Penegakan ROE di kode |
| **EDR** | Endpoint Detection & Response |
| **SIEM** | Security Information & Event Management |
| **SOAR** | Security Orchestration, Automation & Response |
| **UEBA** | User & Entity Behavior Analytics |
| **FIM** | File Integrity Monitoring |
| **IoC** | Indicator of Compromise |
| **KEV** | Known Exploited Vulnerabilities (CISA) |
| **EPSS** | Exploit Prediction Scoring System |
| **TOFU** | Trust On First Use (host key) |
| **Plant key** | Kunci autentikasi implant C2 |
| **Detection** | Kejadian yang lolos rule + dedup |
| **Incident** | Wadah investigasi berisi detection/observable/evidence |
| **Allowlist** | Pengecualian yang disengaja |
| **Cooldown** | Jeda agar alert tidak berulang |
| **Custody hash** | Hash untuk chain-of-custody sandbox |

---

## 37. Indeks Bukti

| Bukti | Lokasi |
|---|---|
| E2E report | `e2e-report.json` |
| FP report | `fp-report.json` |
| Benchmark | `benchmark.md` |
| Changelog | `CHANGELOG.md` |
| Clean install | `docs/clean-install.md` |
| LDAP degradation | `docs/ldap-degradation.md` |
| Materi presentasi | `docs/PRESENTASI-CAKRA-SIAGA.md`, `docs/SLIDE-PRESENTASI-LENGKAP.md` |
| Scope manifest | `tools/scope.manifest.json` |
| Rule Sigma | `rules/sigma/*.yml` |
| Unit test | `server/core/tests/` |

---

*Dokumen ini diturunkan dari kode dan hasil uji pada rilis `v0.9-finalist`.
Angka dapat berubah setelah perubahan kode; jalankan ulang `make e2e`, `make fp`,
dan `make bench` untuk memperbarui bukti.*
