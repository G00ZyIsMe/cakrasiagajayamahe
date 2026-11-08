# CAKRA SIAGA — Materi Presentasi

**Platform SecOps Defensif Terintegrasi Berbasis Multi-Agent**

- Acara: Kartika Cyber Hackathon 2026 — PUSSIBERAD × CODEPOLITAN
- Kategori: 02 Defensive Shield + 03 Core Infra
- Tim: [Nama Tim] · [Institusi]
- Tanggal: [Tanggal]

> **Cara pakai:** setiap blok `SLIDE` dipisahkan `---` sehingga bisa diimpor ke Marp/Slidev, atau disalin satu per satu ke PowerPoint. Baris `Kicker` menjadi subjudul, bullet menjadi isi slide, `Catatan` menjadi speaker notes (boleh disembunyikan dari audiens), `Visual` adalah saran tata letak.
>
> **Durasi acuan:** 39 slide (termasuk 3 lampiran), 12–15 menit. Untuk 10 menit, potong slide 21–22 (hunting/radar) dan lampiran 37–39; alur utama sampai demo tetap utuh.
>
> **Akurasi angka:** 163 route · 47 tabel · 11 template · 14 halaman · 17 aturan deteksi native + 6 Sigma rule · cakupan MITRE 13/14 taktik (23 teknik) · 4 playbook SOAR · 6 CVE baseline (sinkron KEV + EPSS/NVD) · 3 YARA rule · 58 cek E2E · 24 unit test XDR · 0 false positive pada 301 event (131 benign + 63 SQL wajar + 100 DNS acak + 7 backup allowlist) · E2E 6,6 detik · load 10.000 event Zeek/menit tanpa loss.

---

## SLIDE 1 — Cover

**Judul besar:** CAKRA SIAGA

**Subjudul:** Platform SecOps Defensif Terintegrasi Berbasis Multi-Agent

**Kicker:** Satu control plane untuk deteksi, keputusan, respons, dan pembuktian.

- Kartika Cyber Hackathon 2026 — PUSSIBERAD × CODEPOLITAN
- Kategori: 02 Defensive Shield + 03 Core Infra
- Tim: [Nama Tim] · [Institusi]
- [Tanggal]

**Catatan:** Buka dengan satu kalimat: "Kami membangun satu meja kerja untuk tim keamanan — bukan lima alat terpisah."

**Visual:** latar gelap, aksen amber, logo/wordmark CAKRA SIAGA.

---

## SLIDE 2 — Ringkasan Eksekutif (TL;DR)

**Kicker:** Kalau juri hanya punya satu menit, ini intinya.

- **Satu platform, 14 halaman operasi:** dashboard, EDR, SIEM, SOAR, fleet, terminal, hunting, SOC Ops, radar, sandbox, AI agents, C2 lab, user, laporan.
- **Manusia tetap pemegang keputusan:** semua aksi berisiko berhenti di status `proposed` sampai disetujui (HITL).
- **Scope-lock di kode, bukan di dokumen:** target di luar manifest ROE ditolak keras dan diaudit.
- **Terbukti jalan:** 25 cek end-to-end lulus, 12 unit test, 0 false positive pada korpus benign.
- **Jalan offline:** LLM opsional, fallback deterministik berbasis aturan.

**Catatan:** Slide ini menggantikan ringkasan lisan. Kalau waktu mepet, lewati slide detail dan langsung ke demo.

**Visual:** 5 angka besar dalam satu baris (13 · 117 · 7 · 25 · 0).

---

## SLIDE 3 — Agenda

**Kicker:** Enam bagian, 12–15 menit.

1. **Masalah** — kenapa SecOps hari ini pecah.
2. **Solusi** — CAKRA SIAGA dan prinsip desainnya.
3. **Arsitektur & modul** — apa yang benar-benar dibangun.
4. **Bukti** — pengujian, angka, dan studi kasus.
5. **Demo** — alur hidup satu insiden.
6. **Dampak & roadmap** — nilai untuk instansi dan langkah berikutnya.

---

## SLIDE 4 — Masalah: SecOps yang Terfragmentasi

**Kicker:** Alat banyak, keputusan tetap lambat.

- Deteksi ada di satu alat, aset di spreadsheet, respons manual di terminal, laporan di dokumen terpisah.
- Alert menumpuk tanpa konteks: analis menghabiskan waktu memilah, bukan memutuskan.
- Setiap aksi berisiko dikerjakan tanpa jejak audit yang utuh — sulit dipertanggungjawabkan.
- Tooling ofensif (red team) dan defensif (blue team) hidup di dua dunia yang tidak saling menguji.
- Di lingkungan dengan ROE ketat, "siapa boleh menyerang apa" sering hanya jadi dokumen, bukan kontrol teknis.

**Catatan:** Tekankan bahwa masalahnya bukan kurang alat, tapi tidak ada satu alur dari sinyal ke keputusan ke bukti.

**Visual:** 4 ikon terpisah (SIEM, EDR, SSH, laporan) dengan garis putus-putus di antaranya.

---

## SLIDE 5 — Solusi: Satu Control Plane

**Kicker:** CAKRA SIAGA menyatukan siklus hidup insiden dalam satu meja kerja.

- **Deteksi** — EDR agent + SIEM ingest (Zeek/Suricata) + 17 aturan korelasi + 6 Sigma + peta MITRE ATT&CK (13/14 taktik).
- **Keputusan** — HITL approval, RBAC 4 peran, audit append-only.
- **Aksi** — SOAR playbook, fleet patch/rollback, terminal SSH ter-scope.
- **Pembuktian** — laporan HTML otomatis, jejak audit JSONL + SQLite.
- **Validasi** — Lab Merah deterministik + C2 lab untuk menguji deteksi sendiri.

**Catatan:** Satu kalimat kunci: "Kami tidak menambah alat baru ke tumpukan — kami menyatukan alurnya."

---

## SLIDE 6 — Posisi & Diferensiasi

**Kicker:** Bukan chatbot keamanan. Bukan sekadar dashboard.

| Aspek | Alat terpisah | CAKRA SIAGA |
|---|---|---|
| Alur insiden | Pindah-pindah tool | Satu siklus: detect → decide → act → report |
| Aksi berisiko | Langsung eksekusi | Wajib persetujuan manusia (HITL) |
| Batas target | Kebijakan di dokumen | Ditegakkan di kode (`scope.enforce`) |
| Otak AI | Mengemudi sendiri | Analis; ada fallback rules-only |
| Bukti | Log tersebar | Audit append-only + laporan otomatis |

**Catatan:** Baris terakhir yang paling sering ditanya juri: "kalau internet mati?" Jawab: sistem tetap jalan dengan mesin aturan.

---

## SLIDE 7 — Prinsip Desain

**Kicker:** Empat keputusan yang membentuk seluruh arsitektur.

- **Manusia pegang gerbang.** Aksi isolasi, blokir, nonaktifkan user, patch — semua menunggu approve.
- **Scope-lock di kode.** `scope.py::enforce` melempar `ScopeViolation` untuk target di luar manifest, dan mencatat `SCOPE_VIOLATION`.
- **LLM adalah analis, bukan pengemudi.** Gateway punya fallback deterministik; demo hidup tanpa internet.
- **Deterministik & tanpa primitif destruktif.** Seed tetap, reset bersih, action space hanya isolasi/patch/rollback.

**Catatan:** Ini jawaban untuk pertanyaan "gimana kalau AI-nya salah?" — AI tidak punya kunci eksekusi.

---

## SLIDE 8 — Arsitektur Sistem

**Kicker:** Satu orchestrator, banyak mesin, satu sumber kebenaran.

```
Browser (vanilla JS + xterm.js)
        │  HTTPS / WebSocket
        ▼
FastAPI Orchestrator  ── Auth (Argon2id, token, RBAC)
        │
        ├── Detection  : detect.py (11 rule + MITRE ATT&CK)
        ├── Sigma      : sigma.py (rule YAML, condition parser)
        ├── Intel      : misp.py (IoC, STIX 2.1), vulnmgmt.py (CVE/KEV)
        ├── Identity   : identity.py (LDAP/AD lookup + disable)
        ├── SIEM       : siem.py (ingest, korelasi, insiden)
        ├── SOAR       : soar.py (playbook, trigger, executor)
        ├── EDR        : edr.py (build agent, FIM, vuln)
        ├── Fleet      : fleet.py (SSH, patch, rollback)
        ├── Terminal   : terminal.py (PTY ter-scope)
        ├── Sandbox    : static + dynamic container
        ├── Radar      : radar.py + radar_v2.py
        ├── Agents     : scout → analyst → soc → infra
        └── C2 lab     : c2.py (listener, implant, tasking)
        │
        ▼
SQLite (WAL) + JSONL audit  ──►  Laporan HTML
```

- Semua modul menulis ke event store yang sama; audit tidak bisa diedit dari UI.
- Endpoint agent, fleet node, dan implant lab adalah klien — bukan bagian dari panel.

**Catatan:** Gambar ini bisa langsung dijadikan diagram blok di PPT. Sorot satu jalur: telemetry → deteksi → insiden → aksi.

**Visual:** blok berlapis, aksen amber pada orchestrator.

---

## SLIDE 9 — Tech Stack & Skala Sistem

**Kicker:** Dipilih untuk jalan di satu mesin, tanpa cloud.

- **Backend:** Python 3 + FastAPI + Uvicorn.
- **Data:** SQLite mode WAL + mirror audit JSONL append-only.
- **Kripto:** Argon2id → HKDF-SHA256 → XChaCha20-Poly1305 untuk vault; token disimpan sebagai SHA-256.
- **Remote:** Paramiko (SSH ed25519, known-host pinning); WebSocket + PTY untuk terminal.
- **Frontend:** HTML/CSS/JS tanpa framework berat; xterm.js untuk terminal.
- **Skala saat ini:** 163 route, 47 tabel, 11 template, 14 halaman, 17 aturan deteksi native, 6 Sigma rule, 4 playbook SOAR.

**Catatan:** Tekankan "tanpa cloud" — ini penting untuk instansi dengan jaringan terbatas.

**Visual:** 6 kartu kecil, satu per baris teknologi.

---

## SLIDE 10 — Peta Modul

**Kicker:** Setiap kotak di slide ini adalah kode yang berjalan, bukan mockup.

| Modul | Fungsi inti |
|---|---|
| Dashboard | Situasi, alert terbaru, antrean HITL, akses cepat |
| EDR | Build agent, inventory, FIM, rootkit check, vuln scan, active response (kill/quarantine/artifact) |
| SIEM | Sumber data + health monitor, ingest bertoken + Zeek/Suricata, 17 rule, 6 Sigma, insiden, pencarian, saved hunt + alert, case timeline/observable/evidence |
| SOC Ops | Hunt terjadwal, UEBA, deception/honeytoken, OT (Modbus/DNP3), case explorer |
| SOAR | Playbook, trigger, eksekutor, konektor, generator |
| Fleet | Enroll, recon, patrol, patch/rollback, karantina |
| Terminal | SSH via WebSocket, ter-scope, teraudit |
| Hunting | Pencarian ancaman + provider intelijen |
| Radar | CVE feed, threat IP, leak radar, v2 multi-sumber |
| Sandbox | Analisis statik + dinamik terisolasi |
| AI Agents | Pipeline 4 agen + tool registry + progres nyata |
| Identity | Lookup LDAP/AD, disable user (UAC bit 2), audit dry-run |
| Intel | IoC MISP/STIX 2.1, CVE/KEV, pencocokan paket |
| C2 Lab | Listener → implant → sesi → tasking → loot |
| Users & Report | RBAC, manajemen user, laporan HTML |

**Catatan:** Jangan bacakan semua. Pilih tiga: EDR, SOAR, dan C2 Lab — sisanya disebut sekilas.

---

## SLIDE 11 — Alur Inti: Detect → Decide → Act → Prove

**Kicker:** Satu insiden, empat stasiun.

1. **Detect** — telemetry masuk; deteksi dipicu aturan dengan ambang dan cooldown.
2. **Decide** — insiden dibuka; playbook menyiapkan langkah; aksi berisiko masuk antrean `proposed`.
3. **Act** — operator menyetujui; eksekutor menjalankan; hasil dicatat per langkah.
4. **Prove** — detection di-acknowledge, insiden ditutup dengan catatan, laporan diperbarui.

- Setiap perpindahan status tercatat dengan aktor dan waktu.
- Tidak ada langkah "background magic" — semua bisa ditelusuri di UI.

**Catatan:** Ini kerangka yang akan diulang di studi kasus nanti.

**Visual:** 4 kolom horizontal dengan panah; sorot "Decide" sebagai gerbang manusia.

---

## SLIDE 12 — Dashboard & HITL

**Kicker:** Ruang kendali, bukan halaman marketing.

- Ringkasan armada, alert terbaru, dan status pipeline dalam satu layar.
- Antrean persetujuan: siapa mengusulkan, apa dampaknya, target mana.
- Tombol Approve/Cancel dengan jejak audit otomatis (`*_APPROVE`, `*_CANCEL`).
- Laporan keamanan bisa dibuka langsung dari dashboard.
- Navigasi konsisten: Operasi & Insiden · Intelijen · Armada · C2.

**Catatan:** Tunjukkan satu aksi yang masih `proposed` dan jelaskan kenapa ia belum jalan.

---

## SLIDE 13 — EDR: Visibilitas Endpoint

**Kicker:** Agen ringan berbasis stdlib Python — tanpa dependensi berat.

- **Build per endpoint:** kunci unik per build (`X-Agent-Key`), diunduh dari panel.
- **Inventory:** host, OS, kernel, CPU/RAM/disk, paket terpasang.
- **FIM:** hash file pada path sensitif; perubahan mtime-only diabaikan; atribusi proses package manager untuk menekan false positive.
- **Rootkit check:** `ld.so.preload`, path rootkit dikenal, proses tersembunyi.
- **Vulnerability scan:** versi paket dicocokkan ke `vuln_db` (6 CVE baseline, termasuk Log4Shell dan XZ backdoor); `sync_kev()` menarik katalog CISA KEV dan menandai temuan yang dieksploitasi aktif.
- **Telemetry** dikirim periodik; endpoint berstatus online/offline.

**Catatan:** Sebutkan bahwa agent berjalan sebagai root hanya bila FIM penuh dan active response dibutuhkan.

**Visual:** diagram endpoint → panel, dengan label inventory/FIM/auth/rootkit.

---

## SLIDE 14 — EDR: Respons Aktif (lewat HITL)

**Kicker:** Deteksi tanpa respons hanya laporan. Respons tanpa izin hanya risiko.

- Jenis aksi: `block_ip`, `unblock_ip`, `disable_user`, `enable_user`.
- Alur: usul → `proposed` → approve operator → dikirim ke agent → hasil dilaporkan balik.
- Aksi yang belum disetujui **tidak dikirim** (diuji eksplisit di E2E).
- Hasil eksekusi tercatat per aksi (`executed`/`failed`) dan masuk audit.
- Tidak ada shell arbitrer di action space — hanya aksi terdefinisi.

**Catatan:** Ini contoh konkret "manusia pegang gerbang".

---

## SLIDE 15 — SIEM: Ingest & Indeks

**Kicker:** Satu pintu masuk untuk semua sinyal.

- Sumber data dibuat di panel; tiap sumber punya **token sendiri**.
- Ingest via API dengan token; token salah ditolak `403` (diuji).
- Event dinormalisasi ke skema umum: waktu, tipe, src/dst, host, user, proses, path, hash.
- Pencarian lintas event dengan filter; retensi dikendalikan di store.
- Semua event juga mengalir ke mesin deteksi — tidak ada jalur terpisah.

**Catatan:** Tekankan normalisasi: tanpa itu, korelasi lintas sumber tidak mungkin.

**Visual:** pipa: sumber → token → normalisasi → tabel event → deteksi.

---

## SLIDE 16 — SIEM: Deteksi, Insiden, Allowlist

**Kicker:** Dari sinyal mentah ke kasus yang bisa dikerjakan.

- **Detection** punya status: open → acknowledged → closed.
- **Insiden** dikelompokkan, diberi catatan, status, dan penanggung jawab.
- **Allowlist** per tipe: IP, CIDR, user, path, proses, rule nonaktif, hash malware.
- **Cooldown** per rule + entitas: satu deteksi per 600 detik, mencegah banjir duplikat.
- Pencarian dan filter tersedia untuk analis tanpa perlu query manual ke DB.

**Catatan:** Cooldown adalah keputusan desain penting: alert fatigue dikurangi tanpa membutakan deteksi berulang dalam jendela panjang.

---

## SLIDE 17 — Detection Engine: 7 Aturan

**Kicker:** Aturan kecil, ambang jelas, bisa diuji.

| Rule | Sinyal | Ambang | Tingkat |
|---|---|---|---|
| `AUTH-BRUTE-001` | Login gagal per IP | ≥8 dalam 60 dtk | High ≥20 |
| `NET-SCAN-001` | Port tujuan berbeda per IP | ≥15 dalam 30 dtk | High ≥40 |
| `WEB-SQLI-001` | Pola SQLi kuat di query/body | 1 kecocokan | High (0.97) |
| `FIM-SENS-001` | Perubahan file sensitif | Path kritikal | High/Medium |
| `ROOTKIT-001` | ld.preload / path dikenal / proses tersembunyi | Indikator | High |
| `MALWARE-HASH-001` | Hash cocok daftar jahat | 1 kecocokan | Critical |
| `MALWARE-BEHAV-001` | ≥2 sinyal berisiko tinggi | 2 sinyal | High ≥3 |
| `NET-DNS-C2-001` | Label panjang/entropi tinggi, TXT, atau beacon interval stabil | ≥45 char / CV ≤0,35 | High/Medium |
| `NET-LATERAL-001` | SMB ke banyak host / admin share / auth gagal | ≥8 host atau ADMIN$ + 2 host | High/Medium |
| `NET-EXFIL-001` | Volume keluar ke IP eksternal | ≥50 MB atau ≥10 MB + 5 koneksi | High |
| `IOC-MATCH-001` | IP/domain cocok feed IoC (MISP/STIX) | 1 kecocokan | High |

**Catatan:** Semua aturan adalah fungsi murni tanpa akses DB — mudah diuji dan diaudit. Jendela waktu disebutkan agar juri melihat ini bukan regex asal.

---

## SLIDE 18 — Anti-False-Positive: Angka, Bukan Klaim

**Kicker:** Deteksi yang berisik sama buruknya dengan deteksi yang buta.

- **Korpus benign 131 event → 0 deteksi.**
- **63 query bergaya SQL → 0 false positive** (sebelum perbaikan: 8).
- **12/12 true-positive control tetap memicu.**
- Ambang diuji di batas: 7 login gagal tidak memicu, 8 memicu; 14 port tidak, 15 memicu.
- Tiga perbaikan kunci:
  1. **Double-count di ingest** — event tersimpan dua kali sehingga ambang efektif separuh; diperbaiki.
  2. **Signature SQLi diperketat** — `union` butuh awalan angka/kutip, `sleep()` butuh argumen numerik, `information_schema` butuh klausa tabel.
  3. **Atribusi package manager** — upgrade paket tidak lagi dianggap malware/FIM.

**Catatan:** Ini slide yang paling membedakan tim yang benar-benar menguji. Sampaikan angka dengan tenang, tanpa berlebihan.

**Visual:** grafik batang kecil: sebelum 8 FP → sesudah 0.

---

## SLIDE 19 — SOAR: Otomasi dengan Rem

**Kicker:** Playbook menjalankan rutinitas; manusia memegang aksi berisiko.

- **4 playbook bawaan:** Brute Force Response, SQL Injection Watch, Malware Containment, Rootkit Triage.
- **10 jenis langkah:** buat insiden, catatan, enrich, blokir IP, nonaktifkan user, webhook, syslog, ack detection, tutup insiden, delay.
- **Trigger** berdasarkan rule, kategori, atau tingkat keparahan minimum.
- **Eksekutor** paralel (8 worker) dengan status per langkah: `done` / `partial` / `failed`.
- **Hub konektor** untuk webhook dan syslog; **generator** menyusun langkah dari deskripsi.
- **Indexer** merangkum eksekusi untuk audit.

**Catatan:** Contoh paling jelas: brute force memicu insiden, enrich IP, lalu mengantrekan blokir — blokir tetap menunggu approve.

---

## SLIDE 20 — Studi Kasus: Brute Force End-to-End

**Kicker:** Satu serangan, ditelusuri dari sinyal sampai bukti.

1. **Sinyal** — 8+ login gagal dari satu IP dalam 60 detik.
2. **Deteksi** — `AUTH-BRUTE-001` (medium/high) muncul dengan detail user, service, host.
3. **SOAR** — insiden dibuka, IP di-enrich, langkah `block_ip` masuk antrean `proposed`.
4. **Manusia** — operator melihat konteks, menekan Approve.
5. **Aksi** — blokir dieksekusi; hasil dicatat.
6. **Bukti** — deteksi di-ack, insiden ditutup dengan catatan, laporan diperbarui.
7. **Verifikasi** — E2E memastikan aksi yang belum di-approve tidak pernah dikirim.

**Catatan:** Ceritakan sebagai narasi, bukan daftar. Ini momen "aha" untuk juri.

**Visual:** timeline horizontal 7 titik.

---

## SLIDE 21 — Threat Hunting

**Kicker:** Ketika aturan tidak cukup, analis mengejar sendiri.

- Pencarian terstruktur atas event dan aset.
- **Provider intelijen** dapat dipasang: AbuseIPDB, OTX, VirusTotal, LeakIX, IPinfo, IntelX, RapidAPI.
- **Plugin** memperluas sumber tanpa mengubah inti.
- Setiap lookup punya fallback offline — demo tetap jalan tanpa kunci API.
- Hasil hunting bisa dinaikkan menjadi temuan/insiden.

**Catatan:** Sebut satu contoh: IP mencurigakan → enrich reputasi → konteks armada → keputusan.

---

## SLIDE 22 — 0-Day Radar

**Kicker:** Ancaman baru butuh penglihatan lebih awal.

- **Radar v1:** feed CVE, feed IP berbahaya, leak radar.
- **Radar v2:** agregasi multi-sumber — NVD, CISA KEV, ExploitDB, pencarian PoC GitHub, data vendor.
- **Freshness bonus:** CVE/PoC yang baru muncul diberi bobot lebih.
- **Konteks armada:** radar tahu stack yang dipakai node, jadi prioritas relevan.
- **AI agent** untuk tanya-jawab analitik, dengan daftar model dan riwayat sesi.
- Cache berlapis agar tidak membanjiri sumber eksternal.

**Catatan:** Kaitkan ke TNI AD: kerentanan baru di perangkat yang dipakai satuan bisa diprioritaskan, bukan sekadar daftar panjang.

---

## SLIDE 23 — Malware Sandbox: Statik

**Kicker:** File asing tidak pernah dipercaya.

- **Hash & custody:** SHA-256 sejak diterima; rantai custody diverifikasi ulang.
- **Ekstraksi:** strings, metadata, parsing PE.
- **YARA:** 3 rules bawaan — packed binary, suspicious exec, webshell.
- **Verdict** digabung dengan intel eksternal (VirusTotal) jika tersedia.
- **AI enrichment** merangkum temuan untuk analis.
- Setiap job menyimpan hasil dan bukti; bisa diverifikasi ulang.

**Catatan:** Tekankan: sample tidak pernah dieksekusi di host orchestrator.

---

## SLIDE 24 — Malware Sandbox: Dinamik (Isolasi Ketat)

**Kicker:** Eksekusi hanya di dalam kontainer sekali pakai.

- Jaringan **none**, filesystem **read-only**, `cap-drop ALL`, `no-new-privileges`.
- Batas: RAM 256 MB, CPU 0.5, 64 PID, user non-root (10001), tmpfs 64 MB.
- Eksekusi di bawah `strace -f` dengan timeout 10 detik; deadline orchestrator 22 detik.
- Yang dijalankan hanya ELF native x86_64/aarch64; PE/script/arsitektur asing dilewati.
- Output: syscall, file dibuka/ditulis (upaya), percobaan koneksi & DNS — dilaporkan apa adanya.
- Tidak ada DNS palsu atau "network sukses" buatan; kegagalan dilaporkan jujur.

**Catatan:** Kalimat kunci: "Kami tidak memalsukan hasil. Kalau sample gagal, kami bilang gagal."

---

## SLIDE 25 — AI SecOps Agents

**Kicker:** Agen yang benar-benar bekerja, dengan batas yang jelas.

- **Pipeline 4 agen:** scout (temuan awal) → analyst (konteks) → soc (korelasi) → infra (rekomendasi).
- **Tool registry:** armada, SSH exec, patrol, intel lookup, leak search, radar, baca file, usul blokir.
- **Progres nyata:** setiap langkah tool-call/eksekusi dilacak dan bisa dipantau.
- **LLM gateway:** satu antarmuka, tiga rute, fallback rules-only saat tidak ada API key.
- **Tanpa otonomi berisiko:** agen mengusulkan; manusia mengeksekusi.
- **Investigasi SecOps** dan **radar agent** berbagi tool yang sama.

**Catatan:** Jawab pertanyaan "apakah ini cuma prompt?" — tunjukkan tool registry dan progress tracker.

---

## SLIDE 26 — Fleet Management

**Kicker:** Bukan hanya melihat; merawat.

- **Enroll:** SSH keyless ed25519; fingerprint host key direkam (TOFU).
- **Host key berubah → koneksi ditolak** dan diaudit (`HOST_KEY_MISMATCH`) — mitigasi MITM.
- **Recon & patrol:** inventaris, layanan, temuan konfigurasi.
- **Patch:** usul → verifikasi (`nginx -t`, `py_compile`, `bash -n`) → approve → apply → backup → rollback bila gagal → repatrol.
- **Capture analysis:** analisis bukti dari node.
- **Quarantine:** isolasi node dari rotasi.

**Catatan:** Sorot known-host pinning — ini perbaikan konkret dari `AutoAddPolicy` yang rawan MITM.

---

## SLIDE 27 — Web SSH Terminal

**Kicker:** Akses ke node, tanpa membuka pintu belakang.

- WebSocket ↔ PTY ke node yang ter-enroll.
- Setiap sesi melewati `scope.enforce` — target di luar manifest ditolak.
- Audit `TERM_OPEN` / `TERM_CLOSE` untuk setiap sesi.
- xterm.js di browser; tidak ada penyimpanan kredensial plaintext.
- Berbeda tegas dari C2: ini operator masuk ke mesin sendiri dalam ROE.

**Catatan:** Bedakan dengan jelas dari C2 lab di slide berikutnya — juri akan bertanya.

---

## SLIDE 28 — C2 Lab: Menguji Deteksi dari Sisi Penyerang

**Kicker:** Red team internal, di dalam kandang.

- **Alur:** listener → implant → sesi → tasking → loot.
- **Listener:** profil mTLS, HTTPS, HTTP, DNS, WireGuard.
- **Implant builder:** Python stdlib-only, per-build plant key, OS/arch/mode (session/beacon).
- **Tasking:** shell, ls, cat, ps, pwd, whoami, download, upload.
- **Loot:** disimpan dengan SHA-256 dan bisa diunduh untuk analisis.
- **Batasan:** hanya di Lab Merah, target di luar manifest ditolak; tidak ada persistence/dropper otomatis.

**Catatan:** Framing penting: ini instrumen validasi, bukan senjata. Tujuannya membuktikan EDR/SIEM menangkap aktivitas yang kita buat sendiri.

---

## SLIDE 29 — Keamanan Platform

**Kicker:** Alat keamanan harus aman lebih dulu.

- **Auth:** token Bearer; password Argon2id; yang disimpan hanya SHA-256 token; TTL 8 jam.
- **RBAC:** `superadmin`, `admin`, `operator`, `auditor`; superadmin terakhir tidak bisa dinonaktifkan.
- **Rate-limit + lockout progresif** pada login gagal.
- **Vault:** Argon2id → HKDF-SHA256 → XChaCha20-Poly1305; DB hanya menyimpan referensi.
- **Scope-lock:** manifest ROE (target, CIDR, masa berlaku) + audit pelanggaran.
- **Audit:** append-only JSONL + SQLite; mencatat auth, terminal, aksi, dan perubahan user.

**Catatan:** Ini bagian yang paling relevan untuk instansi: akuntabilitas.

---

## SLIDE 30 — Data & Pelaporan

**Kicker:** Kalau tidak bisa dibuktikan, tidak terjadi.

- **38 tabel** dikelompokkan: auth & user, event/audit, armada & aset, EDR, SIEM, SOAR, sandbox, C2, chat.
- **Audit mirror JSONL** — bisa diarsipkan ke SIEM eksternal.
- **Laporan HTML otomatis** — eksekutif + teknis; 22 artefak laporan tersimpan.
- Laporan dapat diakses dari UI (`/api/report`) dan diperbarui setelah pipeline jalan.
- Struktur laporan: ringkasan, temuan, aksi, bukti, lampiran.

**Catatan:** Tunjukkan satu halaman laporan sebagai bukti bahwa output siap diserahkan ke pimpinan.

---

## SLIDE 31 — Deployment & Operasi

**Kicker:** Satu perintah untuk menaikkan semuanya.

- **Docker Compose:** Lab Merah (`172.28.100.0/24`) + orchestrator + target dummy + attack stream.
- **Port host 18xxx** agar tidak bentrok: dashboard `18000`, lab `18001`.
- **Mode lokal:** Uvicorn langsung, tanpa Docker.
- **Make target:** `up`, `down`, `reset`, `demo`, `doctor`, `report`, `ngrok`.
- **Lab Merah deterministik:** seed 42, kecepatan 10×, reset bersih.
- **Akses jarak jauh:** tunnel (ngrok/Cloudflare) untuk demo ke juri.

**Catatan:** Sebutkan `make doctor` — pemeriksaan prasyarat sebelum demo, mengurangi risiko gagal di panggung.

---

## SLIDE 32 — Verifikasi & QA

**Kicker:** Yang kami klaim, kami uji.

- **12 unit test** (EDR/SIEM 7, C2 1, sandbox AI 4) — semua lulus.
- **25 cek end-to-end** — login, guard halaman, build & unduh agent, registrasi, telemetry benign, deteksi brute, SOAR, insiden, HITL (belum approve = tidak dikirim), sumber SIEM + token salah, generator playbook, FIM, sampai aksi tereksekusi.
- **E2E berjalan 3,6 detik** di mesin lokal.
- **Zero-FP:** 131 event benign → 0 deteksi; 63 query SQL-ish → 0 FP; 12/12 kontrol positif.
- **Uji batas ambang:** 7 vs 8 login gagal; 14 vs 15 port.
- **Pemeriksaan integritas:** kompilasi Python, sintaks JS, dan konsistensi 14 halaman.

**Catatan:** Kalau ditanya "apa yang belum diuji?" jawab jujur: beban produksi skala besar dan multi-tenant — masuk roadmap.

---

## SLIDE 33 — Demo 6 Menit (Skrip)

**Kicker:** Urutan yang aman untuk panggung.

1. **Buka dashboard** — tunjukkan ringkasan dan antrean HITL (30 dtk).
2. **Jalankan attack stream** — brute force + scan deterministik (30 dtk).
3. **Tunjukkan deteksi & insiden** — detail rule, entitas, waktu (45 dtk).
4. **Buka SOAR run** — langkah-langkah dan status (45 dtk).
5. **Approve satu aksi** — tunjukkan perbedaan sebelum/sesudah (45 dtk).
6. **Buka EDR** — endpoint, FIM, temuan CVE (45 dtk).
7. **Buka laporan** — hasil akhir dalam satu halaman (30 dtk).
8. **Cadangan:** jika jaringan bermasalah, jalankan mode lokal + rules-only (30 dtk).

**Catatan:** Siapkan dua jendela: panel dan terminal untuk `make demo`. Jangan mengetik perintah baru saat demo.

---

## SLIDE 34 — Dampak & Nilai

**Kicker:** Untuk siapa, dan apa bedanya.

- **Untuk SOC instansi:** satu alur kerja, jejak audit lengkap, keputusan bisa dipertanggungjawabkan.
- **Untuk pimpinan:** laporan siap baca tanpa menunggu analis merangkum manual.
- **Untuk tim terbatas:** otomasi rutinitas, tetapi aksi berisiko tetap butuh manusia.
- **Untuk lingkungan terbatas:** jalan offline, satu mesin, tanpa cloud.
- **Untuk kesiapan operasi:** Lab Merah + C2 lab memungkinkan latihan dan pengujian deteksi berulang.

**Catatan:** Hindari klaim angka efisiensi yang belum diukur. Fokus pada kemampuan yang sudah terbukti.

---

## SLIDE 35 — Roadmap

**Kicker:** Apa yang berikutnya, dan kenapa belum sekarang.

- **Skala data:** PostgreSQL/ClickHouse untuk volume event besar; SQLite tetap untuk demo.
- **Deteksi:** parser syslog/CEF, korelasi lintas-perangkat, tuning UEBA per-baseline.
- **Selesai di v0.9-finalist:** saved hunt + alert, case management (observable/evidence/timeline), source-health, UEBA ringan, deception honeytoken, OT Modbus/DNP3, EPSS/NVD, memory_dump + artefak ZIP.
- **Distribusi agent:** paket systemd/MSI, auto-update bertanda tangan.
- **Identitas:** SSO/OIDC, MFA.
- **Multi-tenant:** pemisahan data per satuan/instansi.
- **SOAR:** konektor tambahan (email, chat ops, tiket).
- **Akses publik:** domain tetap/Cloudflare Tunnel menggantikan tunnel gratis (ngrok free memblokir agent saat proxy aktif).

**Catatan:** Urutkan berdasarkan permintaan pengguna, bukan teknologi yang paling menarik.

---

## SLIDE 36 — Penutup

**Kicker:** Tiga hal yang kami minta diingat.

1. **Satu alur, bukan tumpukan alat** — deteksi sampai bukti dalam satu control plane.
2. **Manusia tetap memegang kunci** — HITL, scope-lock, dan audit bukan fitur tambahan; itu fondasi.
3. **Terbukti, bukan diklaim** — 25 cek E2E, 12 unit test, nol false positive pada korpus uji.

**Penutup lisan:** "CAKRA SIAGA dibuat untuk dipakai, bukan hanya dipamerkan. Terima kasih — kami siap menerima pertanyaan."

**Kontak:** [Nama] · [Email] · [Repo/Demo]

---

## SLIDE 37 — Lampiran A: Peta API (ringkas)

**Kicker:** 117 route, dikelompokkan.

- **Auth & user:** `/api/login`, `/api/me`, `/api/users` (CRUD, role).
- **Dashboard & state:** `/api/state`, `/api/run`, `/api/approve/{id}`.
- **Fleet:** enroll, test, CRUD server, state, patrol, recon, analyze, patch propose/verify/apply.
- **EDR:** state, build agent, download, actions, approve/cancel, endpoint delete.
- **SIEM:** state, allowlist, detections status, incidents (note/status/assign), sources, search.
- **SOAR:** state, playbooks, triggers, runs, hubs, generate, indexer.
- **Sandbox:** health, jobs, submit, analyze, result, verify.
- **C2:** state, listeners, implants, download, sessions, task/kill, loot, register/poll/result.
- **Radar & hunting:** CVE, threat IP, leaks, v2 feed/CVE/PoC/vendor, chat, search, providers, plugins.
- **Report:** `/api/report`, `/report`.

---

## SLIDE 38 — Lampiran B: Struktur & Konfigurasi

**Kicker:** Di mana semuanya berada.

- `server/app.py` — orchestrator dan seluruh route.
- `server/core/` — mesin: scope, events, auth, vault, fleet, terminal, detect, siem, edr, soar, c2, sandbox, radar, intel.
- `server/agents/` — scout, analyst, soc, infra, secops, radar.
- `server/web/templates/` — 11 template halaman.
- `sandbox/` — worker statik & dinamik + 3 YARA rule.
- `lab/` — target dummy dan attack stream deterministik.
- `tools/scope.manifest.json` — ROE: target, CIDR, masa berlaku.
- Env kunci: `GARUDA_ADMIN_PASSWORD`, `GARUDA_VAULT_PASSPHRASE`, `DATA_DIR`, `REPORTS_DIR`, `SCOPE_MANIFEST`, `GARUDA_TOKEN_TTL`, `GARUDA_SOAR_WORKERS`.

---

## SLIDE 39 — Lampiran C: Glosarium

**Kicker:** Istilah yang dipakai di deck ini.

- **HITL** — Human-in-the-loop; aksi berisiko menunggu persetujuan manusia.
- **ROE** — Rules of Engagement; batas target yang sah.
- **Scope-lock** — penegakan ROE di kode, bukan dokumen.
- **FIM** — File Integrity Monitoring.
- **SOAR** — Security Orchestration, Automation, and Response.
- **EDR** — Endpoint Detection and Response.
- **SIEM** — Security Information and Event Management.
- **Beacon** — mode implant yang menghubungi server secara berkala.
- **Custody hash** — hash bukti untuk menjaga integritas sample.
- **Deterministik** — hasil bisa direproduksi dengan seed dan reset yang sama.

---

*Materi ini disusun dari kode dan hasil uji langsung. Angka diverifikasi pada 7 November 2026.*
