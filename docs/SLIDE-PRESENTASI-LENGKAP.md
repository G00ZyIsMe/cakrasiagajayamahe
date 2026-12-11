# CAKRA SIAGA — Materi Slide Presentasi (Lengkap)

**Untuk:** presentasi hackathon / demo operator / handover teknis
**Durasi inti:** 20 menit presentasi + 6 menit demo + 10 menit Q&A
**Rasio:** 16:9
**Bahasa:** Indonesia (istilah teknis tetap Inggris)
**Basis angka:** rilis `v0.9-finalist`, 8 November 2026

> Halaman `/ops`, `/edr`, `/radar`, `/hunting`, `/sandbox`, `/fleet`, `/terminal`, `/agents`,
> `/unified`, dan `/c2` sudah dihapus dari panel dan dialihkan ke DLP. Langkah demo yang
> membuka halaman itu tidak berlaku lagi.

---

## Cara Memakai Dokumen Ini

Setiap slide berisi:

- **Pesan kunci** — satu kalimat yang harus diingat juri.
- **Bullet** — isi slide (maks 6; jangan dibacakan semua).
- **Visual** — saran diagram/screenshot.
- **Catatan pembicara** — kalimat yang diucapkan, bukan dibaca.
- **Durasi** — target waktu.

Aturan: slide = bukti visual, mulut = cerita. Jangan menaruh paragraf di slide.

---

## Rencana Deck

| Bagian | Slide | Durasi |
|---|---|---|
| Pembuka & masalah | 1–5 | 3 menit |
| Solusi & arsitektur | 6–12 | 4 menit |
| Keamanan & kendali | 13–14 | 2 menit |
| Kapabilitas inti | 15–27 | 6 menit |
| Intel, sandbox, lab | 28–35 | 3 menit |
| UI, deploy, bukti | 36–39 | 2 menit |
| Penutup & roadmap | 40–41 | 1 menit |
| Demo | — | 6 menit |
| Q&A | — | 10 menit |

---

# SLIDE 1 — Cover

**Durasi:** 20 detik
**Pesan kunci:** CAKRA SIAGA adalah control plane SecOps defensif yang bisa diaudit,
deterministik, dan menghormati ROE.

**Bullet:**
- CAKRA SIAGA
- Satu control plane SecOps defensif
- Deteksi → Keputusan → Aksi → Bukti
- Kartika Cyber Hackathon 2026 — Defensive Shield + Core Infrastructure

**Visual:** logo/wordmark, latar gelap, garis aksen emas.

**Catatan pembicara:**
“Kami membangun CAKRA SIAGA: satu panel untuk mendeteksi, memutuskan, bertindak,
dan membuktikan — dengan manusia tetap memegang gerbang.”

---

# SLIDE 2 — TL;DR

**Durasi:** 40 detik
**Pesan kunci:** Tiga angka yang membuktikan sistem ini hidup dan disiplin.

**Bullet:**
- **23 rule** deteksi (17 native + 6 Sigma), **13/14** taktik MITRE
- **58/58** E2E lulus · **301 event FP → 0 detection**
- **100.000** event, **0 hilang**, **0 error**
- HITL + scope-lock di kode + audit append-only

**Visual:** tiga kartu angka besar.

**Catatan pembicara:**
“Bukan klaim: 58 cek end-to-end lulus, 301 event benign tidak menghasilkan satu
alert pun, dan 100 ribu event masuk tanpa kehilangan satu baris.”

---

# SLIDE 3 — Agenda

**Durasi:** 15 detik
**Pesan kunci:** Alur presentasi mengikuti alur operasi.

**Bullet:**
1. Masalah & prinsip
2. Arsitektur & modul
3. Kendali keamanan
4. Kapabilitas inti
5. Bukti & demo
6. Roadmap

**Visual:** progress bar sederhana.

**Catatan pembicara:**
“Saya akan mulai dari masalah, lalu arsitektur, lalu bukti — dan demo di tengah.”

---

# SLIDE 4 — Masalah: SecOps Terfragmentasi

**Durasi:** 45 detik
**Pesan kunci:** Tool terpisah membuat operator kehilangan konteks dan waktu.

**Bullet:**
- EDR, SIEM, SOAR, ticketing, vuln scanner terpisah
- Konteks hilang antar-tool; MTTR naik
- Alert fatigue: sinyal tenggelam
- Otomasi tanpa rem berisiko
- Tidak ada jejak audit yang utuh

**Visual:** diagram lima kotak terpisah dengan panah putus-putus.

**Catatan pembicara:**
“Masalahnya bukan kurang alat. Masalahnya alat-alat itu tidak bicara satu sama
lain, dan tidak ada satu tempat untuk melihat keputusan.”

---

# SLIDE 5 — Biaya Alert Fatigue

**Durasi:** 40 detik
**Pesan kunci:** False positive adalah masalah keamanan, bukan gangguan kosmetik.

**Bullet:**
- Alert banjir → operator mengabaikan sinyal
- Satu false positive merusak kepercayaan pada seluruh feed
- Deteksi tanpa konteks = noise
- Solusi: ambang ketat, allowlist, dedup, cooldown, korpus uji

**Visual:** grafik “alert volume vs attention” menurun.

**Catatan pembicara:**
“Kami memperlakukan false positive sebagai bug keamanan. Karena itu kami menguji
korpus benign dan menargetkan nol deteksi.”

---

# SLIDE 6 — Solusi: Satu Control Plane

**Durasi:** 45 detik
**Pesan kunci:** Satu panel, satu database, satu audit trail.

**Bullet:**
- EDR + SIEM + SOAR + hunting + case + UEBA + deception + OT
- Satu state SQLite, satu audit JSONL
- Satu alur: detect → decide → act → prove
- Manusia memegang gerbang (HITL)

**Visual:** lima modul menyatu ke satu lingkaran “control plane”.

**Catatan pembicara:**
“Kami menyatukan alur kerja, bukan sekadar menempelkan menu. Semua modul menulis
ke state dan audit yang sama.”

---

# SLIDE 7 — Prinsip Desain

**Durasi:** 50 detik
**Pesan kunci:** Enam prinsip yang membedakan CAKRA SIAGA dari panel biasa.

**Bullet:**
1. HITL — aksi berisiko menunggu manusia
2. Scope-lock ROE di kode
3. LLM = analis, bukan pengemudi
4. Deterministik & offline-capable
5. Zero destructive primitives
6. Audit append-only

**Visual:** enam ikon vertikal.

**Catatan pembicara:**
“Prinsip ini bukan slogan. Nomor dua ada di `scope.enforce()`; nomor satu ada di
antrean HITL; nomor enam ada di `audit.jsonl`.”

---

# SLIDE 8 — Arsitektur Sistem

**Durasi:** 60 detik
**Pesan kunci:** Browser → FastAPI → modul inti → SQLite + audit; eksternal opsional.

**Bullet:**
- FastAPI: 163 route, page guard, Bearer auth, ingress key
- Modul: EDR, SIEM, SOAR, hunting, case, UEBA, deception, OT, intel, sandbox, C2 lab
- State: SQLite WAL (51 tabel) + `audit.jsonl`
- Eksternal: LLM, NVD/KEV/EPSS, MISP, VT — semua opsional

**Visual:** diagram arsitektur (lihat dokumentasi §4).

**Catatan pembicara:**
“Yang penting di sini: tidak ada ketergantungan wajib pada layanan eksternal.
Kalau internet mati, pipeline tetap jalan dengan rules-only.”

---

# SLIDE 9 — Alur Inti: Detect → Decide → Act → Prove

**Durasi:** 60 detik
**Pesan kunci:** Setiap langkah punya bukti dan gerbang.

**Bullet:**
1. **Detect** — ingest → normalisasi → rule → dedup
2. **Decide** — severity, konteks, allowlist, insiden
3. **Act** — SOAR playbook; aksi sistem → HITL
4. **Prove** — audit, timeline, laporan, artefak

**Visual:** panah empat tahap dengan ikon.

**Catatan pembicara:**
“Kami tidak pernah melompat dari deteksi ke aksi destruktif. Ada keputusan, ada
gerbang manusia, dan ada bukti.”

---

# SLIDE 10 — Tech Stack

**Durasi:** 30 detik
**Pesan kunci:** Stack sederhana, bisa jalan offline, tanpa build step frontend.

**Bullet:**
- Python 3.11+ / FastAPI / Uvicorn
- SQLite WAL
- Paramiko (SSH), websockets (terminal)
- Argon2id + XChaCha20-Poly1305 (vault)
- ldap3, PyYAML
- HTML/CSS/JS vanilla

**Visual:** logo stack.

**Catatan pembicara:**
“Sengaja sederhana: lebih mudah diaudit, lebih mudah di-deploy di lingkungan
terbatas.”

---

# SLIDE 11 — Skala Sistem

**Durasi:** 30 detik
**Pesan kunci:** Ukuran sistem nyata, bukan mockup.

**Bullet:**
- 163 route · 51 tabel · 11 template · 14 tampilan
- 17 rule native + 6 Sigma
- 28 unit test · 58 E2E check
- 100.000 event / 10 menit, 0 loss

**Visual:** empat kartu angka.

**Catatan pembicara:**
“Angka ini bisa diverifikasi: route di `app.py`, tabel di schema, check di
`tools/e2e.py`.”

---

# SLIDE 12 — Peta Modul

**Durasi:** 45 detik
**Pesan kunci:** Setiap modul punya satu tanggung jawab.

**Bullet:**
- EDR: endpoint, FIM, inventory, respons
- SIEM: ingest, deteksi, insiden
- SOAR: playbook, trigger, hub
- Hunting/Case/UEBA/Deception/OT
- Intel/Vuln/Radar/MISP
- Sandbox/C2 lab/Fleet/Terminal

**Visual:** grid 4×4 modul.

**Catatan pembicara:**
“Peta ini juga peta repo: satu modul inti, satu file, satu set endpoint.”

---

# SLIDE 13 — Auth & RBAC

**Durasi:** 45 detik
**Pesan kunci:** Panel tidak terbuka; setiap request punya identitas.

**Bullet:**
- Argon2id untuk password
- Token Bearer; DB hanya menyimpan SHA-256 token
- TTL 8 jam (`GARUDA_TOKEN_TTL`)
- Rate limit + lockout progresif
- RBAC: superadmin/admin/operator/auditor
- Page guard: cookie sesi HttpOnly; tanpa sesi → 303

**Visual:** diagram login → token → API.

**Catatan pembicara:**
“Yang disimpan bukan token, tapi hash-nya. DB bocor tidak otomatis berarti sesi
aktif bocor.”

---

# SLIDE 14 — Scope-Lock ROE

**Durasi:** 50 detik
**Pesan kunci:** Batas target ditegakkan kode, bukan dokumen.

**Bullet:**
- `scope.enforce()` sebelum paket/perintah pertama
- Target di luar manifest → `ScopeViolation` + audit
- Manifest: host/CIDR lab, validitas waktu
- Berlaku untuk scout, fleet SSH, terminal
- Tidak ada bypass lewat UI

**Visual:** peta target dengan pagar merah.

**Catatan pembicara:**
“Ini yang membuat demo defensif bisa dipertanggungjawabkan: target di luar ROE
ditolak keras dan tercatat.”

---

# SLIDE 15 — EDR: Visibilitas Endpoint

**Durasi:** 45 detik
**Pesan kunci:** Agent ringan memberi inventory, FIM, auth log, dan rootkit check.

**Bullet:**
- Agent stdlib-only, Python 3.8+
- Build per-agent dengan kunci unik
- Inventory, FIM, auth log, rootkit
- Telemetri → SIEM → rule engine
- Path terlindungi tidak boleh disentuh

**Visual:** endpoint → agent → panel.

**Catatan pembicara:**
“Agent tidak butuh dependensi. Dia kirim telemetri, panel yang menilai.”

---

# SLIDE 16 — EDR: Respons Aktif lewat HITL

**Durasi:** 45 detik
**Pesan kunci:** Respons tersedia, tapi tidak pernah otomatis.

**Bullet:**
- 8 aksi: block/unblock IP, disable/enable user, kill process, quarantine file,
  collect artifacts, memory dump
- Aksi masuk `pending`; operator approve
- Aksi belum disetujui tidak dikirim
- Validasi target + path terlindungi
- Artefak: ZIP ≤ 8 MB, memory dump, SHA-256

**Visual:** antrean HITL dengan tombol Approve.

**Catatan pembicara:**
“Kami sengaja tidak memberi tombol ‘auto-block semua’. Setiap aksi sistem harus
disetujui.”

---

# SLIDE 17 — SIEM: Ingest & Indeks

**Durasi:** 45 detik
**Pesan kunci:** Ingest menerima JSON dan format jaringan, lalu menormalkan.

**Bullet:**
- Sumber + token (`X-Source-Token`)
- JSON event list atau Zeek/Suricata/JSON teks
- Batas 8 MB / 20.000 baris
- Normalisasi field umum
- Evaluasi window 10 menit
- Dedup + cooldown per rule+entity

**Visual:** alur ingest → normalize → store → evaluate.

**Catatan pembicara:**
“Window 10 menit penting: threshold lintas-batch tetap akurat, bukan hanya per
request.”

---

# SLIDE 18 — Detection Engine: 17 + 6

**Durasi:** 60 detik
**Pesan kunci:** Deteksi berlapis: perilaku jaringan, endpoint, identitas, OT.

**Bullet:**
- 17 rule native: brute force, SQLi, scan, FIM, rootkit, malware, DNS C2,
  lateral, exfil, IoC, hunt, source silent, deception ×2, UEBA, OT
- 6 rule Sigma: certutil, DNS long label, mimikatz, PowerShell encoded,
  authorized_keys, UNION SELECT
- Hot reload + toggle
- Allowlist context

**Visual:** tabel rule ringkas.

**Catatan pembicara:**
“Kami tidak mengejar jumlah rule. Kami mengejar rule yang punya kontrol false
positive dan bisa dijelaskan.”

---

# SLIDE 19 — Anti-False-Positive: 301 → 0

**Durasi:** 50 detik
**Pesan kunci:** Nol false positive diuji, bukan diasumsikan.

**Bullet:**
- Korpus 301 event benign:
  - 131 benign umum
  - 63 SQL benign
  - 100 DNS acak
  - 7 backup allowlist
- Hasil: **0 detection**
- Teknik: ambang ketat, allowlist, pengecualian paket/backup, dedup, cooldown

**Visual:** grafik 301 → 0.

**Catatan pembicara:**
“Kami sengaja memasukkan pencarian manusia seperti ‘union select example’ dan
backup terjadwal. Keduanya tidak boleh memicu alert.”

---

# SLIDE 20 — MITRE ATT&CK: 13/14

**Durasi:** 35 detik
**Pesan kunci:** Cakupan taktik terukur, bukan klaim.

**Bullet:**
- 13 dari 14 taktik tercakup
- 23 teknik
- Taktik belum: Resource Development (TA0042)
- Matriks tersedia di `/api/siem/mitre`

**Visual:** heatmap 14 kolom, 13 menyala.

**Catatan pembicara:**
“Kami memilih jujur: satu taktik belum tercakup, dan itu terlihat di matriks.”

---

# SLIDE 21 — SOAR: Otomasi dengan Rem

**Durasi:** 45 detik
**Pesan kunci:** Otomasi mempercepat, HITL menjaga.

**Bullet:**
- Playbook + trigger + run + hub
- 10 langkah allowlist
- Dedup run per (playbook, detection)
- Aksi sistem → antrean HITL
- Worker pool terbatas
- Tidak ada eksekusi kode arbitrer

**Visual:** flowchart trigger → playbook → HITL.

**Catatan pembicara:**
“SOAR kami tidak pernah menyetujui aksinya sendiri. Dia menyiapkan, manusia
memutuskan.”

---

# SLIDE 22 — Case Management

**Durasi:** 35 detik
**Pesan kunci:** Investigasi punya wadah dan jejak.

**Bullet:**
- Observable: ip/domain/hash/url/user/file/process/email
- Evidence ≤ 2 MB + SHA-256 + unduh
- Timeline gabungan: insiden + catatan + observable + evidence + detection
- UI Case Explorer di `/ops`

**Visual:** timeline dengan kartu bukti.

**Catatan pembicara:**
“Case membuat investigasi bisa diserahkan ke shift berikutnya tanpa kehilangan
konteks.”

---

# SLIDE 23 — Threat Hunting

**Durasi:** 35 detik
**Pesan kunci:** Hunt berulang otomatis, bukan pencarian manual sekali pakai.

**Bullet:**
- Hunt tersimpan: query, source, type, jadwal, threshold
- Jadwal 30..86.400 detik
- Hasil ≥ threshold → `HUNT-ALERT-001`
- Scheduler 30 detik
- UI Saved Hunts di `/ops`

**Visual:** kartu hunt + jadwal.

**Catatan pembicara:**
“Hunt yang bagus tidak berhenti di satu pencarian. Dia menjadi deteksi terjadwal.”

---

# SLIDE 24 — UEBA

**Durasi:** 35 detik
**Pesan kunci:** Baseline perilaku user, skor yang bisa dijelaskan.

**Bullet:**
- Baseline 30 hari, min 20 event auth
- +30 jam langka, +40 IP baru, +20 lonjakan frekuensi
- Skor ≥ 70 → detection
- Recompute manual atau tiap 300 s

**Visual:** grafik skor user.

**Catatan pembicara:**
“Skornya bukan kotak hitam: setiap kenaikan punya alasan yang bisa dibaca
operator.”

---

# SLIDE 25 — Deception

**Durasi:** 30 detik
**Pesan kunci:** Umpan murah, sinyal mahal.

**Bullet:**
- Honeytoken user (`svc-backup`)
- Canary path (`canary.txt`)
- Dipakai/dibaca → detection high
- Kelola via UI `/ops` atau API

**Visual:** umpan di antara aset.

**Catatan pembicara:**
“Deception memberi sinyal yang hampir tidak mungkin false positive: tidak ada
alasan sah untuk memakai akun umpan.”

---

# SLIDE 26 — OT / ICS

**Durasi:** 35 detik
**Pesan kunci:** Write tak sah ke PLC adalah sinyal dampak.

**Bullet:**
- Modbus TCP 502, DNP3 20000
- Parse unit id, function code, register
- Write FC 5/6/15/16 + `authorized=false` → alert high
- Inventori device + state

**Visual:** diagram PLC/RTU → panel.

**Catatan pembicara:**
“Kami tidak mengklaim kontrol penuh OT. Kami memberi visibilitas pada perintah
tulis yang tidak sah.”

---

# SLIDE 27 — Source Health

**Durasi:** 30 detik
**Pesan kunci:** Sumber yang diam adalah kegagalan deteksi.

**Bullet:**
- Status: active / idle / silent / disabled
- Silent > 900 detik
- Alert hanya jika `event_count ≥ 5`
- Sekali per jam per sumber

**Visual:** kartu status feed.

**Catatan pembicara:**
“Feed mati berarti buta. Karena itu kesehatan sumber adalah detection juga.”

---

# SLIDE 28 — Vulnerability Management

**Durasi:** 40 detik
**Pesan kunci:** Prioritas berbasis eksploitasi nyata, bukan hanya CVSS.

**Bullet:**
- CISA KEV + FIRST EPSS + NVD
- `priority = severity_weight × (0.4 + EPSS) + 3.0 jika KEV`
- Top-10 di dashboard
- Sync manual/terjadwal

**Visual:** tabel prioritas dengan flag KEV.

**Catatan pembicara:**
“CVSS tinggi belum tentu dieksploitasi. KEV dan EPSS membuat prioritas lebih
jujur.”

---

# SLIDE 29 — Threat Intel: MISP & STIX

**Durasi:** 35 detik
**Pesan kunci:** IoC masuk dan keluar dengan format standar.

**Bullet:**
- MISP push/pull
- STIX 2.0 export/import
- Tipe: ip/domain/hash/url/email
- Batas body 2 MB
- Diuji dengan mock MISP lokal

**Visual:** alur MISP ↔ panel ↔ rule.

**Catatan pembicara:**
“Intel tidak berhenti di dashboard; IoC yang masuk langsung dipakai rule
`IOC-MATCH-001`.”

---

# SLIDE 30 — 0-Day Radar

**Durasi:** 35 detik
**Pesan kunci:** CVE diperkaya, bukan sekadar daftar.

**Bullet:**
- NVD (CVSS/CWE/CPE), KEV, Exploit-DB, GitHub PoC, EPSS
- Kategorisasi otomatis
- Feed, CVE, PoC fresh, vendor
- Sumber gratis/free-tier

**Visual:** kartu CVE dengan badge KEV/EPSS.

**Catatan pembicara:**
“Operator langsung tahu: ini apa, siapa yang diserang, dan apakah sudah ada
exploit publik.”

---

# SLIDE 31 — Malware Sandbox

**Durasi:** 40 detik
**Pesan kunci:** Eksekusi terisolasi dengan chain-of-custody.

**Bullet:**
- Static analysis
- Dynamic: container disposable, network none, non-root, read-only, cap drop
- Timeout 30 s, limit mem/CPU
- VirusTotal opsional
- Hash sample + hash hasil

**Visual:** kotak isolasi dengan sample masuk/keluar.

**Catatan pembicara:**
“Worker tidak pernah menyentuh vault, database, SSH, atau jaringan. Sample masuk
lewat stdin, hasil keluar lewat stdout.”

---

# SLIDE 32 — C2 Lab: Menguji Deteksi dari Sisi Penyerang

**Durasi:** 40 detik
**Pesan kunci:** Lab C2 ada untuk memvalidasi deteksi, bukan untuk operasi.

**Bullet:**
- Listener: mtls/http/https/dns/wg
- Implant session/beacon, plant key 128-bit
- Tasking + loot + audit
- **Hanya untuk lab/ROE; jangan diekspos publik**

**Visual:** diagram listener → implant → panel, dengan label “LAB ONLY”.

**Catatan pembicara:**
“Kami memakai C2 untuk membuktikan deteksi kami bekerja terhadap perilaku nyata.
Ini alat lab, bukan bagian dari alur respons.”

---

# SLIDE 33 — Fleet & Patch

**Durasi:** 40 detik
**Pesan kunci:** Kelola node dengan verifikasi identitas dan rollback.

**Bullet:**
- Enroll + keypair ed25519
- Known-host TOFU; key berubah → tolak
- Patroli periodik
- Patch: propose → verify → apply → backup → rollback
- Scope-lock pada setiap koneksi

**Visual:** node grid dengan status.

**Catatan pembicara:**
“MITM dicegah di lapisan koneksi, bukan diharapkan dari konfigurasi.”

---

# SLIDE 34 — Web Terminal

**Durasi:** 30 detik
**Pesan kunci:** Shell ke node sendiri, ter-scope dan diaudit.

**Bullet:**
- WebSocket ↔ PTY ↔ SSH
- Hanya node ter-enroll + in-scope
- Token auth
- Audit TERM_OPEN/CLOSE
- Bukan C2: tanpa listener/persistence

**Visual:** terminal di browser.

**Catatan pembicara:**
“Ini bukan backdoor. Ini operator sah masuk ke mesin yang memang dikelolanya.”

---

# SLIDE 35 — Identity / LDAP

**Durasi:** 35 detik
**Pesan kunci:** Integrasi AD/LDAP dengan degradasi yang jelas.

**Bullet:**
- Lookup, disable, enable user
- StartTLS/CA/insecure/dry-run
- LDAP mati → platform tetap 200
- Lookup/disable → 400 dengan sebab, bukan 500

**Visual:** AD ↔ panel dengan status.

**Catatan pembicara:**
“Kegagalan dependensi tidak boleh membuat panel ikut mati. Kami memisahkan
kegagalan dengan pesan yang bisa ditindaklanjuti.”

---

# SLIDE 36 — UI/UX: Satu Konsol

**Durasi:** 40 detik
**Pesan kunci:** Navigasi mengikuti pekerjaan operator, bukan struktur database.

**Bullet:**
- Operasi & Insiden: Dashboard, **SOC Ops**, HITL, Laporan
- Intelijen: Radar, Hunting, Sandbox, Agen
- Armada & Akses: Fleet, Terminal, User
- EDR & SIEM: EDR, SIEM, SOAR
- C2 Operations (lab)
- `/ops`: hunt, health, UEBA, deception, OT, case

**Visual:** screenshot top nav + `/ops`.

**Catatan pembicara:**
“SOC Ops kami taruh di Operasi & Insiden karena isinya cockpit harian: hunt,
kesehatan feed, case, deception, OT.”

---

# SLIDE 37 — Deployment & Operasi

**Durasi:** 40 detik
**Pesan kunci:** Satu perintah untuk demo, satu jalur untuk produksi.

**Bullet:**
- `make doctor` → `make up` → `make demo`
- Docker Compose 5 service (portal, attack stream, orchestrator, 2 fleet node)
- Local fallback tanpa Docker
- Clean install 98 detik
- Migrasi zip / install bersih
- Port 18000 (panel), 18001 (lab)

**Visual:** terminal dengan tiga perintah.

**Catatan pembicara:**
“Dari nol sampai demo di bawah dua menit, dan tetap bisa jalan tanpa Docker.”

---

# SLIDE 38 — Bukti QA

**Durasi:** 50 detik
**Pesan kunci:** Semua klaim punya artefak.

**Bullet:**
- E2E 58/58 (~3–6 s) — `e2e-report.json`
- FP 301 → 0 — `fp-report.json`
- Load 100.000, 0 loss, p50 601 ms / p95 2.509 ms — `benchmark.md`
- Unit 28/28
- Clean install 98 s
- LDAP degradation 400, bukan 500

**Visual:** tabel bukti + nama file.

**Catatan pembicara:**
“Kami tidak minta dipercaya. File buktinya ada di repo dan bisa dijalankan ulang.”

---

# SLIDE 39 — Postur Keamanan & Risiko Residual

**Durasi:** 50 detik
**Pesan kunci:** Kendali kuat, risiko residual disebut jujur.

**Bullet:**
- Kontrol: Argon2id, token hash, RBAC, scope, vault, TOFU, HITL, audit, sandbox
- Residual: belum MFA, belum CSRF eksplisit, TLS di reverse proxy, SQLite single-node
- C2 lab harus diisolasi
- Sigma subset

**Visual:** dua kolom “kontrol” vs “residual”.

**Catatan pembicara:**
“Kami lebih suka menyebut batas daripada mengklaim sempurna. Roadmap kami
langsung menyerang residual risk ini.”

---

# SLIDE 40 — Roadmap

**Durasi:** 30 detik
**Pesan kunci:** Dari SOC-in-a-box ke platform multi-node.

**Bullet:**
1. PostgreSQL + queue untuk skala
2. MFA/SSO, CSRF, cookie HttpOnly
3. Rule pack + Sigma field map lengkap
4. HA & observability
5. Helm, SBOM, image signing
6. Kill-switch C2 lab

**Visual:** timeline 3 fase.

**Catatan pembicara:**
“Fase 1 adalah skala dan auth. Fase 2 deteksi dan HA. Fase 3 supply chain.”

---

# SLIDE 41 — Penutup

**Durasi:** 20 detik
**Pesan kunci:** Satu control plane, manusia di gerbang, bukti di audit.

**Bullet:**
- CAKRA SIAGA
- Detect → Decide → Act → Prove
- HITL + scope-lock + audit
- Siap demo

**Visual:** wordmark + kontak.

**Catatan pembicara:**
“CAKRA SIAGA: satu panel, manusia di gerbang, dan bukti yang bisa diaudit.
Terima kasih.”

---

# BACKUP SLIDE A — Peta API

**Gunakan saat:** juri bertanya “apa saja endpoint-nya?”

**Bullet:**
- 163 route; referensi lengkap di `docs/DOKUMENTASI-LENGKAP.md` §27
- Kelompok: halaman, auth/users, pipeline, fleet, agent, radar, hunting, sandbox,
  C2, EDR, SIEM, SOAR, Sigma, identity, MISP, vuln, hunts, case, source health,
  UEBA, deception, OT, artefak
- Auth: Bearer, superadmin, source-token, agent-key, plant-key, page guard

**Catatan pembicara:**
“Kami tidak menghafal 163 endpoint; kami menghafal kelompok dan aturan auth-nya.”

---

# BACKUP SLIDE B — Model Data

**Gunakan saat:** pertanyaan tentang state/audit.

**Bullet:**
- 51 tabel, SQLite WAL
- Domain: inti/audit, pipeline, fleet, EDR, SIEM, SOAR, hunting, case, UEBA,
  deception, intel, sandbox, C2, identity
- Audit: SQLite + `audit.jsonl` append-only

**Catatan pembicara:**
“Satu database berarti satu transaksi, satu backup, satu sumber kebenaran.”

---

# BACKUP SLIDE C — Perbandingan Rule

**Gunakan saat:** pertanyaan “kenapa rule-nya sedikit?”

**Bullet:**
- 17 native + 6 Sigma = 23
- Fokus pada kontrol FP dan penjelasan
- Setiap rule punya severity, kategori, MITRE, dan bukti
- Sigma hot reload untuk menambah tanpa restart

**Catatan pembicara:**
“Rule sedikit tapi teruji lebih baik daripada ratusan rule yang tidak dipercaya.”

---

# BACKUP SLIDE D — Demo Checklist

**Gunakan saat:** sebelum naik panggung.

**Bullet:**
- [ ] Server hidup (`/api/health` 200)
- [ ] Login berhasil
- [ ] Pipeline jalan (`POST /api/run`)
- [ ] HITL punya minimal satu aksi
- [ ] `/ops` terbuka
- [ ] SIEM punya detection
- [ ] Case bisa dibuka
- [ ] Artefak bisa diunduh
- [ ] Browser sudah reload (cache JS terbaru)
- [ ] Fallback: screenshot tiap langkah

**Catatan pembicara:**
“Kalau jaringan mati, demo tetap jalan lokal; screenshot adalah jaring pengaman.”

---

# SKRIP DEMO 6 MENIT

| Waktu | Aksi | Yang dikatakan |
|---|---|---|
| 0:00 | Buka dashboard | “Ini satu control plane; angka di atas adalah state nyata.” |
| 0:30 | Login | “Argon2id, token hash-only, RBAC.” |
| 0:50 | Klik **Jalankan Pipeline** | “Scout → Analyst → SOC → Infra; LLM opsional.” |
| 1:40 | Buka antrean HITL | “Aksi berisiko menunggu saya. Saya setujui satu.” |
| 2:20 | Approve aksi | “Sekarang baru dikirim ke agent.” |
| 2:50 | Buka `/ops` | “Cockpit harian: hunt, health, UEBA, deception, OT, case.” |
| 3:20 | Jalankan hunt | “Hunt tersimpan; hasil di atas ambang menjadi alert.” |
| 3:50 | Buka SIEM detection | “Rule, severity, MITRE, evidence.” |
| 4:20 | Buka case | “Observable, evidence, timeline.” |
| 4:50 | Unduh artefak EDR | “ZIP + SHA-256; chain-of-custody.” |
| 5:20 | Buka source health | “Feed diam juga detection.” |
| 5:40 | Tutup | “Detect → Decide → Act → Prove.” |

**Rencana cadangan:**

- Jika Docker mati: `make up-local`.
- Jika ngrok mati: demo di `127.0.0.1`.
- Jika LLM mati: rules-only tetap jalan.
- Jika LDAP mati: tunjukkan 400 yang jelas (ini fitur, bukan kegagalan).

---

# BANK Q&A

### 1. “False positive-nya bagaimana?”
Korpus 301 event benign (termasuk 63 SQL benign, 100 DNS acak, 7 backup) → 0
detection. Kontrol: ambang ketat, allowlist, pengecualian paket/backup, dedup,
cooldown. Bukti: `fp-report.json`.

### 2. “Apakah ini aman dijalankan di jaringan nyata?”
Panel punya auth, RBAC, rate limit, page guard, scope-lock, audit. Risiko residual:
belum MFA/CSRF, TLS di reverse proxy, SQLite single-node. Untuk produksi: pasang
TLS, MFA, dan isolasi C2 lab.

### 3. “Kenapa C2 ada di produk defensif?”
Untuk **menguji deteksi** dari sisi penyerang di lab/ROE. Bukan bagian alur respons;
jangan diekspos publik. Bisa dimatikan/diisolasi.

### 4. “Apakah LLM wajib?”
Tidak. Gateway punya circuit-breaker dan fallback rules-only. Demo tetap hidup
tanpa internet/API key.

### 5. “Skalanya sampai berapa?”
Uji 100.000 event/10 menit, 0 loss, p95 2,5 s. Untuk 100k EPS perlu PostgreSQL +
queue + multi-node; itu roadmap.

### 6. “Bagaimana dengan MITRE coverage?”
13/14 taktik, 23 teknik. Resource Development belum; terlihat jujur di matriks
`/api/siem/mitre`.

### 7. “Apa bedanya dengan Splunk/Elastic/Wazuh?”
Bukan pengganti skala enterprise. Posisi: SOC-in-a-box offline-capable, HITL,
scope-lock, audit, cepat di-deploy.

### 8. “Bagaimana audit trail-nya?”
`events.audit()` menulis SQLite + `audit.jsonl` append-only. Aksi operator, agent,
callback implant, HITL, scope violation tercatat.

### 9. “Bagaimana mencegah MITM SSH?”
Known-host TOFU: fingerprint direkam saat enroll; key berubah → koneksi ditolak +
audit `HOST_KEY_MISMATCH`.

### 10. “Kredensial disimpan di mana?”
Vault Argon2id→HKDF-SHA256→XChaCha20-Poly1305. DB hanya `cred_ref`; passphrase
tidak disimpan.

### 11. “Bagaimana menangani LDAP mati?”
Platform tetap 200; lookup/disable → 400 dengan pesan “LDAP tidak tersedia: …”.
Tidak ada 500. Bukti: `docs/ldap-degradation.md`.

### 12. “Apakah sandbox aman?”
Container disposable, `network_mode=none`, non-root, read-only, `cap_drop=ALL`,
tanpa mount/secret, limit mem/CPU, timeout 30 s; sample via stdin, hasil via stdout.

### 13. “Bagaimana menambah deteksi baru?”
Tambah rule native di `detect.py` atau YAML Sigma di `rules/sigma/`; reload panas
via `/api/sigma/reload`.

### 14. “Apa yang terjadi jika sumber log mati?”
`SOURCE-SILENT-001` setelah 900 s, dengan syarat `event_count ≥ 5`; sekali per jam.

### 15. “Apakah bisa jalan tanpa Docker?”
Ya: `make up-local` (Python + Uvicorn). Sandbox dynamic butuh Docker; static tetap
jalan.

### 16. “Bagaimana backup/restore?”
Backup `garuda.db`, `audit.jsonl`, `vault.enc`, `$SSH_DIR`, `reports/`; restore
dokumentasi di `RESTORE.md`.

### 17. “Apakah ada MFA?”
Belum. Roadmap: TOTP/SSO/OIDC, CSRF token, cookie HttpOnly + SameSite.

### 18. “Kenapa SQLite?”
Satu node, mudah diaudit/backup, WAL cukup untuk demo. Skala multi-node → PostgreSQL.

---

# VERSI 10 MENIT

Gunakan slide: **1, 2, 4, 6, 8, 9, 12, 18, 19, 21, 31, 36, 38, 39, 41**.
Demo dipangkas: login → pipeline → HITL → `/ops` → SIEM → case (3 menit).

---

# VERSI 5 MENIT (LIGHTNING)

1. Cover (10 s)
2. TL;DR (30 s)
3. Masalah (30 s)
4. Solusi + arsitektur (60 s)
5. Deteksi + anti-FP (60 s)
6. HITL + scope (40 s)
7. Bukti QA (40 s)
8. Penutup (20 s)

---

# CHECKLIST SEBELUM PRESENTASI

- [ ] `curl /api/health` → 200
- [ ] Login berhasil; token valid
- [ ] `garuda.js?v=20261108b` termuat (hard reload)
- [ ] `/ops` terbuka dari **Operasi & Insiden → SOC Ops**
- [ ] Minimal satu detection & satu aksi HITL tersedia
- [ ] Artefak EDR bisa diunduh
- [ ] Screenshot cadangan untuk setiap langkah demo
- [ ] Slide angka cocok dengan `e2e-report.json`, `fp-report.json`, `benchmark.md`
- [ ] Tidak menampilkan password/token di layar
- [ ] C2 lab tidak diekspos ke jaringan publik

---

*Materi ini diturunkan dari kode dan hasil uji `v0.9-finalist`. Perbarui angka
setelah menjalankan ulang `make e2e`, `make fp`, dan `make bench`.*
