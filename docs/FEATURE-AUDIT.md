# Audit Fitur — CAKRA SIAGA

**Tanggal:** 8 November 2026
**Target:** server lokal `http://127.0.0.1:8080` (data demo)
**Alat:** `tools/feature_audit.py` (API/state) + `tools/ui_audit.py` (browser)
**Hasil:** **37/37 PASS** (API) · **12/12 PASS** (UI) · **0 FAIL** · **0 SKIP**

---

## 1. Kriteria Lulus (ditetapkan di skrip, bukan oleh server)

| Status | Arti |
|---|---|
| **PASS** | HTTP 200 **dan** bentuk data sesuai: key wajib ada, tipe benar, jumlah minimum terpenuhi. |
| **FAIL** | HTTP != 200, key wajib hilang, tipe salah, halaman tanpa shell, atau invariant UI tidak terpenuhi. |
| **SKIP** | Fitur bergantung jaringan eksternal (Radar) dan sumber tidak dapat dihubungi. Bukan kegagalan produk. |

Mutasi diuji dengan **create → verify → delete** agar state demo tidak kotor:
deception token, SOAR playbook, dan saved hunt. Tidak ada aksi destruktif
(block/kill/quarantine) yang dijalankan.

---

## 2. Matriks API (`tools/feature_audit.py`)

### Gerbang akses
| Check | Kriteria | Hasil |
|---|---|---|
| `/api/state` tanpa token | 401 | PASS |
| `/ops` tanpa sesi | 303 → `/` (redirect tidak diikuti) | PASS |
| `/api/health` | 200, `ok=true` | PASS |
| `/api/login` | 200 + token | PASS |
| `/api/me` | username = akun login | PASS |

### State & modul
| Modul | Endpoint | Key wajib | Hasil |
|---|---|---|---|
| Dashboard | `/api/state` | findings, alerts, actions, assets, audit | PASS |
| Pipeline agen | `/api/agents` | agents | PASS |
| EDR | `/api/edr/state` | stats, endpoints, fim, actions, detections | PASS |
| SIEM | `/api/siem/state` | stats, sources, events, detections, rules | PASS |
| SOAR | `/api/soar/state` | playbooks, triggers, runs | PASS |
| Sigma | `/api/sigma/state` | rules, count | PASS |
| Saved hunts | `/api/hunts` | hunts | PASS |
| Vulnerability | `/api/vuln/state` | entries, by_severity | PASS |
| Source health | `/api/siem/sources/health` | sources | PASS |
| UEBA | `/api/ueba/users` | users | PASS |
| Deception | `/api/deception/state` | tokens | PASS |
| OT/ICS | `/api/ot/state` | devices | PASS |
| Artefak EDR | `/api/edr/artifacts` | artifacts | PASS |
| C2 lab | `/api/c2/state` | listeners, implants, sessions | PASS |
| Users | `/api/users` | users | PASS |
| Hunting | `/api/hunting/providers` | providers | PASS |
| Sandbox | `/api/sandbox/health`, `/api/sandbox/jobs` | ok, isolation | PASS |

### Deteksi & laporan
| Check | Kriteria | Hasil |
|---|---|---|
| MITRE | 14 taktik | PASS (14) |
| Rule native | >= 17 | PASS (17) |
| Sigma | >= 6 | PASS (6) |
| Laporan | 200 `text/html` + memuat `CAKRA` | PASS |
| 13 halaman | 200 + shell `garuda.js` | PASS |

### Fitur aktif (mutasi + cleanup)
| Fitur | Aksi | Hasil |
|---|---|---|
| Sigma reload panas | `POST /api/sigma/reload` | PASS (6 rule) |
| Source health check | `POST /api/siem/sources/health/check` | PASS |
| Deception | add token → delete | PASS |
| SOAR | create playbook → delete | PASS |
| Saved hunt | save → run → delete | PASS |
| Radar feed | `POST /api/radar/v2/feed` | PASS (5 CVE) |

---

## 3. Matriks UI (`tools/ui_audit.py`, Playwright + Chromium)

| Check | Kriteria | Hasil |
|---|---|---|
| Jumlah grup nav | tepat 4 | PASS |
| Label grup | Operasi & Insiden, Intelijen & Analisis, Infrastruktur, Akses & Lab | PASS |
| Hover | dropdown tampil | PASS |
| Jembatan hover | dropdown tetap terbuka saat kursor turun ke item | PASS |
| Klik item | navigasi ke halaman item | PASS |
| Klik label grup | navigasi ke halaman utama grup | PASS |
| Toolbar tabel | muncul pada tabel > 8 baris | PASS |
| Paginasi default | <= 25 baris | PASS |
| Page size 10 | tepat 10 baris | PASS |
| Pencarian | hanya baris yang memuat kata kunci | PASS |
| `/ops` | shell termuat | PASS |

---

## 4. Perbaikan yang Dipicu Audit

1. **Nav hover "ngeselin"** — dropdown berjarak 8 px dari trigger sehingga
   menutup saat kursor bergerak turun. Ditambah jembatan hover 10 px
   (`.garuda-nav-item::after`). Klik label grup kini langsung menuju halaman
   utama grup; di layar kecil tap pertama membuka daftar.
2. **Tabel tanpa pencarian** — enhancer global di `garuda.js`: search, jumlah
   baris, page size (10/25/50/100), prev/next, empty-state, dan
   `MutationObserver` untuk tabel yang dirender belakangan. Toolbar hanya
   muncul bila baris > 8 agar tidak menambah clutter.
3. **Navigasi terlalu ramai** — 5 grup/16 item menjadi **4 grup/13 item**:
   Pipeline Agen pindah ke Operasi; EDR/SIEM/SOAR/Fleet/Terminal digabung ke
   Infrastruktur; C2 dan Users ke Akses & Lab. SOC Ops tetap di Operasi &
   Insiden.
4. **Radar lambat saat cache dingin** — enrichment NVD/EDB per CVE kini paralel
   (8 worker) dan `limit` dibatasi 1..100. Panggilan kedua memakai cache
   (30 ms untuk 30 CVE).
5. **Temuan audit yang ternyata salah target skrip** — guard `/ops` memang 303
   (urllib mengikuti redirect), Sigma ada di `/api/sigma/state`, dan
   `/api/vuln/state` memakai `entries`/`by_severity`; skrip diperbaiki, bukan
   kode produksi.

---

## 5. Batas yang Masih Ada

- Aksi HITL destruktif (block/kill/quarantine) **tidak** dijalankan otomatis
  oleh audit; pengujiannya ada di E2E dengan endpoint lab.
- Fitur bergantung jaringan (Radar, MISP, NVD/KEV/EPSS) akan **SKIP**, bukan
  FAIL, bila sumber tidak dapat dihubungi.
- UI audit membutuhkan Playwright + Chromium sistem; tanpa itu hasilnya SKIP.
- Audit memakai akun demo; di produksi jalankan dengan akun uji berrole
  `auditor` dan jangan mencetak token ke log.

---

## 6. Reproduksi

```bash
python3 tools/feature_audit.py          # 37 check API + kontrak UI statis
python3 tools/ui_audit.py               # 12 check browser
python3 tools/e2e.py                    # 58 check end-to-end
cat feature-audit.json ui-audit.json e2e-report.json
```
