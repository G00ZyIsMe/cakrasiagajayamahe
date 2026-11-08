# Changelog — CAKRA SIAGA

## v0.9.1 — 2026-11-08

### UI/UX
- Navigasi diringkas 5 grup/16 item → **4 grup/13 item**; SOC Ops tetap di
  Operasi & Insiden, C2 dipisah ke Akses & Lab.
- Hover dropdown diperbaiki (jembatan 10 px) dan klik label grup langsung
  menuju halaman utama grup.
- Semua tabel > 8 baris mendapat pencarian, jumlah baris, page size
  (10/25/50/100), dan paginasi klien; aman untuk tabel dinamis.
- Cache-bust `garuda.js`/`garuda.css` → `v20261108c`.

### Performa
- Radar v2: enrichment CVE paralel (8 worker), limit dibatasi 1..100;
  panggilan cache ~30 ms untuk 30 CVE.

### Kualitas
- `tools/feature_audit.py`: 37 check API/state + kontrak UI (0 FAIL).
- `tools/ui_audit.py`: 12 check browser Playwright (0 FAIL).
- `docs/FEATURE-AUDIT.md`: kriteria PASS/FAIL/SKIP dan matriks hasil.

## v0.9-finalist — 2026-11-08

### Deteksi & korelasi
- **NET-DNS-C2-001**: tunnel DNS (label panjang, volume TXT, domain baru) — 2 vektor.
- **NET-LATERAL-001**: lateral SMB; ambang ADMIN$ kini menghitung host ADMIN$ unik
  (>=3), sehingga backup terjadwal ke 2 host tidak lagi false positive.
- **NET-EXFIL-001**: upload anomali volume + rasio keluar/masuk >=4:1 + domain baru.
- **6 rule baru**: HUNT-ALERT-001, SOURCE-SILENT-001, DECEPTION-001/002,
  UEBA-ANOMALY-001, OT-ANOMALY-001. MITRE coverage 13/14 taktik.

### Hunting & case management
- Hunt tersimpan dengan jadwal 30..86400 s, ambang hasil, alert otomatis, dan UI `/ops`.
- Case management: observables terstruktur (ip/domain/hash/url/user/file/email/process),
  evidence locker (<=2 MB, SHA-256, unduh), timeline gabungan insiden + catatan +
  observables + evidence + deteksi terkait.

### Respons & artefak
- `memory_dump` dan `collect_artifacts` menghasilkan ZIP + SHA-256, upload base64,
  unduh via `/api/edr/artifacts/{id}/download`.
- Sigma loader: 6 rule (3 komunitas: certutil download, mimikatz, PowerShell encoded),
  reload panas dari UI/API.

### Intel & vulnerability
- EPSS + NVD sync harian, prioritas = severity x (0.4 + EPSS) + bonus KEV,
  dashboard top-10; pengganti 6 CVE hardcoded.
- MISP push/pull nyata (diuji mock MISP lokal), STIX 2.0 export/import.

### Kualitas
- `make e2e` 58/58 lulus (agent, deteksi, response, hunt, case, OT, artefak).
- `make fp` 301 event benign -> 0 detection.
- `make bench` 100.000 event Zeek (10.000/menit x 10 menit): 100.000 diterima,
  0 hilang, 0 error, p50 601 ms / p95 2.509 ms.
- Instalasi bersih (doctor → reset → up-local → demo) 98 detik, target <5 menit.
- Degradasi AD/LDAP: platform tetap 200, lookup/disable menjawab 400 dengan sebab
  "LDAP tidak tersedia: ... Connection refused" (bukan 500).
