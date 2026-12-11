# Hyperautomation & Unified SOC — fitur baru

## 1. Unified dashboard (halaman `/unified` sudah dihapus)
Datanya tetap tersedia lewat API di bawah. Dulu halaman ini berisi:
- KPI: MTTD, MTTR, FP rate, efektivitas automasi, volume deteksi (7 hari).
- Graf korelasi XDR (force layout, drag/zoom/pan).
- Playbook builder no-code + simulasi dry-run.
- Deteksi terbaru per tenant + tenant switcher.

## 2. Korelasi XDR (`GET /api/xdr/graph`)
Node: ip/entity, host, user, process, detection, incident, action (SOAR run), IoC.
Edge: `triggers`, `touches`, `belongs`, `responds`, `maps`.
Parameter: `tenant`, `hours`, `detection_id` (fokus satu deteksi).

## 3. No-code playbook builder + simulasi
- Kirim `steps` JSON ke `POST /api/soar/playbooks`.
- `POST /api/soar/simulate` menjalankan dry-run: semua langkah hanya di-preview,
  tidak ada yang ditulis atau dikirim. Langkah baca (`enrich`) tetap jalan.
  Output `trail` per langkah dengan status `ok|simulated|skipped|error` + ctx.

## 4. Metrik (`GET /api/metrics/summary?days=7&tenant=`)
- **MTTD**: median selisih deteksi vs event pertama terkait (jendela ±15 mnt).
- **MTTR**: median buka→tutup insiden (`resolved`/`closed`).
- **FP rate**: `false_positive / triaged` (bukan /total, agar tidak bias open).
- **Automasi**: success rate SOAR run + antrean HITL + rasio auto-run.
- Volume deteksi harian.

## 5. Penilaian hyperautomation (`GET /api/hyperautomation/assess`)
- `automation_coverage`: persentase rule yang punya trigger SOAR.
- `auto_ratio`: porsi respons non-HITL.
- Rekomendasi deterministik: rule berisik, rule aktif tanpa trigger, success
  rate rendah, antrean HITL menumpuk.

## Posisi terhadap hyperautomation (Gartner)
Sudah: orkestrasi event-driven end-to-end di SOC, automasi terukur,
rekomendasi berbasis metrik, simulasi sebelum deploy, multi-tenant SIEM.
Belum: RPA lintas sistem bisnis, process mining, low-code untuk proses
non-security, otonomi tanpa HITL (sengaja, by design).
