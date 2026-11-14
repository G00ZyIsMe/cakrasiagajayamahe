# Multi-Tenant (Fase 1 — SIEM)

## Model
Kolom `tenant_id` ditambahkan ke `siem_sources`, `siem_events`,
`siem_detections`, `siem_incidents`. Semua filter lewat helper terpusat
`server/core/tenancy.py` — tidak ada klausa tenant tulisan tangan di query.

- Default tenant: `default`. Data lama (migrasi) otomatis masuk `default`.
- Nama source di-prefix: `<tenant>/<nama>` → token unik per tenant.
- Isolasi meliputi: penyimpanan event, jendela evaluasi deteksi (`_recent`),
  dedup/cooldown (per rule+entity+tenant), state, dan search.

## Cara pakai

### 1. Buat source per tenant
```bash
curl -X POST "$BASE/api/siem/sources?tenant=acme" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"fw","kind":"log"}'
# → {"id":..,"token":"..."}  (source tersimpan sebagai "acme/fw")
```

### 2. Ingest event
Token source sudah membawa tenant-nya — tidak perlu parameter tambahan:
```bash
curl -X POST "$BASE/api/siem/ingest" -H "X-Source-Token: $SRCTOKEN" \
  -H "Content-Type: application/json" -d '{"events":[...]}'
```
Untuk `POST /api/siem/ingest/net` kirim header `X-Garuda-Tenant: acme`.

### 3. Baca state per tenant
```bash
curl "$BASE/api/siem/state?tenant=acme"     -H "Authorization: Bearer $TOKEN"
curl "$BASE/api/siem/search?tenant=acme&q=" -H "Authorization: Bearer $TOKEN"
curl "$BASE/api/tenants"                    -H "Authorization: Bearer $TOKEN"
```

## Batasan fase 1 (disengaja)
- SOAR / EDR / C2 / fleet belum tenant-scoped.
- RBAC belum memetakan user → tenant (semua role bisa memilih tenant lewat query).
- Tabel di luar keempat tabel SIEM tidak bermigrasi.

Roadmap fase 2: tenant-scoped SOAR playbook, mapping user→tenant di auth,
dan isolasi data EDR.
