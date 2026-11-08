# Uji instalasi bersih

Skenario: salin repo ke direktori kosong (tanpa `data/`, `reports/`, `.venv/`),
lalu jalankan urutan operator dari nol. Target: < 5 menit sampai demo selesai.

```bash
tar --exclude='./data' --exclude='./reports' --exclude='./.venv' -cf - . \
  | (cd /tmp/opencode/cakra-clean && tar -xf -)
cd /tmp/opencode/cakra-clean
make doctor
make reset
make up-local UVICORN="python3 -m uvicorn"
make demo
```

Hasil 2026-11-08:

| langkah | hasil |
|---|---|
| `make doctor` | Python 3.13.12, port 18000/18001 bebas, `.env` OK |
| `make reset` | state demo direset |
| `make up-local` | dashboard 18000 + lab 18001 naik |
| `make demo` | pipeline selesai, `reports/latest.html`, `dt_seconds=80.1` |
| **total wall clock** | **98 detik** (≈1 m 38 s) |

Kriteria <5 menit: **lulus**.
