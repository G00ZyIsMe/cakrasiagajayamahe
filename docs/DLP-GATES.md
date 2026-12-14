# Gate deteksi DLP (CAKRA-55)

Dua gate menjaga presisi deteksi DLP agen Python (pipeline CAKRA-39). Tidak memakai
CI: keduanya dijalankan lokal atau di server dengan `tools/gates.py`.

| Gate | Kapan | Memblokir | Isi |
|---|---|---|---|
| **Gate 1** (komponen) | setiap commit / sebelum merge | merge | uji per tahap pipeline, tanpa precision/recall |
| **Gate 2** (end-to-end) | otomatis tiap malam + sebelum rilis | rilis | pipeline penuh pada golden set terkunci + dataset uji nyata |

Aturan tim: **jalankan `make gate1` sebelum merge, `make gate2` sebelum rilis.**
Gate yang gagal = jangan merge / jangan rilis sampai diperbaiki.

## Menjalankan

Dari root repo, dengan Python yang punya dependensi server dan agen
(`openpyxl`, `python-docx`, `python-pptx`, `pdfplumber`):

```
make gate1 PYTHON=~/.venvs/cakra/bin/python
make gate2 PYTHON=~/.venvs/cakra/bin/python DATASET=/home/ubuntu/data/cakra/fp-real-docs

# atau langsung
python3 tools/gates.py gate1 [--strict] [--out DIR]
python3 tools/gates.py gate2 [--dataset DIR] [--require-dataset] [--out DIR]
```

Exit code `0` = lulus, `1` = gagal, `2` = salah pemakaian.

Artefak setiap run ada di `reports/gates/<YYYYmmdd-HHMMSS>-gate1|gate2/` (folder
`reports/` tidak ikut git). Ganti lokasinya dengan `--out DIR` (folder persis) atau
variabel `CAKRA_GATE_OUT` (folder induk, run tetap diberi cap waktu). Isinya:

- `gate1.json` / `gate2.json`: hasil lengkap (angka, daftar kegagalan, per dokumen)
- `gate1.txt` / `gate2.txt`: ringkasan pendek
- Gate 1 juga menyimpan log per modul uji (`test_dlp_*.log`)

Artefak tidak memuat nilai asli (NIK, nomor kartu): hanya nama file, label, reason
code dan skor.

## Gate 1: komponen

Menjalankan tiga modul uji, masing-masing per tahap:

| Tahap | Yang diuji | Modul |
|---|---|---|
| extraction | teks DOCX (isi, tabel, header), XLSX (sheet tersembunyi, komentar), PPTX (tabel, catatan), PDF, TXT/CSV sampai ke detektor; file rusak = reason code, bukan temuan | `test_dlp_stages` |
| validation | struktur NIK (provinsi, tanggal, serial), Luhn, NPWP | `test_dlp_stages`, `test_dlp_pipeline` |
| context | label NIK / No. KTP dalam banyak ejaan: huruf besar-kecil, titik, spasi antar huruf, `No.KTP`, `No. E-KTP`, `Nomor Induk Kependudukan`, tab, spasi tak terputus, angka dikelompokkan `3201 0115 …`; sejak CAKRA-59 juga angka dan huruf lebar penuh (`ＮＩＫ：３２０１…`), label tanpa spasi (`noKTP`, `NomorKTP`, `eKTP`, `noNIK`) dan NIK bergrup `320101 150590 0001`, `3201.0115.0590.0001`, `32.01.01.150590.0001` (bentuk ini hanya dinilai sebagai NIK); label negatif (invoice, SKU) | `test_dlp_stages`, `test_dlp_pipeline` |
| scoring | lolos tepat di `confidence_min` 0.90, kuat di `confidence_strong` 0.97, di bawah ambang = `SCORE_LT_090` | `test_dlp_stages` |
| dedup | kunci = hash isi + jenis aktivitas + tujuan + jendela waktu; duplikat **tidak pernah** menyembunyikan aktivitas keluar (lokal lalu USB lalu cloud = 3 event; USB kedua = event baru; server menerima event dengan isi sama ke tujuan lain) | `test_dlp_stages`, `test_dlp_precision` |
| exclusion | pengecualian folder hanya dari konfigurasi dan wajib punya alasan tertulis (agen dan server menolak tanpa alasan); alasannya ikut keputusan `PATH_EXCLUDED` | `test_dlp_stages` |
| reason | setiap reason code punya uji yang menghasilkannya, dan semuanya sampai ke ringkasan "Alasan keputusan" | `test_dlp_stages` |

`test_dlp_precision` menguji sisi server (ingest idempoten, validasi kebijakan,
`/api/dlp/reasons`). Uji `test_golden_gate_passes` sengaja dilewati di Gate 1 karena
precision/recall adalah tugas Gate 2.

Uji yang `SKIP` karena modul Python tidak terpasang (mis. `openpyxl`) adalah masalah
lingkungan, bukan regresi. Pakai `--strict` supaya SKIP seperti itu ikut menggagalkan
gate.

## Gate 2: end-to-end

Menjalankan pipeline penuh agen (cakupan, ekstraksi, validasi, konteks, skor) dengan
`dlp_config.json` bawaan pada:

1. **Golden set** terkunci: `agent/python/tests_golden/samples/` + `manifest.json`
   (data sintetis). Versinya = sha256 dari manifest dan semua sampel, dicatat di
   artefak.
2. **Dataset uji nyata** (opsional, di luar repo): `--dataset DIR` atau
   `CAKRA_GATE_DATASET=DIR`.

Gate 2 gagal bila salah satu syarat ini tidak terpenuhi:

| Syarat | Nilai |
|---|---|
| Precision (golden + dataset) | ≥ 95% |
| False positive | < 5 per 1.000 dokumen |
| Skor setiap dokumen yang lolos | ≥ 0.90 (jumlah yang ≥ 0.97 dicatat sebagai *strong*) |
| `confidence_min` di config bawaan | ≥ 0.90 |
| Recall golden set | tidak di bawah baseline beku (`recall_baseline.json`) |
| Golden set | sha256 sama dengan yang dibekukan di baseline |
| FP produksi yang sudah dikenal | tetap negatif (`known_fps.json` + semua file `negative*` di dataset) |
| Reason code di dashboard | semua kode yang dihasilkan agen muncul di `GET /api/dlp/reasons` (sumber kartu "Alasan keputusan") dengan jumlah yang sama |

Bukti dashboard dibuat sungguhan: dokumen dipindai oleh agen asli (vektor folder PC),
payload yang dikirim shipper ditangkap lalu dikirim ulang ke `POST /api/dlp/ingest`
pada panel sementara (DATA_DIR sementara, dihapus setelah run), lalu
`/api/dlp/reasons` dibaca dan dibandingkan. Gate juga gagal bila file yang dikirim
agen berbeda dari file yang lolos pipeline.

### Baseline beku dan golden set

`agent/python/tests_golden/recall_baseline.json` menyimpan recall golden set dan
sha256-nya. Bila sampel atau manifest berubah, Gate 2 gagal dengan pesan
"golden set changed". Itu disengaja: tinjau perubahannya, lalu bekukan ulang:

```
python3 tools/gates.py freeze-baseline --note "alasan perubahan"
```

dan commit `recall_baseline.json` bersama perubahan golden set. Setiap false positive
baru dari produksi ditambahkan ke golden set sebagai kasus sintetis yang mirip (label
`neg`) dan dicatat di `known_fps.json`.

`tests_golden/baseline.json` (detektor 2.5 lama) tetap dipakai
`python -m agent.python.tests_golden.gate` sebagai pembanding historis.

### Dataset uji nyata

Dokumen uji tim (mis. `/home/ubuntu/data/cakra/fp-real-docs/`) **tidak pernah**
masuk repo. Label diambil dari nama file: nama berawalan `negative` = tidak boleh
terdeteksi, selain itu = harus terdeteksi. File tersembunyi, file berawalan `_` dan
skrip (`.py`, `.sh`, `.ps1`, `.bat`) dilewati; skrip generator tim tidak pernah
dijalankan.

Pada run pertama Gate 2 menulis `cakra-gate-labels.json` di folder dataset (bukan di
repo). Menulis ulang setelah menambah file:

```
python3 tools/gates.py labels /home/ubuntu/data/cakra/fp-real-docs
```

Label bisa diedit tangan (`"label": "pos"|"neg"`, `"known_fp": true`). File yang
berubah sejak dilabeli dilaporkan sebagai peringatan. Untuk ikut mengunci recall
dataset: `python3 tools/gates.py freeze-baseline --dataset DIR` (menulis
`"baseline"` ke file label); setelah itu recall dataset di bawah nilai itu
menggagalkan gate. Tanpa baseline dataset, dokumen dataset yang terlewat (FN)
dilaporkan sebagai peringatan.

## Gate 2 tiap malam di server

Cron (tiap hari 02:15, artefak di `/var/lib/cakra/gates`, gagal bila dataset hilang):

```
15 2 * * * cd /opt/cakrasiaga && CAKRA_GATE_OUT=/var/lib/cakra/gates CAKRA_GATE_DATASET=/srv/cakra/fp-real-docs /opt/cakrasiaga/.venv/bin/python tools/gates.py gate2 --require-dataset >> /var/log/cakra-gate2.log 2>&1
```

Atau systemd timer:

```
# /etc/systemd/system/cakra-gate2.service
[Unit]
Description=Cakra Siaga DLP Gate 2 (end-to-end)

[Service]
Type=oneshot
User=cakra
WorkingDirectory=/opt/cakrasiaga
Environment=CAKRA_GATE_OUT=/var/lib/cakra/gates
Environment=CAKRA_GATE_DATASET=/srv/cakra/fp-real-docs
ExecStart=/opt/cakrasiaga/.venv/bin/python tools/gates.py gate2 --require-dataset

# /etc/systemd/system/cakra-gate2.timer
[Unit]
Description=Cakra Siaga DLP Gate 2 tiap malam

[Timer]
OnCalendar=*-*-* 02:15:00
Persistent=true

[Install]
WantedBy=timers.target
```

```
sudo systemctl daemon-reload && sudo systemctl enable --now cakra-gate2.timer
systemctl list-timers cakra-gate2.timer
journalctl -u cakra-gate2.service -n 30      # hasil run terakhir
```

Sebelum rilis, baca `gate2.txt` run terakhir (atau jalankan `make gate2`): status
harus `PASSED`.
