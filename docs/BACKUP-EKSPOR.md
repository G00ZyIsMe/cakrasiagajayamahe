# Ekspor cadangan berkata sandi (CAKRA-31)

File Remote Assist (snapshot, chat, daftar proses, rekaman Live Desktop) dan
rekaman terminal Akses Server (PAM) disimpan terenkripsi dengan
`DATA_DIR/remote_store.key`. Salinan mentah `DATA_DIR` tidak bisa dibaca tanpa
kunci itu, dan file Remote Assist dihapus setelah
`REMOTE_ARTIFACT_RETENTION_DAYS` (bawaan 180 hari). Ekspor membuat satu arsip per
periode yang bisa dibuka di PC mana pun dengan kata sandi buatan admin, tanpa
server dan tanpa kunci server.

## Isi arsip

Zip dengan enkripsi **AES-256 (WinZip AE-2)**. Dibuka dengan 7-Zip (Windows),
`7z x` (Linux), Keka/The Unarchiver (macOS), WinZip atau WinRAR. Explorer bawaan
Windows **tidak** bisa membukanya.

| Path | Isi |
|---|---|
| `BACA-SAYA.txt` | cara membuka dan memeriksa arsip |
| `remote/sessions.jsonl` | satu baris per sesi: data sesi, event (tanpa path server), daftar rekaman |
| `remote/<sesi>/snapshot_<id>.png\|jpg` | snapshot |
| `remote/<sesi>/chat_<id>.txt`, `processes_<id>.json`, `connections_<id>.json` | hasil perintah |
| `remote/<sesi>/rekaman_<id>.mp4\|webm` | video Live Desktop (server dengan ffmpeg) |
| `remote/<sesi>/rekaman_<id>/` | gambar per frame + `player.html` (server tanpa ffmpeg) |
| `pam/sessions.jsonl` | sesi terminal PAM |
| `pam/sesi_<id>.cast` | rekaman terminal, asciicast v2 (`asciinema play`, atau baca sebagai teks) |
| `audit/audit_log.jsonl` | baris rantai audit periode itu, lengkap dengan `hash` dan `prev_hash` |
| `manifest.json` | format, periode, tenant, dibuat oleh/kapan, jumlah, `files[]` dengan `sha256` dan `bytes` tiap file, `skipped[]` (file yang sudah terhapus retensi atau rusak) |

Periode = tanggal mulai sesi (Remote Assist, PAM) atau waktu baris audit, dari
00:00 tanggal awal sampai 23:59:59 tanggal akhir, jam server. Ekspor satu tenant
memuat baris audit yang menyebut tenant itu atau salah satu sesinya; ekspor semua
tenant (Super Admin) memuat semua baris audit periode itu.

Nama file di dalam zip tidak terenkripsi (keterbatasan format zip): isinya hanya
id sesi dan id rekaman. Nama PC, operator, dan isi apa pun ada di dalam file yang
terenkripsi.

## Dari panel

`Pengaturan > Cadangan`. Pilih periode (dan tenant untuk Super Admin), `Hitung
isi`, `Buat ekspor`, pilih kata sandi *Dibuat sistem* (bawaan) atau ketik sendiri,
tunggu *siap diunduh*, `Unduh`.

- Peran: `BACKUP_EXPORT_ROLES` (bawaan `superadmin` saja, karena arsip berisi
  rekaman yang tidak boleh ditonton Admin; bisa dibuka untuk `admin` bila perlu, peran lain tidak
  berlaku). Admin tenant hanya bisa mengekspor tenantnya sendiri.
- Arsip hanya sekuat kata sandinya (CAKRA-84): zip AES-2 memakai PBKDF2-SHA1
  1000 putaran (ketentuan format), jadi tebakan offline dengan GPU sangat cepat.
- Kata sandi *dibuat sistem*: 6 kata acak dari EFF Large Wordlist (7776 kata bahasa
  Inggris, `server/core/eff_large_wordlist.txt`, CC BY 3.0), dipisah `-`, sekitar
  77 bit. Dikirim balik SEKALI di respons `POST /api/backup/exports`
  (`{"generate": true}`, `Cache-Control: no-store`), tampil dengan tombol Salin.
- Kata sandi diketik sendiri: 12–128 karakter ASCII yang bisa dicetak, tanpa spasi
  di awal/akhir, dan lolos `server/core/passphrase.check`: bukan kata sandi umum,
  tanpa nama produk/tenant/pengguna, perkiraan kekuatan minimal 70 bit (penaksir
  gaya zxcvbn, Python murni, dengan kamus EFF + kata umum bahasa Indonesia).
- Tidak pernah disimpan atau dicatat di log. Hanya ada di memori proses selama
  arsip dibuat. Audit hanya mencatat *dibuat sistem* atau *diketik admin*.
- Nama file di dalam zip (jenis file, nomor sesi), jumlah, dan ukurannya tidak
  dienkripsi oleh format zip; isinya terenkripsi.
- Satu ekspor berjalan pada satu waktu, di latar belakang dengan progres.
- Batas ukuran `BACKUP_EXPORT_MAX_GB` (bawaan 20). Ruang disk kosong harus cukup
  untuk perkiraan ukuran + 10% + 512 MB.
- Arsip ada di `DATA_DIR/exports/<id>.zip` (mode 0600) dan dihapus setelah
  `BACKUP_EXPORT_KEEP_HOURS` (bawaan 24). Selama dibuat namanya `<id>.zip.part`.
  Server yang berhenti di tengah: job ditandai gagal dan `.part` dihapus saat start.
- Unduhan: `Cache-Control: no-store`.
- Pengingat: tanda kuning bila ekspor terakhir yang diunduh lebih tua dari
  `BACKUP_REMINDER_DAYS` (bawaan 90).
- Audit: `BACKUP_EXPORT_CREATED` (periode, tenant, jumlah, perkiraan ukuran),
  `BACKUP_EXPORT_READY` (ukuran dan SHA-256 arsip), `BACKUP_EXPORT_FAILED`,
  `BACKUP_EXPORT_DOWNLOADED` (siapa, IP, periode, jumlah, SHA-256 arsip),
  `BACKUP_EXPORT_DELETED`, `BACKUP_EXPORT_EXPIRED`.

Plaintext tidak pernah ditulis ke disk: tiap file didekripsi di memori, langsung
dikompres, dienkripsi, dan ditulis ke arsip, potong demi potong (video per 1 MiB).

## Dari baris perintah (terjadwal)

Di server, dari folder aplikasi, dengan Python aplikasi. `DATA_DIR` dibaca dari
`.env` seperti server. Jalankan sebagai user aplikasi (pemilik `DATA_DIR`).

```bash
# kata sandi di file, baris pertama, mode 600
install -m 600 /dev/null /root/cakra-export.pw && nano /root/cakra-export.pw

.venv/bin/python tools/cakra_export.py export --from 2026-10-01 --to 2026-12-31 \
    --out /backup/cakra-2026Q4.zip --password-file /root/cakra-export.pw
.venv/bin/python tools/cakra_export.py verify /backup/cakra-2026Q4.zip \
    --password-file /root/cakra-export.pw
```

Kata sandi tidak pernah dari argumen (terlihat di `ps` dan riwayat shell):
`--password-file`, variabel `CAKRA_EXPORT_PASSWORD`, atau diketik di prompt, dengan
aturan kekuatan yang sama seperti panel. Atau `--generate`: kata sandi 6 kata dibuat
dan ditampilkan sekali di terminal, atau ditulis ke file BARU mode 600 dengan
`--password-out FILE` (wajib bila tanpa terminal, misalnya cron). `--out` ditolak
bila foldernya bisa ditulis pengguna lain (misalnya `/tmp`); file `.part` tidak
pernah mengikuti symlink.
`--tenant <nama>` untuk satu tenant (bawaan semua). `--last-days N` = N hari
sampai kemarin. Hasilnya dicatat di audit dengan aktor `cli:<user>` dan muncul
di panel sebagai *Cadangan terakhir*. Arsip CLI tidak dihapus otomatis.
`verify` membuka arsip dan mencocokkan SHA-256 setiap file dengan manifest
(kode keluar 0 = cocok).

Contoh cron, tiap tanggal 1 Januari/April/Juli/Oktober jam 02:00, 92 hari
terakhir:

```cron
0 2 1 1,4,7,10 * cd /opt/cakra && .venv/bin/python tools/cakra_export.py export --last-days 92 --out /backup/cakra-$(date +\%F).zip --password-file /root/cakra-export.pw >> /var/log/cakra-export.log 2>&1
```

## Membuka di Windows

1. Pasang 7-Zip dari https://www.7-zip.org.
2. Klik kanan arsip > 7-Zip > *Extract to "…"*, ketik kata sandi.
3. Periksa: `Get-FileHash <file> -Algorithm SHA256` di PowerShell harus sama
   dengan `sha256` file itu di `manifest.json`. SHA-256 arsip utuh ada di log
   audit (`BACKUP_EXPORT_READY` / `_DOWNLOADED`) dan di tabel *Ekspor terbaru*.

## Batasan

- Ekspor tidak menghapus apa pun di server dan tidak menunda retensi. File yang
  sudah terhapus retensi tercatat di `manifest.json` > `skipped`.
- Rekaman yang masih direkam atau sedang dibuat tidak ikut (tercatat di `skipped`).
- Tujuan cadangan (NAS, S3, dll.) belum ditentukan klien; untuk sekarang unduh
  manual atau `--out` ke mount NAS.
