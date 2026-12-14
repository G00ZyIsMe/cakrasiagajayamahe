# Runbook — endpoint Windows baru (full DLP + remote assist)

Runbook ini memasang agen Cakra Siaga DLP pada endpoint Windows 10/11 yang
belum pernah punya agen. Hasil akhir: tiga scheduled task aktif, token ingest
dan remote assist terpasang, self-test lolos, dan satu event smoke test masuk
ke panel.

## 1. Prasyarat

- Windows 10/11, PowerShell 5.1.
- Akses Administrator di endpoint.
- Endpoint bisa membuka HTTPS langsung ke panel. Agen tidak memakai system
  proxy.
- Panel Cakra Siaga berjalan dan dapat diakses dari endpoint.
- Dua token dari panel:
  - **DLP ingest token** — satu token untuk satu PC. Buat di **Pengaturan →
    Koneksi → Token kirim data**, jenis "PC Windows (agen DLP)", isi nama PC
    (`$env:COMPUTERNAME`). Untuk banyak PC sekaligus pakai **Buat token untuk
    banyak PC** (satu nama per baris, atau tempel CSV dengan nama PC di kolom
    pertama) lalu unduh CSV hasilnya. Nama PC boleh kosong: token lalu
    dikunci ke PC pertama yang memakainya. Token hanya tampil sekali. Token
    yang sudah dipakai PC lain ditolak panel (403).
  - **Remote assist token** — buat di **DLP → Remote Assist**. Token ini
    berbeda dari token ingest.

Panel produksi:

```text
https://157-20-159-35.sslip.io:8443
```

Jika memakai tunnel ngrok untuk uji, ganti dengan URL ngrok yang sedang aktif.
URL ngrok berubah setiap tunnel dijalankan ulang.

## 2. Siapkan paket

Ekstrak `cakra-dlp-windows-1.0.9-full.zip` ke endpoint, misalnya:

```powershell
Expand-Archive `
  -LiteralPath .\cakra-dlp-windows-1.0.9-full.zip `
  -DestinationPath C:\Temp\cakra-dlp-windows-1.0.9-full -Force

Set-Location C:\Temp\cakra-dlp-windows-1.0.9-full
Get-ChildItem -File | Unblock-File
```

Verifikasi checksum terhadap file `.sha256` yang disertakan:

```powershell
(Get-FileHash .\cakra-dlp-windows-1.0.9-full.zip -Algorithm SHA256).Hash
```

## 3. Jalankan bootstrap

Buka PowerShell **as Administrator** di folder paket, lalu:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\Setup-NewEndpoint.ps1 `
  -PanelUrl "https://157-20-159-35.sslip.io:8443" `
  -VerifyTls
```

Script akan meminta dua token secara terpisah:

```text
DLP token for this PC (PC-UJI-01) - one token per PC: ********
Remote assist token: ******************
```

Untuk panel dengan sertifikat internal/self-signed, gunakan pin SHA-256
sertifikat, bukan `-VerifyTls`:

```powershell
.\Setup-NewEndpoint.ps1 `
  -PanelUrl "https://157-20-159-35.sslip.io:8443" `
  -TlsPin "AB12CD34EF56..."
```

Untuk reinstall di endpoint yang sudah punya config:

```powershell
.\Setup-NewEndpoint.ps1 `
  -PanelUrl "https://157-20-159-35.sslip.io:8443" `
  -VerifyTls `
  -Force
```

`-Force` menimpa `config.json` dan `config.user.json`. Path kustom
`watch_paths`, `network_paths`, dan `allow_paths` harus ditambahkan ulang.

Jangan memakai `-SkipRemoteAssist` untuk instalasi full. Flag itu hanya untuk
instalasi tanpa remote assist dan membuat task remote tidak didaftarkan.

## 4. Yang dilakukan script

1. Memeriksa admin, parameter TLS, dan health panel.
2. Menyalin agent ke `C:\Program Files\CakraDlpAgent`.
3. Menghentikan task lama bila ada.
4. Menjalankan `install.ps1` dengan token ingest dan remote assist.
5. Memastikan `CakraDlpAgent` berjalan.
6. Menjalankan self-test classifier; hasil harus `15 PASS, 0 failed`.
7. Menambahkan `C:\DLPTest` ke `watch_paths` bila belum ada.
8. Menjalankan smoke test: membuat file uji, menunggu `DLP hit`, lalu menunggu
   queue flush sukses ke panel (maksimal 120 detik).
9. Menulis laporan ke:

```text
C:\ProgramData\CakraDlp\setup-report.json
```

## 5. Verifikasi

Cek status task:

```powershell
Get-ScheduledTask -TaskName CakraDlpAgent,CakraDlpAgentUser,CakraDlpAgentRemote |
  Select-Object TaskName,State
```

Status yang diharapkan:

| Task | Status | Catatan |
|---|---|---|
| `CakraDlpAgent` | `Running` | SYSTEM; USB, print, cloud, network, watch |
| `CakraDlpAgentUser` | `Running` | sesi user; clipboard dan mapped drive |
| `CakraDlpAgentRemote` | `Running` | sesi user; remote assist |

Jika `CakraDlpAgentUser` atau `CakraDlpAgentRemote` masih `Ready`, task akan
mulai pada logon interaktif berikutnya. Clipboard dan remote assist tidak aktif
sebelum ada sesi user.

Cek laporan:

```powershell
Get-Content C:\ProgramData\CakraDlp\setup-report.json -Raw |
  ConvertFrom-Json |
  Format-List
```

Cek log:

```powershell
Get-Content C:\ProgramData\CakraDlp\logs\agent.log -Tail 40
```

Di panel, buka **DLP → Ringkasan**. Event smoke test muncul sebagai
`dlp_endpoint`; deteksinya `DLP-ENDPOINT-001`. Hostname endpoint harus terlihat
di kolom host.

## 6. Troubleshooting

| Gejala | Penyebab | Tindakan |
|---|---|---|
| `Config already exists` | endpoint sudah pernah di-install | tambahkan `-Force`, atau uninstall dulu |
| `Panel health failed` / TLS error | sertifikat panel tidak dipercaya endpoint | gunakan `-TlsPin` dengan fingerprint SHA-256 |
| health 404/502 | URL panel salah atau tunnel mati | cek `/api/health` dari endpoint |
| `DLP ingest token is required` | token kosong | buat ulang token channel `endpoint` |
| remote task `Missing` | `-SkipRemoteAssist` dipakai | ulangi tanpa flag itu |
| remote task `Ready` | belum ada sesi user | login interaktif, lalu cek task |
| user task `Ready` | belum ada sesi user | login interaktif; clipboard mulai otomatis |
| smoke test tidak menemukan `DLP hit` | `C:\DLPTest` tidak masuk `watch_paths`, atau file kena `allow_paths` | cek `config.json`; pilih test path lain |
| `DLP hit` ada tapi `sent=0` | panel tidak terjangkau, TLS, atau token salah | cek log, health, dan token |
| log agent `HTTP 403` "token ini milik PC ..." | token sudah dipakai PC lain | buat token baru untuk PC ini di Pengaturan → Koneksi |
| event tidak muncul di panel | dedup 6 jam atau server menolak gate | cek `dedup.json` dan log ingest server |
| `Access denied` di `C:\ProgramData\CakraDlp` | tidak jalan sebagai admin | buka PowerShell as Administrator |
| self-test gagal | file agent korup atau versi salah | ekstrak ulang paket, cek checksum |

## 7. Uninstall

```powershell
Set-Location "C:\Program Files\CakraDlpAgent"
.\install.ps1 -Uninstall
```

Uninstall menghentikan dan menghapus ketiga task. Config dan log di
`C:\ProgramData\CakraDlp` tidak dihapus otomatis; hapus manual hanya jika data
tersebut memang tidak diperlukan lagi.

## 8. Catatan operasional

- `allow_paths` adalah daftar pengecualian, bukan allowlist.
- `C:\ProgramData\CakraDlp` di-hardening ke SYSTEM/Administrators. Jangan
  menaruh file agent di sana; task user berjalan sebagai Users dan bisa gagal
  membaca script.
- `C:\Program Files\CakraDlpAgent` aman karena berada di `allow_paths` default.
- Agent memakai koneksi HTTPS langsung; proxy korporat memerlukan build khusus.
- `-Mode prevent` mengaktifkan aksi pencegahan yang dikonfigurasi
  (`usb_write_block`, `clipboard_block`, `print_suspend`). Panel tetap bisa
  menimpa mode saat poll berikutnya.
- Event duplikat dalam 6 jam dapat disembunyikan oleh dedup server.
