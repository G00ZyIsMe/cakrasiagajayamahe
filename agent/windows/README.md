# Cakra Siaga Endpoint DLP — Windows Agent

Agen endpoint DLP untuk Windows. Berjalan sebagai SYSTEM lewat Scheduled Task,
mendeteksi data sensitif pada vektor keluar (clipboard, USB/removable, print
spool, folder cloud sync, share jaringan, dan folder yang dipantau), lalu
mengirim event ke panel Cakra Siaga melalui `POST /api/dlp/ingest` dengan
`channel=endpoint`.

Agen ini dirancang untuk **false positive mendekati nol**: setiap kandidat harus
lolos validasi struktural (Luhn, tanggal/provinsi NIK, mod-97 IBAN, pola
kredensial), ambang confidence, dan gate sisi server sebelum menjadi event.
Yang penting: agen **tidak** memblokir file hanya karena namanya mengandung
"password" atau karena ada angka 16 digit — validasi harus lolos.

## 1. Arsitektur

```
┌──────────────────────── Windows endpoint ────────────────────────┐
│ Task mesin (SYSTEM, role=machine, mutex Global)                  │
│   ├─ removable     → file baru di drive USB (baseline + delta)   │
│   ├─ print spool   → teks EMF di spool driver                    │
│   ├─ cloud         → OneDrive/Google Drive/Dropbox semua user    │
│   ├─ network       → share ter-mapping semua user                 │
│   └─ watch_paths   → file baru di folder yang dikonfigurasi      │
│                                                                  │
│ Task user (sesi login, role=user, mutex Local)                   │
│   ├─ clipboard     → teks + daftar file clipboard user            │
│   ├─ cloud         → folder cloud milik user                      │
│   ├─ network       → share ter-mapping milik user (HKCU/HKU)     │
│   └─ watch_paths   → folder pantau milik user                     │
│            │                                                     │
│            ▼  klasifikasi lokal (NIK, kartu, NPWP, IBAN, kunci)  │
│            ▼  dedup 6 jam + antrean offline (queue.jsonl)        │
└──────────────────────────────┬───────────────────────────────────┘
                               │ HTTPS  POST /api/dlp/ingest
                               │        GET  /api/dlp/agent/config
                               ▼
                    Panel Cakra Siaga (FastAPI)
                    normalisasi → gate endpoint → SIEM
                    detect.py DLP-ENDPOINT-001
                    SOAR "DLP Endpoint Containment"
                    UEBA + agen AI (tools dlp_endpoint_*)
```

Konfigurasi diambil dari panel setiap `poll_seconds` (default 60 detik), jadi
mode dan ambang bisa diubah dari UI tanpa menyentuh endpoint.

## 2. Kebutuhan

- Windows 10 / 11 / Server 2016+ (PowerShell 5.1 bawaan sudah cukup).
- Hak Administrator untuk instalasi (membuat Scheduled Task dan ACL).
- Konektivitas HTTPS ke panel Cakra.
- Token ingest channel **endpoint**, satu token untuk satu PC (dibuat di UI:
  Pengaturan → Koneksi → Token kirim data; isi nama PC atau biarkan kosong agar
  dikunci ke PC pertama yang memakainya). Token yang dipakai PC lain ditolak 403.

Tidak perlu install Python, .NET SDK, atau runtime tambahan.

### 2.1 Dua task Windows (penting untuk desktop nyata)

Agent dipasang sebagai **dua Scheduled Task**:

| Task | Akun | Trigger | Vektor |
|---|---|---|---|
| `CakraDlpAgent` | SYSTEM | boot + ulang tiap 5 menit | USB, print, cloud/network/watch semua user |
| `CakraDlpAgentUser` | grup Users | setiap interactive logon | clipboard, cloud/network/watch milik user |

Alasannya: clipboard adalah objek **per-sesi**. Proses SYSTEM berjalan di
Session 0 dan tidak bisa membaca clipboard user yang sedang login. Share
ter-mapping juga milik user (kredensial SMB-nya milik user), bukan SYSTEM.
Karena itu vektor tersebut dijalankan di sesi user. Masing-masing role memakai
mutex berbeda (`Global\CakraDlpAgentMachine` dan `Local\CakraDlpAgentUser`),
jadi keduanya bisa berjalan bersamaan tanpa saling mengunci.

Task user otomatis mulai pada logon berikutnya. Kalau user belum logon, vektor
clipboard belum aktif; vektor USB/print/cloud/network/watch tetap berjalan dari
task mesin. Cloud/network/watch sengaja berjalan di kedua role: task mesin
menjangkau semua profil, task user menjangkau sesi yang sedang aktif dengan
kredensial jaringan milik user.

Task user memakai `config.user.json` yang **tidak berisi token ingest**. Event
dari sesi user ditulis ke `state\user\<user>\queue.jsonl`, lalu task mesin
mengirimkannya ke panel memakai token di `config.json`. Jadi token ingest tidak
perlu dibaca oleh akun user. Log user terpisah di
`logs\user\<user>\agent.log`.

Jika remote assist diaktifkan, `remote_token` berada di `config.user.json`
karena task remote berjalan di sesi user. File itu perlu dibaca grup Users;
perlakukan token sebagai kredensial host, bukan rahasia per-user, dan rotasi
saat ada user/endpoint yang tidak lagi dipercaya.

## 3. Instalasi cepat

1. Buat token untuk PC ini di panel: **Pengaturan → Koneksi → Token kirim
   data**, jenis PC Windows, nama PC = `$env:COMPUTERNAME`. Salin token (hanya
   tampil sekali). Satu token untuk satu PC; untuk banyak PC pakai **Buat token
   untuk banyak PC** lalu unduh CSV-nya.
2. Salin folder `agent/windows` ke endpoint, misalnya
   `C:\Temp\cakra-dlp`.
3. Buka PowerShell **as Administrator**, lalu:

```powershell
cd C:\Temp\cakra-dlp
.\install.ps1 -Token "cakra_dlp_xxxxxxxxxxxxxxxx"
```

4. Verifikasi:

```powershell
.\install.ps1 -Status
powershell -ExecutionPolicy Bypass -File .\CakraDlpAgent.ps1 -SelfTest
```

`-SelfTest` harus mencetak **15 PASS, 0 failed**. Self-test tidak mengirim event
dan tidak menyentuh file pengguna.

5. Cek log:

```powershell
Get-Content "C:\ProgramData\CakraDlp\logs\agent.log" -Tail 20 -Wait
```

6. Di panel, buka **DLP → Ringkasan**; event endpoint muncul sebagai
   `dlp_endpoint` dan deteksi sebagai `DLP-ENDPOINT-001`.

### Instalasi dengan opsi

```powershell
.\install.ps1 `
  -PanelUrl "https://157-20-159-35.sslip.io:8443" `
  -Token "cakra_dlp_xxx" `
  -Tenant "default" `
  -Mode "prevent" `
  -TlsPin "AB12CD34..." `
  -Force
```

- `-Mode prevent` mengaktifkan aksi pencegahan yang dikonfigurasi
  (`usb_write_block`, `clipboard_block`, `print_suspend`).
- `-TlsPin` mengunci sertifikat panel dengan SHA-256 fingerprint. Kosongkan
  hanya jika panel memakai sertifikat yang dipercaya endpoint.
- `-Force` menimpa config yang sudah ada.
- `-SkipTask` hanya menulis config (untuk uji manual).

## 3a. Bootstrap endpoint baru (full)

`Setup-NewEndpoint.ps1` merangkum instalasi penuh untuk endpoint Windows baru:
salin ke `C:\Program Files\CakraDlpAgent`, daftarkan tiga task, self-test,
tambah `C:\DLPTest` ke `watch_paths`, lalu jalankan smoke test sampai event
`DLP hit` dan queue flush terlihat di log.

Jalankan PowerShell **as Administrator** dari folder hasil ekstrak:

```powershell
cd C:\Temp\cakra-dlp
.\Setup-NewEndpoint.ps1 `
  -PanelUrl "https://157-20-159-35.sslip.io:8443" `
  -VerifyTls
```

Script akan meminta dua token secara terpisah:

- **DLP token** — panel **Pengaturan → Koneksi → Token kirim data**, satu per PC.
- **Remote assist token** — panel **DLP → Remote Assist**. Token ini berbeda
  dari token ingest.

Untuk panel dengan sertifikat internal, ganti `-VerifyTls` dengan
`-TlsPin "SHA256_FINGERPRINT"`. Untuk reinstall, tambahkan `-Force`; config
lama akan ditimpa.

Jangan gunakan `-SkipRemoteAssist` pada instalasi full: task remote tidak akan
didaftarkan. Setelah selesai, cek
`C:\ProgramData\CakraDlp\setup-report.json` dan buka **DLP → Ringkasan**.
Jika `CakraDlpAgentUser` masih `Ready`, clipboard baru aktif setelah user
login interaktif.

Runbook langkah-demi-langkah, termasuk troubleshooting dan uninstall:
[`RUNBOOK-NEW-ENDPOINT.md`](RUNBOOK-NEW-ENDPOINT.md).

## 4. Konfigurasi

File utama: `C:\ProgramData\CakraDlp\config.json` (ACL: SYSTEM +
Administrators, berisi token). File untuk sesi user:
`C:\ProgramData\CakraDlp\config.user.json` (ACL: SYSTEM + Administrators +
Users read, **tanpa token**).

| Kunci | Default | Arti |
|---|---|---|
| `panel_url` | `https://157-20-159-35.sslip.io:8443` | Base URL panel |
| `dlp_token` | — | Token ingest channel endpoint |
| `tenant` | `default` | Tenant event |
| `mode` | `detect` | `detect` atau `prevent` (panel bisa menimpa saat poll) |
| `verify_tls` | `false` | Verifikasi sertifikat agent DLP (true untuk CA internal). Tidak dipakai Remote Assist |
| `insecure_tls` | `false` | Remote Assist: `true` mematikan verifikasi sertifikat (khusus lab, installer `-InsecureTls`) |
| `proxy_url` | `""` | Remote Assist: `""` = proxy sistem (IE/WinHTTP), `direct` = tanpa proxy, atau URL `http://proxy:8080` (installer `-ProxyUrl`) |
| `tls_pin_sha256` | `""` | Pin fingerprint sertifikat (opsional) |
| `playbook_key_sha256` | `""` | Kunci playbook dari panel (DLP > Playbook). Kosong = kunci pertama yang terlihat disimpan di `state\playbook_pin.json`. Kunci panel diganti: jalankan ulang `install.ps1 -Force` |
| `poll_seconds` | `60` | Interval ambil config panel |
| `clipboard_enabled` | `true` | Pindai clipboard |
| `removable_enabled` | `true` | Pindai drive USB baru |
| `print_enabled` | `true` | Pindai print spool |
| `cloud_enabled` | `true` | Pindai folder cloud sync |
| `network_enabled` | `true` | Pindai share jaringan |
| `usb_write_block` | `true` | Saat prevent: set USB WriteProtect |
| `clipboard_block` | `true` | Saat prevent: kosongkan clipboard sensitif |
| `print_suspend` | `false` | Saat prevent: suspend print job |
| `max_file_mb` | `8` | Batas baca file |
| `queue_max_mb` | `20` | Batas antrean offline |
| `dedup_hours` | `6` | Jendela dedup |
| `cloud_paths` | `[]` | Path cloud kustom (kosong = auto-deteksi) |
| `network_paths` | `[]` | Share/UNC kustom (kosong = auto-deteksi) |
| `watch_paths` | `[]` | Folder tambahan yang dipantau (string atau `{path,destination_type}`) |
| `max_tree_files` | `800` | Batas file per pemindaian folder |
| `tree_depth` | `5` | Kedalaman rekursi folder |
| `clipboard_file_max` | `50` | Batas file dari clipboard FileDropList |
| `allow_paths` | Windows/Program Files/CakraDlp | Path yang tidak dipindai |
| `allow_sha256` | `[]` | Hash file yang selalu diizinkan |
| `scan_extensions` | lihat contoh | Ekstensi yang dibaca |

Auto-deteksi cloud: `OneDrive`, `OneDriveCommercial`, `Google Drive`,
`Dropbox`. Auto-deteksi network: drive `DriveType=4` dan path `\\server\share`
dari `network_paths`.

## 5. Vektor dan perilaku

### 5.1 Clipboard
Membaca teks clipboard tiap 2 detik. Jika ada data sensitif dengan confidence
≥ ambang, event dikirim (destination `clipboard`). Daftar file hasil copy
(FileDropList) juga dipindai: file dan isi folder dibaca hingga
`clipboard_file_max`, lalu event `endpoint-clipboard-file` dikirim bila ada
validasi. Mode prevent mengosongkan clipboard setelah event terkirim.

### 5.2 Removable (USB)
Saat drive baru terlihat, agen membuat baseline file lama (file dengan
`LastWriteTime` > 2 menit) lalu memindai file baru/berubah. Ini mencegah alert
untuk file yang sudah ada sebelum USB dicolok, tetapi tetap menangkap file yang
baru disalin. Mode prevent menyetel `WriteProtect=1`; saat kembali ke detect,
nilai awal registry dipulihkan.

### 5.3 Print spool
Memantau event PrintService 307 dan file `.SPL` baru di spooler. Teks EMF
diekstrak best-effort (UTF-8 dan UTF-16). Jika spool sudah hilang/terkunci atau
tidak memberi verdict, nama dokumen tetap diklasifikasi dan event dikirim
sebagai `PRINT_METADATA`. Mode prevent dapat men-suspend job
(`Suspend-PrintJob`).

### 5.4 Cloud sync
Memantau file baru di folder cloud, dijalankan oleh task mesin (semua profil)
dan task user. Baseline dibuat saat pertama kali melihat folder; file yang
baru dimodifikasi dalam 120 detik terakhir sengaja tidak dimasukkan baseline
agar tetap dipindai pada siklus berikutnya.

### 5.5 Network share
Memindai file baru di share ter-mapping/UNC, dijalankan oleh task mesin dan
task user. Hanya metadata file yang dibaca; tidak ada penulisan ke share.

### 5.6 Watch paths
Folder tambahan (mis. `D:\Proyek`) dipantau dengan logika baseline + delta yang
sama. Entri string memakai tipe `network`; objek `{path,destination_type}`
boleh memakai `local`, dan event `local` sekarang diterima server serta
dihitung di UI.

## 6. Kontrol false positive (berlapis)

1. **Validasi struktural** — NIK harus punya kode provinsi valid dan
   tanggal lahir valid; kartu kredit harus Luhn valid, IIN dikenal, dan bukan
   nomor test; IBAN harus mod-97 = 1; NPWP harus 15 digit dengan format benar.
2. **Pengecualian placeholder** — nilai yang mengandung `example`, `dummy`,
   `sample`, `changeme`, `xxxx`, `test` tidak dianggap temuan.
3. **Ambang confidence** — default 0.85. Sinyal lemah (kata "password" tanpa
   nilai kuat) tidak lolos.
4. **Gate sisi server** — event endpoint hanya diterima jika aksi
   `block`/`quarantine` **atau** tujuan berisiko (removable/network/cloud/print/
   clipboard/local) dengan validator atau label sensitif.
5. **Dedup 6 jam** — fingerprint menyertakan host, tujuan, path, dan validator.
6. **Allowlist** — `allow_paths`, `allow_sha256`, dan `scan_extensions`.

Jika ada false positive, tambahkan hash file ke `allow_sha256` atau path ke
`allow_paths`; jangan menurunkan ambang global.

## 7. Event yang dikirim

```json
{
  "source": "dlp-endpoint",
  "host": "WS-01",
  "user": "CORP\\budi",
  "action": "report",
  "severity": "high",
  "data_class": "PII",
  "policy": "ENDPOINT-NIK",
  "destination_type": "removable",
  "destination": "E:",
  "path": "E:\\export\\customer.csv",
  "file_name": "customer.csv",
  "bytes": 18234,
  "sha256": "...",
  "confidence": 0.97,
  "validators": ["nik"],
  "match_count": 12,
  "evidence": "nik=3201********0001",
  "ts": 1780000000
}
```

Server menormalkan event ini menjadi `type=dlp_endpoint`, menjalankan
`DLP-ENDPOINT-001`, membuat insiden, dan menjalankan playbook
**DLP Endpoint Containment**. Agen AI dapat memanggil tool
`dlp_endpoint_events`, `dlp_endpoint_summary`, dan `dlp_endpoint_suppress`
untuk triage.

## 8. Verifikasi dan troubleshooting

| Gejala | Penyebab | Solusi |
|---|---|---|
| `.ps1` dibuka Notepad | Dijalankan dari cmd/double-click/Win+R, bukan PowerShell | Buka PowerShell **as Administrator**; jalankan `.\install.ps1`, atau `powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1` |
| Script diblokir execution policy | Policy `Restricted`/`AllSigned` | `Set-ExecutionPolicy -Scope Process Bypass -Force`, atau jalankan lewat `powershell -ExecutionPolicy Bypass -File` |
| File diblokir Windows | File hasil download | `Get-ChildItem *.ps1 | Unblock-File` |
| Token hardcoded di script | Token ditulis di parameter `$Token` | Revoke token, ubah `[string]$Token = ""`, lalu isi lewat `-Token` atau prompt |
| `401 DLP token tidak valid` | Token salah/ dicabut / channel bukan endpoint | Buat ulang token channel endpoint |
| `403 token ini milik PC ...` | Token sudah dikunci ke PC lain (satu token per PC) | Buat token baru untuk PC ini |
| `403 Token bersama (lama) sudah ditolak` | Token lama dipakai banyak PC dan admin sudah menolaknya | Pasang token per PC |
| `TLS` error | Sertifikat self-signed | Isi `tls_pin_sha256`, atau set `verify_tls=false` untuk lab |
| Task `Ready` tapi tidak ada log | Agent crash saat start | Jalankan manual: `powershell -File CakraDlpAgent.ps1 -ConfigPath ...` |
| `Fatal: ... Warning as Error: Invalid number` pada `#pragma warning disable SYSLIB0014` | PowerShell 5.1 memakai compiler C# 5 CodeDom untuk `Add-Type`; warning id alfabetik tidak dikenal | Pakai agent build ≥ 1.0.1 (pragma sudah dihapus). Jangan menambah `#pragma` ke source C# embedded |
| `Panel config failed: url=... status=0 body=The operation has timed out` | Endpoint tidak bisa TCP/TLS ke panel: firewall/ISP/proxy, `panel_url` salah, atau jaringan IPv6-only/DNS64 (hotspot) — .NET memilih AAAA sintetis `64:ff9b::...` dan timeout sebelum fallback IPv4 | Build ≥ 1.0.3 otomatis resolve A record + pakai IPv4. Workaround cepat: `panel_url=https://157.20.159.35:8443`. Diagnosa: `[Net.Dns]::GetHostAddresses('<host>')`, `Test-NetConnection <host> -Port 8443`, `curl.exe -k https://<host>:8443/api/health`. Event tetap masuk antrean lokal sampai koneksi pulih |
| `WARN Cannot open mutex Global\CakraDlpAgentMachine ... Exiting` | Instance manual beda akun (USER) bentrok dengan task SYSTEM | Jangan jalankan `-Role machine` manual saat task aktif; hentikan task dulu. Sejak build 1.0.2 ini WARN, bukan fatal |
| `0 events` padahal ada file | Ekstensi tidak ada di `scan_extensions` | Tambahkan ekstensi |
| Clipboard tidak terdeteksi | Task `CakraDlpAgentUser` belum jalan / user belum logon | Cek `Get-ScheduledTask CakraDlpAgentUser`; log harus memuat `role=user` |
| Hanya user yang menjalankan installer terpantau | `-LogonType Group` tidak valid untuk `-GroupId`; principal jatuh ke single user | Gunakan `New-ScheduledTaskPrincipal -GroupId "S-1-5-32-545" -RunLevel Limited` lalu re-register task user |
| Folder cloud user tidak terpantau | Path cloud kustom | Tambahkan ke `cloud_paths`; role machine memindai `C:\Users\*` |
| Share jaringan tidak terpantau | Mapping milik user, bukan SYSTEM | Pastikan task user berjalan; atau tambahkan UNC ke `network_paths` |
| Event tidak muncul di panel | Gate server menolak (destination local / confidence < 0.85) | Cek `destination_type` dan confidence |
| Queue menumpuk | Panel tidak terjangkau | Cek konektivitas; queue dikirim ulang otomatis |

Perintah manual:

```powershell
# klasifikasi satu file tanpa mengirim event
.\CakraDlpAgent.ps1 -ConfigPath "C:\ProgramData\CakraDlp\config.json" -TestFile "D:\contoh.csv"

# satu siklus penuh (untuk uji konektivitas)
.\CakraDlpAgent.ps1 -ConfigPath "C:\ProgramData\CakraDlp\config.json" -Role machine -Once

# khusus clipboard/share user (jalankan di sesi user)
.\CakraDlpAgent.ps1 -ConfigPath "C:\ProgramData\CakraDlp\config.json" -Role user -Once

# status
.\install.ps1 -Status

# log sesi user (clipboard/share)
Get-Content "C:\ProgramData\CakraDlp\logs\user\<user>\agent.log" -Tail 20 -Wait
```

## 9. Remote assist (opsional)

Remote assist adalah kanal bantuan bergerak yang **meminta persetujuan lokal**
di endpoint. Lingkupnya sengaja sempit: screenshot, daftar proses, koneksi TCP,
chat operator, extend, dan terminate. Tidak ada shell, keyboard/mouse injection,
file transfer, atau akses filesystem arbitrer.

Instalasi:

1. Di panel, buka **DLP → Remote Assist**, pilih nama komputer ini lalu
   **Buat Token**. Salin token (tampil sekali). Satu token hanya untuk satu PC.
   Nama di panel mengikuti nama komputer Windows yang dikirim agent.
2. Jalankan installer dengan token tersebut:

```powershell
.\install.ps1 -Token "cakra_dlp_xxx" -RemoteToken "cakra_remote_xxx"
```

3. Task `CakraDlpAgentRemote` berjalan saat logon user berikutnya. Tanpa
   `-RemoteToken` task **tidak** didaftarkan (installer memberi peringatan);
   jalankan ulang installer dengan token untuk mengaktifkannya.
4. Saat operator meminta sesi, dialog Accept/Deny muncul di desktop user dengan
   hitung mundur. Menutup dialog berarti menolak. Setelah diterima, sesi
   berakhir otomatis pada TTL; operator dapat meminta satu extension.

Konfigurasi remote ada di `config.user.json`: `remote_assist_enabled`,
`remote_token`, `panel_url`, `insecure_tls`, `tls_pin_sha256`, `proxy_url`, `tenant`.
Remote Assist selalu memverifikasi sertifikat panel (kecuali `insecure_tls`),
mengirim token lewat header `Authorization: Bearer` (butuh server CAKRA-6+),
dan memakai proxy sistem bila ada.
Token remote dapat dicabut dari panel; agent akan gagal reconnect sampai token
baru dipasang.

Perilaku agent remote (v1.1): akhir sesi (`terminate`, termasuk timeout) hanya
menutup sesi, agent tetap terhubung. Dialog persetujuan/chat berjalan di thread
terpisah sehingga koneksi tidak putus saat dialog terbuka. Frame live dikirim
JPEG (maks. lebar 1600 px), snapshot tetap PNG. Reconnect memakai backoff
eksponensial 10 dtk sampai 5 menit; token yang ditolak server (HTTP 401/403 atau
close code 4401) langsung memakai interval maksimum dan dicatat satu baris di
`remote-assist.log`. Task `CakraDlpAgentRemote` otomatis restart saat gagal dan
memiliki trigger berulang 5 menit (satu instance saja). Panduan uji manual:
`TEST-NOTES-REMOTE-ASSIST.md`.

## 10. Uninstall

```powershell
.\install.ps1 -Uninstall
```

Menghapus Scheduled Task dan menghentikan proses agen. Config dan log
dipertahankan; hapus `C:\ProgramData\CakraDlp` manual jika perlu. Jika agen
sedang menahan `WriteProtect=1`, set ulang ke `0` sebelum menghapus.

## 11. Catatan keamanan

- Token ingest disimpan di `config.json` dengan ACL SYSTEM + Administrators.
  `remote_token` berada di `config.user.json` dengan ACL Users read agar task
  sesi user dapat berjalan; perlakukan sebagai kredensial host dan rotasi bila
  endpoint tidak lagi dipercaya.
- Gunakan `tls_pin_sha256` di produksi agar agen tidak menerima sertifikat
  pengganti.
- Agen berjalan sebagai SYSTEM; batasi akses file script dan config.
- Rotasi token berkala; cabut token lama dari UI.
- `-SelfTest` dan `-TestFile` tidak mengirim event, aman untuk uji.
