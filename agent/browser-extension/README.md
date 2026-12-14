# Ekstensi Browser DLP — Cakra

Versi 1.0.0. Ekstensi Chrome dan Edge (Manifest V3) yang melaporkan data keluar dan
masuk lewat browser di PC karyawan ke panel Cakra. **Hanya melapor, tidak memblokir.**

Yang dilaporkan:

| Kejadian | Cara mendeteksi | Arah |
|---|---|---|
| File diunggah ke situs (Drive, OneDrive, Dropbox, Gmail, WhatsApp Web, dll.) | pemilih file, drag and drop, tempel file | keluar |
| File diunduh | `chrome.downloads` (alamat asal dan referrer) | masuk |
| NIK, nomor kartu, NPWP, password, AWS key, private key ditempel atau dikirim lewat form/chat | detektor di halaman | keluar |

Arah dihitung server dari `activity` (`upload`, `download`, `send`). Situs yang ada di
**Domain Internal** (halaman DLP) dicatat sebagai internal.

Isi file teks (csv, txt, json, ...) dan Office (xlsx, docx, pptx) diperiksa dengan
aturan yang sama dengan agent Python (`agent/python/dlp_agent.py`): NIK dengan kode
provinsi dan tanggal lahir valid, kartu dengan Luhn (bukan kartu uji), NPWP bertitik,
password kuat. **Nilai mentah tidak pernah dikirim**: hanya jenis, jumlah, dan contoh
tersamar (`3201**********01`, `4532 **** **** 0366`, `password=********`). PDF, gambar,
dan zip tidak dibaca isinya; nama, ukuran, dan SHA-256 tetap dikirim.

## Isi paket

| File | Fungsi |
|---|---|
| `manifest.json` | Manifest V3 |
| `managed_schema.json` | Setelan yang bisa diisi lewat Group Policy |
| `src/detect.js` | Detektor dan penyamaran |
| `src/extract.js` | Teks dari file teks dan Office (tanpa library) |
| `src/content.js` | Mengamati upload dan teks di halaman |
| `src/core.js` | Bentuk event, antrean offline, backoff, dedup, SHA-256 cadangan |
| `src/sw.js` | Service worker: setelan, unduhan, pengiriman ke panel |
| `popup/` | Pemberitahuan bahwa browser dipantau, dan status koneksi |
| `build.py` | Membuat zip, dan .crx + update.xml bila diberi kunci |
| `windows/Install-CakraBrowserPolicy.ps1` | Menulis policy Chrome dan Edge di registry |
| `tests/` | Unit test (node), contoh event, uji end-to-end (Playwright) |

## Izin dan alasannya

| Izin | Untuk apa |
|---|---|
| `storage` | Antrean offline, id instalasi, dan membaca setelan dari policy (managed storage). |
| `downloads` | Melihat unduhan yang selesai: nama file, ukuran, alamat asal, referrer. Tidak membuka file. |
| `alarms` | Mengirim ulang antrean setiap menit dan cek koneksi setiap 6 jam, juga saat service worker tidur. |
| akses host `<all_urls>` | Content script harus berjalan di semua situs untuk melihat upload dan teks; juga supaya service worker boleh mengirim ke alamat panel yang baru diketahui dari policy. |

Tidak dipakai: `tabs`, `history`, `cookies`, `webRequest`, `identity`, `management`
(`chrome.management.getSelf` tidak butuh izin). Isi halaman tidak dikirim. Kolom
password di form login tidak diperiksa.

## Server

Yang dibutuhkan di panel:

1. Token ingest kanal **web**, satu per departemen: Pengaturan → Koneksi, atau
   `POST /api/dlp/tokens {"channel":"web","unit_id":<id unit>,"name":"browser"}`.
   Token hanya tampil sekali. Semua PC satu departemen memakai token yang sama;
   event-nya ditandai departemen itu di server. Rate limit berlaku per token
   (default 600 request/menit); untuk departemen lebih dari ±1.000 PC naikkan
   `ingest_rpm` lewat `PUT /api/dlp/settings`.
2. Isi **Domain Internal** supaya upload ke situs kantor sendiri tercatat internal.
3. **Token terbaca user lokal.** `ingestToken` ditulis lewat kebijakan browser (HKLM), jadi
   user biasa bisa membacanya di `chrome://policy` atau registry. Token kanal web hanya
   bisa mengirim event web dan membaca `/api/dlp/browser/config`; satu token per departemen
   membatasi dampak, dan token dicabut di Pengaturan → Koneksi bila bocor atau PC hilang. Ekstensi menolak
   `panelUrl` `http://` (kecuali localhost), mengabaikan event sintetis dari halaman web
   (`isTrusted`), dan membatasi antrean ke 300 event baru per 10 menit.
4. Panel harus HTTPS dengan sertifikat yang dipercaya Windows (CA kantor boleh).
   Sertifikat self-signed yang tidak dipercaya membuat pengiriman gagal.

Endpoint yang dipakai ekstensi:

| Endpoint | Fungsi |
|---|---|
| `POST /api/dlp/ingest` (header `X-DLP-Token`, body `{"channel":"web","events":[...]}`) | Kirim event, maks. 200 per request |
| `GET /api/dlp/browser/config` (header `X-DLP-Token`) | Cek token dan koneksi tanpa membuat event; ditolak 403 untuk token kanal lain |

Bentuk event ada di `docs/DLP-INTEGRASI.md` bagian 4.5. Contoh nyata:
`node tests/sample_events.js`.

## Setelan (policy)

Semua setelan datang dari policy perusahaan, tidak bisa diketik pengguna. Salinan yang
dipasang lewat policy mengabaikan setelan lokal.

| Nama | Jenis | Default | Isi |
|---|---|---|---|
| `panelUrl` | string | – | Alamat panel, mis. `https://cakra.kantor.id` |
| `ingestToken` | string | – | Token `cakra_dlp_...` kanal web |
| `deviceName` | string | id acak `browser-xxxxxxxx` | Nama PC, biasanya `%ComputerName%` |
| `userName` | string | kosong | Nama pengguna, biasanya `%UserName%` atau email kantor |
| `monitorUploads` | bool | true | Laporkan upload |
| `monitorDownloads` | bool | true | Laporkan unduhan |
| `monitorText` | bool | true | Laporkan teks sensitif |
| `hashMaxMB` | int | 32 | File lebih besar tidak di-hash |
| `scanMaxMB` | int | 8 | File lebih besar tidak diperiksa isinya |
| `ignoreDomains` | list | kosong | Domain (dan subdomain) yang tidak dipantau |
| `nameKeywords` | list | gaji, payroll, nasabah, ... | Kata di nama file yang menaikkan tingkat ke medium |

Tingkat: `high` bila isi file atau teks memuat data sensitif, `medium` bila nama file
memuat kata kunci, `low` selainnya. Event `low` tercatat di Alur Data tanpa alert.

## Membuat paket

```bash
python3 build.py                     # dist/cakra-browser-1.0.0.zip
# untuk pemasangan sendiri (tanpa Web Store), sekali saja:
python3 build.py --new-key /aman/cakra-ext.pem      # cetak extension id
python3 build.py --key /aman/cakra-ext.pem --codebase https://files.kantor.id/cakra/cakra-browser.crx
```

`.crx` butuh paket `cryptography` (ada di venv server Cakra). **Simpan kunci baik-baik
dan jangan commit**: kunci menentukan extension id; kunci lain = ekstensi lain.

## Memasang di Windows

### Pilihan distribusi

| Cara | Cocok untuk | Catatan |
|---|---|---|
| Chrome Web Store / Edge Add-ons (unlisted) | PC yang tidak join domain | Unggah zip dari `build.py`. Id dari toko. |
| `.crx` sendiri + `update.xml` di server HTTPS internal | PC yang join Active Directory atau terdaftar Intune/CBCM | Chrome dan Edge hanya mau force-install dari luar toko di PC yang dikelola. |
| Load unpacked (mode developer) | Uji coba | Setelan lewat `chrome.storage.local` (`devConfig`), lihat uji di bawah. |

Untuk `.crx` sendiri: taruh `cakra-browser.crx` dan `update.xml` di server web internal
(IIS, nginx, share HTTPS). Alamat `update.xml` = `UpdateUrl` di bawah. Setiap versi baru:
naikkan `version` di `manifest.json`, build dengan kunci yang sama, ganti kedua file.

### Group Policy (disarankan)

1. Unduh template ADMX Chrome dan Edge, salin ke Central Store.
2. Buat GPO untuk OU PC karyawan.
3. **Computer Configuration → Policies → Administrative Templates → Google → Google
   Chrome → Extensions → Configure the list of force-installed apps and extensions**:
   `<extension id>;<UpdateUrl>`; untuk Web Store cukup `<extension id>`.
   Edge: **Microsoft Edge → Extensions → Control which extensions are installed silently**.
4. Setelan ekstensi lewat **Computer Configuration → Preferences → Windows Settings →
   Registry** (tindakan Update, jenis REG_SZ):

   | Key | Nilai |
   |---|---|
   | `HKLM\SOFTWARE\Policies\Google\Chrome\3rdparty\extensions\<id>\policy` | `panelUrl`, `ingestToken`, `deviceName` = `%ComputerName%` |
   | `HKLM\SOFTWARE\Policies\Microsoft\Edge\3rdparty\extensions\<id>\policy` | sama |
   | `HKCU\SOFTWARE\Policies\Google\Chrome\3rdparty\extensions\<id>\policy` (User Configuration) | `userName` = `%UserName%` atau `%LogonUser%` |
   | `HKCU\SOFTWARE\Policies\Microsoft\Edge\3rdparty\extensions\<id>\policy` | sama |

   Nilai boolean ditulis REG_DWORD 0/1; daftar (`ignoreDomains`, `nameKeywords`) sebagai
   sub-key dengan nilai `1`, `2`, ...
5. `gpupdate /force`, buka `chrome://policy` atau `edge://policy`, tekan **Reload
   policies**, lalu cek ekstensi di `chrome://extensions` (tertulis "Installed by your
   administrator").

### Tanpa GPO: skrip PowerShell

```powershell
# sebagai administrator, sekali per PC (atau lewat Intune / startup script)
.\windows\Install-CakraBrowserPolicy.ps1 -ExtensionId <id> `
   -UpdateUrl https://files.kantor.id/cakra/update.xml `
   -PanelUrl https://cakra.kantor.id -IngestToken cakra_dlp_xxx
# per pengguna saat logon (tanpa hak admin): nama pengguna
.\windows\Install-CakraBrowserPolicy.ps1 -ExtensionId <id> -UserOnly
# mencabut
.\windows\Install-CakraBrowserPolicy.ps1 -ExtensionId <id> -Uninstall
```

Token tersimpan di registry dan bisa dibaca siapa pun di PC itu. Token ini hanya bisa
mengirim event DLP kanal web; cabut di halaman DLP bila bocor dan ganti lewat GPO.

## Antrean dan pengiriman

- Event masuk antrean di `chrome.storage.local` (maks. 2.000; yang tertua dibuang dan
  dihitung). Dikirim ±3 detik setelah kejadian dan setiap menit, maks. 200 per request.
- Gagal jaringan, 5xx, 429: dicoba lagi dengan backoff 30 detik, berlipat sampai 30
  menit, memakai `Retry-After` dari server.
- 401/403 (token salah atau dicabut): disimpan, dicoba lagi tiap 15 menit.
- 400/413/422: batch itu dibuang supaya tidak macet selamanya.
- Dedup di ekstensi: kejadian yang sama tidak dikirim ulang selama 6 jam. Server juga
  punya filter duplikat 6 jam; untuk event ekstensi nama file, hash, dan bukti ikut
  dihitung, jadi dua file berbeda ke halaman yang sama tetap dua event.
- Query string dan fragment URL dibuang sebelum dikirim (sering berisi token).

## Uji

```bash
node --test tests/*.test.js                               # detektor, ekstraksi, antrean
python3 -m server.core.tests.test_dlp_browser             # dari root repo, venv server
~/.venvs/play/bin/python agent/browser-extension/tests/e2e_playwright.py \
    --server-python ~/.venvs/cakra/bin/python [--shots DIR]
```

Uji end-to-end menjalankan Cakra di 127.0.0.1 dengan data sementara, situs uji, dan
Chromium headless berisi ekstensi unpacked; lalu upload xlsx berisi NIK, file teks,
drag and drop, tempel password, ketik NIK + Enter, dan unduh file. Hasilnya dicek di
`/api/dlp/flow` dan tab **Alur Data**. Semua proses dimatikan di akhir.

## Batas yang diketahui

- Nama file unduhan dan upload saja; path lengkap file yang diunggah tidak diberikan
  browser. Unduhan tidak di-hash (ekstensi tidak boleh membaca file di disk).
- Input file di dalam shadow DOM tertutup dan upload lewat `fetch` tanpa input file
  (mis. editor yang membuat file sendiri) tidak terlihat.
- Teks yang diketik hanya diperiksa saat dikirim (submit, Enter, klik tombol), bukan
  setiap ketukan.
- Pengguna bisa memakai browser lain atau mode tanpa ekstensi; tutup lewat policy
  (`IncognitoModeAvailability`, `BrowserGuestModeEnabled`, blokir browser lain).
- Belum diuji di PC Windows nyata dan Edge asli; uji otomatis memakai Chromium.
