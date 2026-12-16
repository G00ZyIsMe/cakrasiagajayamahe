# Review keamanan CAKRA-71: kode agen dari merge 2.7.0 / 2.8.0

Tanggal: 16 Desember 2026. Cakupan: berkas agen Python yang masuk lewat 809a18f (CAKRA-60, merge kode Rangga), ec2fe63 (CAKRA-63, `usb_policy.py`) dan 45ab420 (CAKRA-64, `activity_shipper.py`), plus sisi server yang memercayai data agen (ingest aktivitas, tanda tangan `policy_set`). Nomor baris mengacu ke dev 45ab420, sebelum perbaikan.

Hasil singkat: **45 temuan**. Tidak ada yang kritis.

| Tingkat | Jumlah | Diperbaiki | Perlu keputusan | Diterima |
|---|---|---|---|---|
| Kritis | 0 | 0 | 0 | 0 |
| Tinggi | 9 | 4 | 5 | 0 |
| Sedang | 18 | 11 | 7 | 0 |
| Rendah | 18 | 12 | 3 | 3 |
| **Total** | **45** | **27** | **15** | **3** |

Semua perbaikan ada di branch `CAKRA-71`, dengan agen naik ke versi **2.8.1**.

> **Urutan deploy:** perbarui panel lebih dulu, baru agen 2.8.1. Agen 2.8.1 mewajibkan `signature_v2` pada set kebijakan USB (R71-16). Panel lama tidak mengirimnya, sehingga agen menolak set itu. Keadaan USB tetap seperti terakhir, tidak dibuka.

Siapa yang bisa menyerang, istilah yang dipakai di bawah:

- **Pegawai**: pengguna Windows biasa, bukan admin, di PC yang dipantau.
- **MITM**: orang di jaringan di antara PC dan panel, termasuk proxy yang membongkar TLS dengan CA perusahaan.
- **Pembaca panel**: akun panel dengan peran auditor ke atas.

---

## Tinggi

### R71-01 Watchdog SYSTEM menulis log di folder ProgramData yang bisa disiapkan pegawai — tinggi — DIPERBAIKI
- **Di mana:**
  - `VisibilityWatchdog.ps1:24-34`;
  - lokasi log ditentukan di `Install-PythonAgent.ps1:682` dan `Deploy-PythonVisibility.ps1:241`.
- **Apa yang terjadi:** watchdog berjalan sebagai SYSTEM tiap 5 menit. Ia menambah baris ke `C:\ProgramData\CakraDlp\logs\visibility-watchdog.log`, lalu memindahkan file itu (`Move-Item -Force`) saat ukurannya lewat 5 MB. Folder itu tidak dibuat atau dikunci oleh installer.
- **Serangan:** pegawai bisa membuat folder di ProgramData lebih dulu dan menjadi pemiliknya. Ia lalu mengubahnya jadi junction ke `\RPC Control` dengan symlink objek. SYSTEM kemudian menulis atau memindahkan file ke lokasi mana pun. Ini jalur umum untuk naik ke hak SYSTEM.
- **Perbaikan:**
  - log pindah ke `<TargetDir>\data\logs`, yang hanya bisa diakses SYSTEM dan Admin;
  - watchdog menolak menulis bila foldernya junction atau symlink, atau bila pemiliknya bukan SYSTEM/Administrators.

### R71-02 Tanda tangan playbook dicek dengan kunci dari respons yang sama — tinggi — DIPERBAIKI
- **Di mana:** `cakra_shipper.py:719-724`, dipakai di `dlp_agent.py:2585`.
- **Apa yang terjadi:** agen memeriksa tanda tangan playbook dengan `playbook_pubkey` yang datang di respons yang sama. Jadi pemeriksaan itu tidak membuktikan apa pun.
- **Serangan:** MITM atau panel palsu menandatangani playbook buatannya sendiri. Agen menganggapnya "terverifikasi", sehingga aturan playbook bisa diganti atau dikosongkan.
- **Perbaikan:** sidik kunci playbook harus sama dengan kunci panel yang di-pin: `policy_key_sha256`, atau kunci kebijakan CAKRA-35 yang berjalan, atau tanda versi. Panel memakai satu kunci untuk ketiganya. Bila belum ada pin sama sekali, perilakunya masih TOFU, sama seperti kebijakan (lihat R71-17).

### R71-03 Mode, ambang dan tujuan blokir dari server tidak bertanda tangan — tinggi — PERLU KEPUTUSAN (P1)
- **Di mana:** `dlp_agent.py:2569-2576`.
- **Apa yang terjadi:** nilai berikut dipakai langsung dari respons config pull tanpa tanda tangan: `mode`, `server_policy.confidence_block`/`confidence_min`, `prevent_destinations` dan `report_destinations`.
- **Serangan:** MITM mengirim `mode: detect` atau `confidence_block: 2.0`, dan semua blokir mati diam-diam.
- **Perbaikan yang diusulkan:** pindahkan nilai-nilai itu ke payload kebijakan CAKRA-35 yang bertanda tangan. Ini perubahan protokol, jadi butuh keputusan.

### R71-04 SHA-256 isi clipboard disimpan dan dikirim ke panel — tinggi — DIPERBAIKI
- **Di mana:**
  - `endpoint_visibility.py:1059-1079` (event `clipboard.change` membawa `sha256` dan `size`);
  - `activity_shipper.py:54`;
  - `server/core/endpoint_activity.py:256`.
- **Serangan:** pembaca panel atau database bisa menebak kembali isi clipboard dari hash tanpa garam. NIK, PIN atau password pendek bisa ditemukan dalam hitungan detik. Praktis ini sama dengan mengirim isi clipboard.
- **Perbaikan:**
  - agen tidak lagi menyimpan sha256 clipboard; hash hanya ada di memori untuk mendeteksi perubahan;
  - baris lama di `visibility.db` dihapus hash-nya saat start;
  - shipper membuang hash dari baris 2.8.0 yang masih antre;
  - server mengosongkan `sha256` untuk semua event `clipboard.*`.

### R71-05 `content_sha256` isi clipboard ikut event DLP — tinggi — PERLU KEPUTUSAN (P10)
- **Di mana:** `dlp_agent.py:1940` dan `:2111` (kode lama 54befee, bukan dari merge).
- **Apa yang terjadi:** saat clipboard memicu temuan DLP, hash teksnya ikut terkirim, tepat ketika teks itu sensitif. Server memakai `content_sha256` untuk dedup (`server/core/dlp.py:454`), jadi tidak bisa langsung dibuang.
- **Usulan:** pakai HMAC dengan kunci per tenant, atau jangan kirim untuk saluran clipboard.

### R71-06 Guard di sesi pengguna bisa dimatikan oleh pegawai itu sendiri — tinggi — PERLU KEPUTUSAN (P2)
- **Di mana:**
  - `Install-PythonAgent.ps1:579-606`: `%LOCALAPPDATA%\CakraDlp\config-user.json` dan `state\` dibuat tanpa ACL;
  - `:538`: pengguna yang memasang diberi hak baca config mesin, yang berisi token;
  - `:709-726`: native host didaftarkan di HKCU.
- **Apa yang terjadi:** task clipboard, cloud dan network, browser guard, bridge Outlook, serta daemon saat Python atau folder tidak aman, semuanya membaca config milik pegawai.
- **Serangan:** pegawai tanpa hak admin bisa melakukan semua hal berikut:
  - mengubah `enabled`/`shadow`/`mode`;
  - mengarahkan `com.cakra.dlp` ke program miliknya yang selalu menjawab "allow";
  - membuang antrean offline;
  - membaca token PC lalu mengirim event palsu atas nama PC itu.
- **Usulan:**
  - pindahkan vektor-vektor ini ke service SYSTEM dengan helper per sesi;
  - daftarkan native host di HKLM dan pasang extension lewat policy;
  - laporkan "guard hilang" di heartbeat.

### R71-07 Add-in Outlook tidak pernah memeriksa lampiran — tinggi — PERLU KEPUTUSAN (P3)
- **Di mana:** `outlook-addin/CakraOutlookAddin.cs:100-108` hanya mengirim `name` dan `size`. Bridge melewati lampiran tanpa `path` (`outlook_guard.py:103-105`).
- **Serangan:** file sensitif dikirim sebagai lampiran, dan tidak diperiksa bahkan di mode prevent.
- **Catatan:** add-in belum bisa dipasang sama sekali (tidak ada registrasi COM, `outlook_guard.enabled` mati). Yang perlu diputuskan: apakah add-in ini dibangun dan dipasang, termasuk `SaveAsFile` ke folder temp per pengguna.

### R71-08 Add-in Outlook lolos (fail-open) bila pesan rusak — tinggi — DIPERBAIKI sebagian, sisanya P3
- **Di mana:** `CakraOutlookAddin.cs:154-162` (`JsonEscape`), `:132` (`ParseDecision`, bawaannya `allow`), `:52-57`.
- **Serangan:** satu karakter kontrol (misalnya `\x01`) di subjek membuat `json.loads` di bridge gagal. Add-in lalu membaca balasan kosong dan email terkirim tanpa diperiksa.
- **Perbaikan:** `JsonEscape` kini meng-escape semua karakter kontrol serta U+2028/2029.
- **Masih terbuka:** balasan kosong atau bridge mati tetap berarti "allow". Mengubahnya jadi fail-closed adalah keputusan produk (P3).

### R71-09 Installer menyalakan visibility walau config bawaan mematikannya — tinggi — PERLU KEPUTUSAN (P4)
- **Di mana:** `Install-PythonAgent.ps1:522` (`visibility.enabled = $true` tanpa syarat) dan `Deploy-PythonVisibility.ps1:173`.
- **Apa yang terjadi:** pesan commit 809a18f dan komentar di `:652` menyebut fitur ini mati di config bawaan, tetapi installer menyalakannya.
- **Dampak:** setiap PC mengumpulkan data berikut lalu mengirimnya ke panel: clipboard (metadata), judul jendela, command line proses, semua event file di Documents/Desktop/Downloads, dan logon. Installer juga mengubah audit policy Windows. Ini risiko UU PDP.
- **Catatan:** demo saat ini memakai fitur ini untuk tab Aktivitas Endpoint, jadi tidak diubah tanpa keputusan.

## Sedang

### R71-10 `$systemDir` tidak pernah didefinisikan, installer berhenti di tengah — sedang — DIPERBAIKI
- **Di mana:** `Install-PythonAgent.ps1:591` dan `:681`.
- **Dampak:** dengan `ErrorActionPreference=Stop`, `Join-Path $null` menghentikan script.
  - Di mode elevated: watchdog, browser/Outlook guard dan task remote tidak pernah terpasang.
  - Di mode service: config per-user dan task clipboard tidak pernah dibuat.
- **Perbaikan:** `$systemDir = <TargetDir>\state`, tempat heartbeat visibility ditulis. Baris `remote_incident_db` adalah sisa gate remote Rangga yang sudah dibuang dan tidak dibaca kode mana pun, jadi dihapus.

### R71-11 Task visibility elevated tanpa `-E -s` — sedang — DIPERBAIKI
- **Di mana:** `Install-PythonAgent.ps1:659` dan `Deploy-PythonVisibility.ps1:220`.
- **Serangan:** malware yang berjalan sebagai pengguna (admin) menanam `usercustomize.py`/`.pth` di profil. Kode itu lalu dijalankan oleh Python elevated, yang berarti UAC terlewati diam-diam. Ini kelas masalah yang sama dengan yang ditutup CAKRA-37 untuk daemon.
- **Perbaikan:** `-E -s` dipakai setiap kali task berjalan dengan hak tertinggi.

### R71-12 Deploy-PythonVisibility tidak memeriksa ACL Python dan folder — sedang — DIPERBAIKI
- **Di mana:** `Deploy-PythonVisibility.ps1:29-44` dan `:222`.
- **Apa yang terjadi:** script ini mendaftarkan task `Highest` dengan Python mana pun dari PATH, dan watchdog SYSTEM yang menjalankan script dari TargetDir.
- **Perbaikan:**
  - cek `Get-NonAdminWriters` yang sama dengan installer, untuk Python, Lib, site-packages, DLLs, TargetDir dan config;
  - bila ada yang bisa ditulis pengguna biasa, task jalan sebagai `Limited` dan watchdog SYSTEM tidak dipasang.

### R71-13 Deploy-PythonVisibility mempersempit dan "mengesahkan" baseline integritas — sedang — DIPERBAIKI
- **Di mana:** `Deploy-PythonVisibility.ps1:113-134`.
- **Apa yang terjadi:** `integrity.json` ditulis ulang dengan 14 file saja, padahal installer melacak 31. Hash diambil dari isi disk saat itu, termasuk file yang sudah diubah orang.
- **Perbaikan:** baseline lama dibaca, lalu hanya file yang baru disalin yang diperbarui.

### R71-14 Dependensi dipasang dari PyPI tanpa hash — sedang — PERLU KEPUTUSAN (P5)
- **Di mana:** `Install-PythonAgent.ps1:465-471`; `requirements-hashes.txt` tidak ada di bundle. `Setup-CakraDlp.ps1:150-152` juga memasang tanpa hash.
- **Serangan:** rilis paket yang disusupi masuk ke Python sistem, yang lalu dijalankan oleh service SYSTEM.
- **Catatan:** ini sudah jadi pertanyaan terbuka ke Rangga (PyPI atau paket dibundel).

### R71-15 Folder agent milik pegawai lolos cek ACL — sedang — DIPERBAIKI
- **Di mana:** `Install-PythonAgent.ps1:180-199`, `:445`.
- **Serangan:** pegawai membuat `-TargetDir` kustom lebih dulu. Ia tetap menjadi pemiliknya setelah instalasi, sehingga bisa mengubah ACL dan kode yang dijalankan sebagai SYSTEM.
- **Perbaikan:**
  - `icacls /setowner *S-1-5-32-544 /T` sebelum ACL dikunci;
  - pemilik folder dicek, dan pemilik selain SYSTEM/Administrators berarti elevated ditolak.

### R71-16 Tanda tangan set kebijakan USB tidak menutup tenant dan host — sedang — DIPERBAIKI
- **Di mana:** `policy_engine.py:57-61` dan `server/core/dlp_device_policy.py:505`. Yang ditandatangani hanya `{policies, version}`, sedangkan versi berlaku untuk satu tenant.
- **Serangan:** MITM memutar ulang set milik PC A (misalnya "allow" khusus PC A) ke PC B dengan mengganti atau mengosongkan `host`. Blokir USB di PC B pun terbuka. Set kosong bahkan bisa dipakai lintas tenant.
- **Perbaikan:**
  - server menambah `signature_v2` atas `{schema, version, tenant, host, policies, key_sha256}`; `signature` v1 tetap ada untuk agen 2.8.0;
  - agen 2.8.1 mewajibkan v2 dan menolak kebijakan dengan `scope.host` milik PC lain;
  - dokumen: `docs/API-KEBIJAKAN-USB.md`.

### R71-17 Kunci kebijakan dipercaya saat pertama kali (TOFU); `-PolicyKeyPin` opsional — sedang — PERLU KEPUTUSAN (P6)
- **Di mana:** `agent_policy.py:423-424`, `usb_policy.py:165-172`, `Install-PythonAgent.ps1:302-309` (hanya peringatan).
- **Serangan:** siapa pun yang menjawab config pull pertama kali bisa memasang kuncinya sendiri untuk selamanya. Kebijakan dan playbook dari panel asli lalu ditolak.

### R71-18 Command line proses dikirim ke panel — sedang — DIPERBAIKI (penyamaran), sisanya P7
- **Di mana:** `endpoint_visibility.py:1190` dan `:1210`.
- **Apa yang terjadi:** command line sering berisi rahasia, misalnya `net use /user:x P@ss`, `mysql -pX`, `Bearer ...`, atau `?token=`.
- **Perbaikan:** nilai berikut disamarkan sebelum disimpan: password dan token, `/user:` dan password sesudahnya, `-p<pw>`, header `Bearer`/`Basic`, kredensial di URL, query string URL, dan JWT.
- **Masih terbuka:** apakah command line perlu dikirim sama sekali (P7).

### R71-19 Judul jendela dikirim ke panel — sedang — PERLU KEPUTUSAN (P7)
- **Di mana:** `endpoint_visibility.py:208` (`user_capture_titles` bawaannya true), `:1363-1395`.
- **Dampak:** judul jendela berisi subjek email, nama chat dan nama dokumen. Hasilnya hampir setara pemantauan ketikan.

### R71-20 Event yang belum terkirim bisa didorong keluar dari visibility.db — sedang — DIPERBAIKI
- **Di mana:** `endpoint_visibility.py:346-356`. Saat lewat `max_events`, baris tertua dihapus walau belum terkirim.
- **Serangan:** pegawai membuat puluhan ribu file kecil. Bukti salinan USB miliknya terhapus sebelum sampai ke panel, tanpa jejak.
- **Perbaikan:**
  - yang dihapus lebih dulu adalah baris yang sudah diterima panel (`id <= activity_ship_cursor`);
  - bila baris yang belum terkirim terpaksa dibuang, event `visibility.overflow` (severity high, berisi jumlah dan rentang id) dicatat dan ikut dikirim.

### R71-21 Server tanpa kuota simpan per PC atau tenant — sedang — PERLU KEPUTUSAN (P8)
- **Di mana:** `server/core/endpoint_activity.py:152-158`. Batasnya 6000 event per menit per token, sekitar 8,6 juta baris sehari per PC di `events.db` bersama.
- **Catatan:** batas rate disimpan di memori per worker.

### R71-22 Pipe Outlook bisa diserobot (squatting) — sedang — DIPERBAIKI (sisi bridge)
- **Di mana:** `outlook_guard.py:171-188`.
- **Serangan:** proses lain membuat pipe `cakra-dlp-outlook` lebih dulu. Ia lalu menerima subjek, penerima dan isi email, dan bisa menjawab "allow".
- **Perbaikan:**
  - SID diambil dari token proses, tidak lagi dari `LookupAccountName` nama pengguna;
  - instance pertama memakai `FILE_FLAG_FIRST_PIPE_INSTANCE`; bila nama pipe sudah dipakai, bridge berhenti dengan pesan, tidak berbagi nama.
- **Masih terbuka:** pemeriksaan pemilik server pipe di sisi add-in butuh build C#, ikut P3.

### R71-23 Browser guard tidak pernah tersambung — sedang — PERLU KEPUTUSAN (P9)
- **Di mana:** `extension/com.cakra.dlp.json:7` masih `REPLACE_WITH_EXTENSION_ID`. Extension hanya "Load unpacked" tanpa ID tetap. Manifest yang sama dipakai untuk Firefox, padahal Firefox butuh `allowed_extensions`.
- **Dampak:** fitur ini diam-diam tidak bekerja. `background.js` menjawab `audit_only` untuk setiap upload.

### R71-24 Klaim fail-closed browser guard tidak diterapkan — sedang — PERLU KEPUTUSAN (P9)
- **Di mana:** `browser_guard.py:31-32` dan `:116-123`.
- **Apa yang terjadi:**
  - `fail_closed_labels` dibaca tetapi tidak dipakai;
  - `content.js:43` menganggap timeout 2,5 detik sebagai "tidak diblokir", dan permintaan pertama (memuat `DLPAgent`) hampir pasti lewat batas itu.
- **Perbaikan sementara:** docstring sudah diperbaiki supaya tidak menjanjikan fail-closed.

### R71-25 Penanda "sudah dicek" di DOM bisa dipasang oleh halaman — sedang — DIPERBAIKI
- **Di mana:** `extension/content.js:92`.
- **Serangan:** halaman memasang `form.dataset.cakraChecked="1"` dan pemeriksaan dilewati.
- **Perbaikan:** penanda kini disimpan di `WeakSet` di dunia content script.
- **Masih terbuka:** cakupan hook (upload lewat fetch/XHR dan `change`) ikut P9.

### R71-26 `fs_guard` mengikuti junction lalu menghapus file (laten) — sedang — DIPERBAIKI
- **Di mana:** `native/fs_guard.py:71-80`. `os.walk` di Windows mengikuti junction, lalu karantina bawaan memakai `os.remove`.
- **Catatan:** modul ini belum dipanggil kode mana pun. Bila nanti berjalan sebagai SYSTEM, ini menjadi alat menghapus file sembarang.
- **Perbaikan:**
  - junction dan symlink dilewati saat menelusuri folder;
  - karantina menolak menghapus lewat reparse point;
  - hal yang sama berlaku di `dlp_discovery.py`.

### R71-27 Data visibility dikumpulkan dari task yang bisa dibunuh pegawai — sedang — PERLU KEPUTUSAN (P2)
- **Di mana:** task visibility dan clipboard didaftarkan per pengguna (`Install-PythonAgent.ps1:626`, `:155`). Task itu juga hanya jalan saat akun yang memasang sedang logon.
- **Apa yang terjadi:** bila TI memasang dari akun admin-nya sendiri, task tidak pernah jalan untuk pegawai lain. Masalahnya sama dengan R71-06, dari sisi cakupan.

## Rendah

| ID | Temuan | Di mana | Status |
|---|---|---|---|
| R71-28 | Bridge Outlook mati bila semua instance sibuk (lalu add-in fail-open) | `outlook_guard.py:183` | DIPERBAIKI: tunggu dan coba lagi, 8 instance |
| R71-29 | Izin extension berlebih (`activeTab`, `scripting`, `<all_urls>`) | `extension/manifest.json:8-13` | DIPERBAIKI: hanya `nativeMessaging` |
| R71-30 | Daftar izin extension memakai `origin` kiriman extension sendiri; dilewati bila kosong | `browser_guard.py:128-131` | DIPERBAIKI: asal dari argumen browser, dinormalkan, kosong = ditolak |
| R71-31 | `simhash_file` tanpa batas ukuran (CPU berjam-jam pada file GB) | `dlp_fingerprint.py:41` | DIPERBAIKI: 16 MB pertama |
| R71-32 | Token Setup ditaruh di command line powershell.exe anak (terlihat di log 4688/EDR) | `Setup-CakraDlp.ps1:155,170` | DIPERBAIKI: lewat env `CAKRA_DLP_TOKEN`/`CAKRA_REMOTE_TOKEN`; installer menerimanya |
| R71-33 | Pratinjau config rusak di laporan diagnostik memuat token apa adanya | `Get-DlpEndpointState.ps1:77-79` | DIPERBAIKI: disamarkan, termasuk JWT |
| R71-34 | Kebijakan CAKRA-35 tersimpan dicek saat start tanpa pin/tanda versi (bisa diganti file bertanda tangan sendiri atau versi lama) | `agent_policy.py:359-362` | DIPERBAIKI |
| R71-35 | Panel referensi `panel_api.py`: token `dev-token`, bind `0.0.0.0` | `panel_api.py:43-44,310` | DIPERBAIKI: token dev ditolak, bawaan 127.0.0.1 (tidak ada di zip) |
| R71-36 | Turun ke penyimpanan kunci tanpa DPAPI terjadi diam-diam | `cakra_crypto.py:89-92` | DIPERBAIKI: ada peringatan |
| R71-37 | Log "ditolak (fail closed)" padahal jatuh ke aturan lama | `dlp_agent.py:2443` | DIPERBAIKI (teks); memblokir atau tidak = P12 |
| R71-38 | `visibility.log` tumbuh tanpa batas | `visibility_agent.py:30-49` | DIPERBAIKI: 5 MB x 3 |
| R71-39 | Env `CAKRA_DLP_LOG` memilih lokasi tulis proses elevated | `dlp_agent.py:2752` | DIPERBAIKI: dihapus |
| R71-40 | Setup memercayai `.sha256` di samping zip (tidak membuktikan asal) | `Setup-CakraDlp.ps1:120-122` | PERLU KEPUTUSAN (P11) |
| R71-41 | Script uji/diagnostik ikut di zip; `Watch-CakraVisibility.ps1` memilih Python di profil | bundle, `Watch-CakraVisibility.ps1` | PERLU KEPUTUSAN (P11) |
| R71-42 | Token canary yang tidak terdaftar tetap memicu insiden (bisa dipakai menjebak rekan) | `cakra_canary.py:176-185` | PERLU KEPUTUSAN (P13); canary mati bawaan |
| R71-43 | Rantai hash aktivitas dan `integrity.json` hanya bukti ubahan, tanpa kunci atau jangkar | `cakra_integrity.py:99-157` | DITERIMA (docstring jujur); HMAC + kirim kepala rantai ke panel = nanti |
| R71-44 | Field `user` aktivitas berasal dari agen (host dari token, sudah benar) | `server/core/endpoint_activity.py:68` | DITERIMA: tampilkan sebagai "dilaporkan agen" |
| R71-45 | `panel_tls` masih mengizinkan `http://` dengan peringatan | `panel_tls.py:50-54` (lama) | DITERIMA: installer menolak http tanpa `-AllowInsecure` |

Catatan kecil yang bukan temuan: `native/usb_devices.py` tidak menyetel `argtypes`/`restype` untuk `CreateFileW`/`DeviceIoControl`, jadi handle terpotong ke `c_int` di x64. Di praktik tetap jalan, tetapi sebaiknya dirapikan.

---

## Pertanyaan untuk tim

Setiap pertanyaan berisi: apa yang ditanyakan, mengapa penting, dan apa yang dipakai bila tidak ada jawaban.

| No | Pertanyaan | Mengapa | Bila tidak dijawab |
|---|---|---|---|
| P1 (R71-03) | `mode`, ambang keyakinan dan tujuan blokir dipindah ke kebijakan bertanda tangan? | Sekarang MITM bisa mematikan semua blokir lewat config pull. | Agen mengabaikan nilai tanpa tanda tangan bila sudah ada kebijakan CAKRA-35 bertanda tangan. Protokol penuh menyusul. |
| P2 (R71-06, R71-27) | Guard di sesi pengguna (clipboard, browser, Outlook, config-user.json) dipindah ke service SYSTEM + helper per sesi, native host ke HKLM, extension dipasang lewat policy? | Pegawai bisa mematikan atau memalsukan guard tanpa hak admin, dan bisa membaca token PC. | Dibiarkan. Docs menyebut guard sesi pengguna "upaya terbaik", dan heartbeat melaporkan guard yang hilang. |
| P3 (R71-07, R71-08, R71-22) | Add-in Outlook dibangun dan dipasang? Bila ya: lampiran lewat `SaveAsFile`, cek pemilik pipe, dan fail-closed saat bridge mati? | Sekarang lampiran tidak diperiksa dan bridge mati = email lolos. | `outlook_guard` tetap mati (seperti sekarang). |
| P4 (R71-09) | Installer menyalakan visibility (dan kirim ke panel) secara bawaan? | Data yang dikumpulkan sangat pribadi (UU PDP), dan bertentangan dengan config bawaan. | Tetap nyala seperti demo sekarang. Usulan: ikuti config, tambah saklar `-EnableVisibility`. |
| P5 (R71-14) | Dependensi dipasang dengan hash terkunci (`requirements-hashes.txt`) atau wheel dibundel? | Rantai pasok paket masuk ke Python SYSTEM. | Buat `requirements-hashes.txt` dan wajibkan `--require-hashes`. |
| P6 (R71-17) | `-PolicyKeyPin` wajib untuk instalasi produksi? | Tanpa pin, kunci pertama dipercaya selamanya. | Wajib, kecuali ada saklar `-Lab`. |
| P7 (R71-18, R71-19) | Command line dan judul jendela perlu dikirim ke panel? | Keduanya sering berisi rahasia atau isi pribadi. | Command line tetap dikirim tersamar; judul jendela dimatikan bawaannya. |
| P8 (R71-21) | Kuota harian event per PC dan per tenant? | Satu PC bisa memenuhi disk server. | 200.000 event/PC/hari dan 2 juta/tenant/hari, tolak dengan 429 + audit sekali. |
| P9 (R71-23 s.d. R71-25) | Browser guard dijadikan fitur: ID extension tetap, dipasang lewat policy, native host HKLM, hook fetch/XHR, fail-closed untuk label Rahasia? | Sekarang fitur ini tidak bekerja dan mudah dilewati. | Tetap mati (seperti sekarang). |
| P10 (R71-05) | `content_sha256` untuk temuan clipboard: HMAC per tenant atau dibuang? | Hash teks sensitif pendek bisa ditebak. Server memakainya untuk dedup. | HMAC per tenant. |
| P11 (R71-40, R71-41) | Script ditandatangani Authenticode? `Test-*.ps1` tetap di zip? | `.sha256` di samping zip tidak membuktikan asal; script uji jalan sebagai admin. | Tetap. Hash zip dicek dari panel (halaman Panduan), bukan dari file di sampingnya. |
| P12 (R71-37) | Set policy engine yang tanda tangannya rusak: blokir, atau jatuh ke aturan lama? | Sekarang jatuh ke aturan lama. | Tetap aturan lama (log sudah jujur). |
| P13 (R71-42) | Canary yang tidak ada di registri lokal tetap dianggap canary? | Siapa pun bisa menulis `CAKRA-CANARY-…` untuk memicu insiden. | Hanya canary terdaftar (registri dari panel). Canary mati bawaan. |

## Yang sudah dicek dan aman

- **Tanda tangan RSA:** verifikasi memeriksa encoding PKCS#1 v1.5 secara penuh. Kunci minimal 2048 bit dengan e ≥ 65537; `alg` selain RS256 ditolak.
- **Parsing dan proses:** tidak ada `pickle`, `yaml.load`, `eval`, `exec` atau `shell=True`. `auditpol`/`wevtutil` dipanggil dengan daftar argumen.
- **SQL:** parameter dipakai di agen (visibility, shipper, discovery) dan di server (ingest aktivitas, pencarian, ekspor).
- **Ingest aktivitas di server:**
  - hanya token endpoint, dicek sebelum body dibaca;
  - body maks 2 MB, 500 event per batch, ada batas rate;
  - host dan tenant diambil dari token, `ts` dibatasi, `extra` memakai daftar putih;
  - teks disamarkan, dan teks clipboard tidak pernah disimpan;
  - ekspor CSV tahan formula injection.
- **Isi clipboard:** tidak pernah ditulis ke visibility.db, log atau antrean.
- **Akses folder:** `state/` dan `data/` hanya untuk SYSTEM/Admin; kode agent hanya bisa diubah admin (CAKRA-37).
- **Daemon:** jalan dengan `-E -s` bila elevated; service menolak Python yang bisa diubah pengguna.
- **Installer:** menolak `http://` tanpa `-AllowInsecure` dan memaksa `verify_tls`. Bundle menolak config yang berisi token.
- **Blokir USB:** bertahan saat crash atau panel mati, dan hanya dicabut oleh set bertanda tangan yang valid.
- **Native host browser:** panjang frame dicek sebelum dibaca, dan tidak ada eksekusi apa pun berdasarkan isi pesan.

## Tes

- Agen: `agent/python/tests/test_cakra71_security.py` (baru, 21 tes) dan `test_usb_policy.py` (+3 tes v2). Seluruh unit test agen lulus.
- Server:
  - `test_cakra63_usb_policy_api.py` menguji `signature_v2` menutup host, tenant dan schema;
  - `test_cakra64_endpoint_activity.py` menguji bahwa event clipboard tidak menyimpan sha256.
- Script PowerShell tidak bisa dijalankan di server uji (tidak ada pwsh). Perubahannya dicek lewat tes teks; uji nyata di PC Windows diperlukan sebelum rilis.
