# Agent DLP Python — Cakra

Versi 2.3.0. Server menolak sesi remote dari semua agent Python sebelum 2.3.0:
2.0.0 sampai 2.1.1 dan build 2.2.2 membuka sesi tanpa bertanya ke pengguna, 2.2.0 dan
2.2.1 belum mengenal mode akses langsung. **PC yang masih memakai versi lama harus
diperbarui dengan paket ini sebelum remote assist bisa dipakai lagi.** Halaman Remote
Assist menandai PC tersebut.

Perubahan 2.3.0:

- Mode remote mengikuti server per sesi: *tanya dulu* (dialog) atau *langsung*
  (tanpa dialog, bar merah tampil lebih dulu). Lihat "Persetujuan pengguna".
- Evidence DLP disamarkan di agent sebelum disimpan atau dikirim, termasuk event lama
  di antrean offline.
- Installer hanya menjalankan task DLP dengan hak admin bila Python dan folder agent
  tidak bisa diubah pengguna biasa.
- Dari build 2.2.2 diambil: pemberitahuan sesi di layar pengguna (sekarang jendela
  yang tampil sebelum operator melihat apa pun, bukan setelah perintah pertama).
  Perilaku 2.2.2 yang menerima sesi tanpa pertanyaan, mematikan pemeriksaan TLS dan
  menyembunyikan chat operator tidak diambil.

Agent endpoint DLP dalam Python murni. Memindai enam vektor (clipboard, removable/USB,
print spool, cloud sync, network share, local watch path), mendeteksi data sensitif,
menerapkan kebijakan prevent bila diminta, dan melapor ke panel Cakra lewat
`/api/dlp/ingest` dengan antrean offline.

## Isi paket

| File | Fungsi |
|---|---|
| `dlp_agent.py` | Agent utama: classifier, policy, vektor, daemon, CLI |
| `cakra_shipper.py` | Transport ke panel: ingest, offline queue, config pull, verifikasi playbook RS256 |
| `evidence_mask.py` | Penyamaran evidence (mis. `nik:3201****0001`, `password:****`) |
| `endpoint_vectors.py` | Scanner 6 vektor + USB write-protect + clipboard clear + print suspend |
| `dlp_service_windows.py` | Wrapper Windows service (pywin32), menjalankan `--daemon` |
| `remote_agent.py` | Kanal remote assist: WS `/ws/dlp/remote/agent`, snapshot/frame/proses/koneksi/chat |
| `consent_ui.py` | Dialog persetujuan, bar merah selama sesi, pemberitahuan akses langsung, pesan operator (tkinter) |
| `panel_tls.py` | Pemeriksaan sertifikat panel dan certificate pin |
| `dlp_config.json` | Konfigurasi (panel_url + token diisi installer) |
| `Install-PythonAgent.ps1` | Installer Windows: copy, dependency, service/task DLP, task clipboard + remote |
| `requirements.txt` | Dependency Python |

## Instal Windows (ringkas)

Prasyarat: Windows 10/11, Python 3.10+ dari python.org dengan opsi "tcl/tk and IDLE"
(bawaan), PowerShell sebagai Administrator.

```powershell
# dari folder hasil ekstrak zip
Set-ExecutionPolicy -Scope Process Bypass -Force
.\Install-PythonAgent.ps1 -PanelUrl "https://panel.contoh.id" -Token "cakra_dlp_..."

# opsi: tentukan folder yang dipantau + izinkan prevent lokal
.\Install-PythonAgent.ps1 -PanelUrl "https://panel.contoh.id" -Token "cakra_dlp_..." `
  -WatchPaths "C:\Users\Public\Documents","D:\Kerja" -EnablePrevent

# dengan remote-assist (token dari panel: Settings / Remote Agents)
.\Install-PythonAgent.ps1 -PanelUrl "https://panel.contoh.id" -Token "cakra_dlp_..." `
  -RemoteToken "eyJ...remote-agent-token..."

# panel dengan sertifikat self-signed: pin sertifikatnya
.\Install-PythonAgent.ps1 -PanelUrl "https://panel.contoh.id" -Token "cakra_dlp_..." `
  -TlsPin "<SHA-256 sertifikat, 64 digit hex>"
```

Default watch path bila tidak diberikan: `Documents`, `Desktop`, `Downloads` milik
user yang menjalankan installer, plus `C:\DLPTest`. `-EnablePrevent` menyalakan
aksi lokal, tetapi tetap hanya berjalan bila `mode` dari server = `prevent` dan
destination diizinkan.

Yang dilakukan installer:

1. Menyalin agent ke `C:\Program Files\CakraDlpAgent` dan mengatur hak akses: hanya
   SYSTEM dan Administrators yang bisa mengubah folder itu; `state\` dan `data\`
   (antrean, log, karantina) tidak bisa dibaca pengguna lain.
2. Memasang dependency dengan pip dan memeriksa tkinter.
3. Menulis `panel_url` + token DLP ke `dlp_config.json` dan membatasi hak baca file itu.
   Token remote hanya ditulis ke config user.
4. Memeriksa apakah Python (folder python.exe, `Lib`, `Lib\site-packages`, `DLLs`) dan
   folder agent hanya bisa diubah admin. Lalu memilih mode background:
   - Python system-wide yang hanya bisa diubah admin: service `DLPAgentService`
     (auto-start), atau dengan `-UseTask` task `CakraDlpAgentSystem` dengan RunLevel
     Highest dan `python -E -s` (PYTHONPATH dan site-packages di profil user diabaikan).
   - Python yang bisa diubah pengguna biasa (mis. di `%LOCALAPPDATA%`): task
     `CakraDlpAgentSystem` **tanpa hak admin** dengan config user. Installer menulis
     peringatan merah; fitur yang butuh admin (USB write-protect, print suspend) tidak
     aktif. Malware milik pengguna itu bisa mengganti Python tersebut, jadi Python itu
     tidak pernah dijalankan sebagai admin. Perbaikan: pasang Python untuk semua
     pengguna di `C:\Program Files` lalu jalankan installer lagi. `-UseService` ditolak.
5. Membuat scheduled task `CakraDlpAgentClipboard` tiap 5 menit di sesi user
   (clipboard, folder cloud sync, dan mapped drive milik user tidak terlihat
   dari sesi SYSTEM). Config user ditulis ke `%LOCALAPPDATA%\CakraDlp\config-user.json`
   agar task tidak perlu akses tulis ke Program Files.
6. Bila `-RemoteToken` diisi: membuat task `CakraDlpRemoteAgent` on-logon di sesi
   user memakai `pythonw.exe` (tanpa console). Proses ini memegang WebSocket remote dan
   menampilkan dialog persetujuan atau bar akses langsung, sesuai mode dari panel.

Paksa mode bila perlu: `-UseTask` atau `-UseService`. `-UseService` hanya valid
untuk Python yang bisa dibaca LocalSystem (mis. `C:\Program Files\Python312`).

Uninstall:

```powershell
.\Install-PythonAgent.ps1 -Uninstall
```

## Uji manual

```powershell
cd "C:\Program Files\CakraDlpAgent"
py dlp_agent.py --endpoint                 # scan semua vektor, kirim ke panel
py dlp_agent.py --endpoint --no-ship       # deteksi lokal saja
py dlp_agent.py --endpoint --endpoint-vector clipboard
py dlp_agent.py --daemon --interval 60     # mode service di foreground
```

Buat file uji di `data\`:

```text
NIK 3201010101900001 kartu 4532015112830366
```

Lalu cek `Detections` di panel. Event akan berisi `path`, `validators`, `data_class`,
`confidence`, `dest_type`, dan `policy`.

## Vektor dan perilaku

| Vektor | Detect | Prevent (jika destination diizinkan server & confidence >= block) |
|---|---|---|
| clipboard | lapor | clipboard dikosongkan |
| removable | lapor | USB write-protect via registry (butuh admin) |
| print | lapor | job print disuspend (pywin32) |
| cloud | lapor | - |
| network | lapor | - |
| local | lapor | - |

Prevent hanya aktif bila:
- `mode` dari server = `prevent`, dan
- `dest_type` ada di `prevent_destinations` server, dan
- `confidence` finding >= `confidence_block` server, dan
- installer dijalankan dengan `-EnablePrevent` (task memakai `--prevent`; service
  memakai `CAKRA_DLP_PREVENT=1`) atau CLI `--prevent`.
Tanpa itu, agent hanya melapor (default aman).

## Remote assist

Prasyarat: remote assist aktif di server (`ENABLE_REMOTE_ASSIST=true`) dan agent
sudah diprovisikan di panel (Remote Agents) sehingga punya `remote_token`.

```powershell
# cek koneksi + hello dari server
py "C:\Program Files\CakraDlpAgent\remote_agent.py" --config "$env:LOCALAPPDATA\CakraDlp\config-user.json" --check

# jalankan foreground untuk debugging (biasanya dijalankan task pythonw)
py "C:\Program Files\CakraDlpAgent\remote_agent.py" --config "$env:LOCALAPPDATA\CakraDlp\config-user.json"
```

### Persetujuan pengguna

Admin menentukan mode per peran operator di halaman Remote Assist. Server memilih mode
saat sesi dibuat dan mengirimnya bersama permintaan. Agent mengikuti mode itu; nilai
yang tidak dikenal atau kosong berarti *tanya dulu*. Tidak ada opsi di config, variabel
lingkungan atau argumen yang mematikan dialog atau bar.

**Tanya dulu** (bawaan untuk semua peran): dialog berisi nama operator, alasan, lama
sesi, dan apa yang dapat dilihat. Sesi terbuka hanya bila pengguna mengklik **Setujui**
dengan mouse. Waktu habis, dialog ditutup, tombol Enter, tidak ada desktop, tkinter
tidak ada, atau error apa pun berarti **ditolak**.

**Langsung**: tanpa dialog. Agent memasang bar merah dengan nama operator dan tombol
**Akhiri sesi**, menunggu sampai bar benar-benar terlihat, baru memberi tahu server.
Sebelum itu server tidak meneruskan perintah apa pun, jadi tidak ada snapshot, frame
atau daftar yang diambil sebelum bar tampil. Pengguna juga melihat jendela
pemberitahuan berisi operator dan alasan. Bila bar tidak bisa tampil (tidak ada desktop,
tkinter tidak ada, error), sesi ditolak. Operator wajib mengisi alasan; sesi, mode dan
setiap perintah tercatat di audit.

Selama sesi berjalan, bar merah di atas layar menunjukkan siapa yang melihat dan sisa
waktunya. Tombol **Akhiri sesi** langsung menutup akses. Sesi juga berakhir bila bar
hilang, waktu habis, atau koneksi ke panel terputus; operator harus meminta lagi.

Yang ditangani: `snapshot`, `frame` (JPEG live), `processes`, `connections`, dan `chat`
(pesan operator tampil di jendela pengguna). Semuanya ditolak bila sesi itu tidak
disetujui di proses agent ini, walaupun server menyebutnya aktif. Tidak ada shell,
transfer file, inject input, atau akses filesystem arbitrer.

Di panel: buka `/remote.html`, pilih agent, tulis alasan. Pada mode tanya dulu tunggu
pengguna menyetujui; pada mode langsung sesi aktif begitu bar tampil.

Batasnya: pemeriksaan ini berjalan di PC pengguna. Orang yang bisa mengganti file agent
atau memakai token remote dapat mengirim persetujuan palsu. Server memeriksa versi lewat
header `User-Agent`, dan header itu bisa dipalsukan. Itu pengaman terhadap instalasi lama
yang terlupa, bukan bukti bahwa pengguna sudah setuju.

### TLS

Sertifikat panel selalu diperiksa. Untuk sertifikat self-signed isi `tls_pin_sha256`
(atau `-TlsPin`); hanya sertifikat itu yang dipercaya. Cara membaca nilainya di server:

```bash
openssl x509 -in panel.crt -outform DER | sha256sum
```

Remote assist mengabaikan `verify_tls=false` dari config lama, sama seperti agent
PowerShell. Pemeriksaan hanya mati dengan `insecure_tls=true`, untuk lab. Dengan `http://`
agent tetap jalan dan menulis peringatan ke log, karena token, screenshot dan data DLP
lewat tanpa enkripsi.

## Sinkronisasi server

Agent menarik `GET /api/dlp/agent/config` tiap `--config-refresh` detik:

- `mode` server menimpa mode lokal.
- `confidence_min`, `confidence_block`, `risk_min`, `volume_hits` disimpan di `server_policy`.
- `prevent_destinations` / `report_destinations` menentukan aksi.
- Playbook hanya diterapkan bila tanda tangan RS256 (PKCS#1 v1.5 + SHA-256) valid;
  payload yang dimodifikasi ditolak (fail closed).

## Evidence

Agent tidak pernah menyimpan atau mengirim teks yang cocok. `evidence` berisi paling
banyak enam item `jenis:samaran`, seperti agent PowerShell: 4 huruf/angka pertama dan
terakhir untuk nilai panjang (`nik:3201****0001`, `kartu_kredit:4111****1111`),
`password:****` untuk rahasia, `private_key:header`, `kata_kunci_rahasia:RAHASIA`.
Sebelum event masuk antrean atau dikirim, setiap item yang bukan bentuk samaran diganti
`redacted`. Saat start, antrean dari versi lama (yang berisi 120 karakter teks asli)
disamarkan dan baris rusak dibuang.

## Offline queue

Event yang gagal terkirim masuk `state/queue.jsonl` (rotasi pada `queue_max_mb`).
`flush()` mengirim ulang saat panel kembali; daemon memanggil flush tiap siklus.
Dedup `state/dedup.json` mencegah event sama terkirim berulang dalam `dedup_hours`.

## Konfigurasi penting

```json
{
  "panel_url": "https://panel.contoh.id",
  "dlp_token": "cakra_dlp_...",
  "verify_tls": true,
  "tls_pin_sha256": "",
  "mode": "detect",
  "dedup_hours": 6,
  "ship_timeout_seconds": 20,
  "queue_max_mb": 20,
  "agent_state_dir": "./state",
  "watch_paths": ["./data"],
  "cloud_paths": [],
  "network_paths": []
}
```

`panel_url` kosong = mode standalone (tidak mengirim ke server).
Token harus token channel `endpoint` dari panel (Settings → DLP tokens).

## Catatan operasional

- Jika memakai mode service, proses berjalan sebagai LocalSystem dan tidak bisa
  membaca clipboard user; task clipboard terpisah menangani vektor itu.
- Pada mode scheduled task, daemon DLP berjalan sebagai user yang sama, dengan
  RunLevel Highest hanya bila Python dan folder agent hanya bisa diubah admin.
  Task clipboard dan remote berjalan Limited agar melihat clipboard/desktop sesi user.
- Python yang di-install per-user (`%LOCALAPPDATA%\Python`) tidak pernah dijalankan
  dengan hak admin; `-UseService` ditolak.
- Print suspend dan USB write-protect butuh hak Administrator (service atau task
  Highest), jadi tidak aktif dengan Python per-user.
- `python-docx`, `pdfplumber`, `openpyxl` diperlukan untuk membaca `.docx/.pdf/.xlsx`;
  tanpa itu file tersebut dilewati (bukan error).
- `watchdog` hanya diperlukan untuk mode `--watch` lama; mode `--endpoint/--daemon`
  tidak membutuhkannya.
- Log remote assist: `%LOCALAPPDATA%\CakraDlp\state\remote_agent.log`.
- Zip dibuat dengan `deploy/build-python-agent-bundle.py` di repo.
