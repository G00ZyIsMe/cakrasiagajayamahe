# Catatan uji manual — Remote Assist agent Windows (CAKRA-3)

Perubahan ini **belum diuji di Windows** (dibuat tanpa PowerShell). Jalankan
rencana di bawah pada satu PC Windows nyata (PowerShell 5.1) sebelum rilis.

## Persiapan

1. Salin folder `agent/windows` ke PC uji, jalankan sebagai Administrator:
   `.\install.ps1 -Token "<token dlp>" -RemoteToken "<token remote>"`
2. Di panel buka **DLP → Remote Assist** dan pastikan host muncul online.
3. Pantau log (sejak CAKRA-5 per user, karena agent jalan sebagai user biasa):
   `Get-Content C:\ProgramData\CakraDlp\logs\user\<USERNAME>\remote-assist.log -Wait`
4. Cek task: `Get-ScheduledTask CakraDlpAgentRemote | Select -Expand Settings`
   → `RestartCount 999`, `RestartInterval 00:01:00`, `ExecutionTimeLimit PT0S`,
   `MultipleInstances IgnoreNew`; trigger: AtLogOn + repeat 5 menit.

## 1. Sesi berakhir, agent tetap online (W1)

1. Minta sesi dari panel, klik **Setujui** di PC.
2. Akhiri sesi dari panel (atau biarkan TTL habis).
3. Harapan: log `Session terminated by server: ...; agent stays connected.`
   Proses `powershell` agent masih berjalan, host tetap online di panel.
4. Minta sesi baru tanpa restart apa pun → dialog muncul lagi dan sesi jalan.
5. Ulangi 3x berturut-turut.

## 2. Dialog tidak memutus koneksi (W2)

1. Kirim perintah **chat** dari panel. Harapan: panel langsung menerima ack
   tanpa menunggu klik OK.
2. **Jangan** klik OK selama 60+ detik (coba 3 menit). Harapan: log tidak
   menampilkan reconnect/"Connected" baru; host tetap online; perintah lain
   (frame, proses) tetap dibalas selama dialog terbuka.
3. Consent **cepat**: minta sesi, klik Setujui dalam 5 detik → sesi aktif.
4. Consent **telat**: minta sesi, tunggu ±50 detik, baru klik Setujui →
   sesi aktif dan koneksi tidak putus selama menunggu.
5. Consent **kedaluwarsa**: biarkan hitung mundur habis → dialog menutup
   sendiri, log `Consent deny`.
6. Akhiri sesi dari panel saat dialog consent masih terbuka → dialog menutup
   sendiri dan tidak mengirim jawaban (log `Consent dialog cancelled`).

## 3. Frame JPEG (W3)

1. Buka sesi live; catat ukuran frame di panel/DevTools (field `bytes`,
   `mime` harus `image/jpeg`). Bandingkan dengan versi lama (PNG layar penuh,
   biasanya ratusan KB hingga MB). Harapan: jauh lebih kecil, lebar ≤ 1600 px.
2. Ubah quality (20–90) dari dashboard; ukuran harus ikut berubah.
3. **Snapshot** sejak CAKRA-6 berupa JPEG kualitas 90 layar penuh (lihat
   bagian 11).
4. Uji monitor ganda / DPI 150%: gambar mencakup seluruh virtual screen.

## 4. Token tidak valid → backoff (W11)

1. Ubah `remote_token` di `config.user.json` menjadi nilai salah, restart task
   (`Stop-ScheduledTask`/`Start-ScheduledTask CakraDlpAgentRemote`).
2. Harapan: log satu baris `Token remote ditolak server ...` per percobaan,
   jeda ±5 menit (bukan tiap 10 dtk). Berlaku untuk server lama (HTTP 403) dan
   server baru (close 4401 + pesan `error`).
3. Untuk koneksi gagal lain (server mati): jeda naik 10 → 20 → 40 → 60 dtk
   (maks 60 sejak CAKRA-6, lihat bagian 13) dengan jitter, kembali 10 dtk
   setelah koneksi berhasil.
4. Kembalikan token benar → agent terhubung maksimal dalam ±5 menit
   (atau restart task agar langsung).

## 5. Task restart (W1)

1. `Get-Process powershell | ? { $_.CommandLine -like '*RemoteAssist*' }`
   (atau Task Manager) lalu `Stop-Process -Id <pid> -Force`.
2. Harapan: agent hidup lagi ≤ 5 menit (trigger berulang / restart on failure);
   host kembali online di panel.
3. Duplikat: `Start-ScheduledTask CakraDlpAgentRemote` saat agent berjalan →
   tetap satu proses (IgnoreNew + mutex; log `already running` bila lolos).
4. Logoff/logon ulang → agent otomatis jalan.

## 6. Task jalan untuk user yang login, bukan admin installer (W22, CAKRA-5)

1. Jalankan installer dengan akun **admin IT** (bukan user harian PC).
   Output installer harus menampilkan
   `Task CakraDlpAgentRemote runs as: group S-1-5-32-545 ... RunLevel=Limited`
   dan **tidak** ada peringatan `REMOTE ASSIST WILL ONLY RUN WHEN ...`.
2. `schtasks /query /tn CakraDlpAgentRemote /v /fo list` → baris
   `Run As User:` harus `Users` (bukan nama akun admin). `.\install.ps1 -Status`
   juga menampilkan `Runs as: GroupId=S-1-5-32-545`.
3. Logoff admin, **login sebagai user non-admin**. Dalam ≤ 1 menit host online
   di panel; Task Manager → Details: `powershell.exe` dengan
   `CakraDlpRemoteAssist.ps1` berjalan atas nama user tersebut.
4. Log user tersebut tertulis di `logs\user\<USERNAME>\remote-assist.log`
   (baris `Remote assist agent ... starting as <user> (session N)`).
   Jika file tidak ada → ACL `logs\user` (Users: Modify) tidak terpasang.
5. Minta sesi dan Live Desktop → gambar = desktop user non-admin itu.
6. Fast user switching: login user kedua tanpa logoff user pertama →
   log user kedua `... holds Global\CakraDlpRemoteAssist; exiting` (hanya satu
   agent per PC). Logoff user pertama → dalam ≤ 5 menit agent jalan di sesi
   user kedua (trigger berulang). Catat apakah benar begitu.
7. Jalankan ulang installer (`-Force`) saat agent jalan → log installer
   `Stopped 1 running remote assist process(es)`, lalu tetap satu proses.

## 7. Token yang sama di dua PC/instance (W23, CAKRA-5)

1. Salin `config.user.json` (token remote sama) ke PC kedua dan jalankan
   agent di kedua PC.
2. Instance yang tergantikan: log `Replaced by a newer connection for this
   token (close 4000, #1); reconnect in ~45s`, berikutnya ~90, ~180, ~300 dtk
   (±30%). Tidak boleh lagi online/offline tiap ~10 dtk.
3. Saat server mendeteksi duplikat (close 4409 `duplicate_agent`): log
   `Another agent instance is using this token ...; backing off ~300s`
   (±30%). Bukan pesan `Token remote ditolak`.
4. Matikan salah satu PC → yang lain online stabil; setelah koneksi stabil
   jeda reconnect normal kembali 10 dtk.

## 8. Timeout kirim → abort + reconnect (W13, CAKRA-6)

1. Buka Live Desktop, lalu batasi uplink PC (mis. NetLimiter / `clumsy`
   throttle ke ±20 KB/s) dan minta **snapshot**.
2. Harapan: bila pengiriman tidak selesai dalam batas waktu (15 dtk + ±1 dtk
   per 50 KB, maks 120 dtk) log menampilkan
   `WebSocket aborted: send of N bytes (result) did not finish in M ms; reconnecting.`
   lalu `Connected` baru setelah jeda. **Tidak boleh** ada error .NET
   `There is already one outstanding 'SendAsync' call`.
3. Cabut kabel jaringan saat frame mengalir → log `WebSocket aborted: send failed ...`
   atau `Receive failed`, lalu reconnect normal setelah jaringan kembali.

## 9. Proxy kantor (W14, CAKRA-6)

Saat start log selalu menulis satu baris `Proxy: ...`.
1. **Tanpa proxy**: log `Proxy: none (no system proxy for the panel).`, agent online.
2. **Proxy sistem (IE/WinINET)**: set proxy di *Settings → Network → Proxy*
   (atau PAC/WPAD) untuk user yang login, blokir akses langsung ke panel di
   firewall. Restart task. Harapan: `Proxy: system (IE/WinINET) -> host:port`
   dan host online. Uji juga proxy dengan autentikasi Windows (NTLM/Kerberos):
   kredensial user yang login dipakai otomatis.
3. **Proxy WinHTTP**: kosongkan proxy IE, jalankan (admin)
   `netsh winhttp set proxy proxy.corp:8080`. Harapan:
   `Proxy: WinHTTP (netsh winhttp) -> http://proxy.corp:8080/`. Kembalikan dengan
   `netsh winhttp reset proxy`.
4. **Proxy eksplisit**: `.\install.ps1 ... -RemoteToken "<token>" -ProxyUrl http://proxy.corp:8080 -Force`
   (atau isi `proxy_url` di `config.user.json`). Harapan:
   `Proxy: explicit http://proxy.corp:8080/ ...`.
5. `proxy_url = "direct"` → `Proxy: none (proxy_url=direct).` walau ada proxy sistem.
6. Proxy dengan login username/password (Basic) **tidak** didukung; catat bila
   ada pelanggan yang memakainya.

## 10. Verifikasi TLS aktif secara default (W15, CAKRA-6)

1. Instal normal (tanpa `-InsecureTls`) ke panel demo
   `https://157-20-159-35.sslip.io:8443`. Harapan: log
   `TLS: certificate verification ON (system trust store).` lalu `Connected`.
   Sertifikat demo diterbitkan Let's Encrypt (`YR1` → `Root YR`, disilang ke
   **ISRG Root X1**; dicek 2026-12-10, berlaku s.d. 2027-03-06). Windows 10/11
   yang update punya ISRG Root X1. PC tanpa update root otomatis (offline / GPO
   mematikan *Automatic Root Certificates Update*) bisa gagal: log berisi
   `The remote certificate is invalid ...`. Solusi: impor ISRG Root X1 ke
   *Trusted Root* mesin, atau pin sertifikat (`tls_pin_sha256`; perhatikan pin
   = hash sertifikat leaf, berubah tiap perpanjangan ±60-90 hari).
2. Config lama berisi `verify_tls: false` → Remote Assist **tetap**
   memverifikasi, log tambahan `verify_tls=false in config is ignored by Remote Assist ...`.
   (`verify_tls` hanya dipakai agent DLP, tidak diubah di CAKRA-6.)
3. Uji negatif: arahkan `panel_url` ke host dengan sertifikat self-signed / nama
   salah (mis. `https://157.20.159.35:8443`). Harapan: koneksi ditolak, log
   `Connection error: The remote certificate is invalid ...`, backoff jaringan.
4. Opt-out lab: `.\install.ps1 ... -InsecureTls -Force` (atau
   `"insecure_tls": true`). Harapan: installer memberi peringatan, log agent
   menampilkan dua baris `!!!!! TLS CERTIFICATE VERIFICATION IS DISABLED ...`
   setiap start, dan koneksi ke host self-signed berhasil.

## 11. Snapshot JPEG q90 (W25/C1, CAKRA-6)

1. Minta **snapshot** dari panel. Harapan: event snapshot berformat
   `image/jpeg` (server baru mendeteksi dari magic bytes), gambar mencakup
   seluruh virtual screen (semua monitor), tajam terbaca teksnya.
2. Bandingkan ukuran dengan PNG lama di layar 1920×1080 / 2 monitor; harus
   jauh lebih kecil (biasanya < 1 MB). Catat angkanya.
3. Uji di monitor 4K / 3 monitor: snapshot tetap sampai (tidak ada close 1009
   / 1011, tidak ada `Snapshot terlalu besar`).

## 12. Token lewat header, bukan URL (C2/W18, CAKRA-6)

**Server harus sudah memakai build CAKRA-6** (menerima `Authorization: Bearer`)
sebelum agent ini dipasang; agent baru ke server lama = ditolak 4401 dan
backoff 5 menit.
1. Agent tersambung normal (`Connected`).
2. Di server: `journalctl -u <service> | grep remote/agent` → baris akses
   `/ws/dlp/remote/agent` **tanpa** `?token=`.
3. Ubah token jadi salah → tetap `Token remote ditolak server ...` (bagian 4).
4. Lewat proxy (bagian 9): pastikan proxy meneruskan header `Authorization`
   (beberapa proxy membuangnya pada CONNECT tidak, pada TLS-inspection mungkin).

## 13. Dialog consent bertahan saat reconnect (W29, CAKRA-6)

1. Minta sesi dari panel; dialog muncul. **Jangan** klik.
2. Putuskan jaringan PC ±20 dtk (cabut kabel / matikan Wi-Fi), lalu sambungkan
   lagi. Harapan: dialog **tetap terbuka** (hitung mundur jalan terus), log
   reconnect, dan setelah `Connected` **tidak** muncul dialog kedua untuk sesi
   yang sama.
3. Ulangi, tetapi klik **Setujui** saat jaringan masih putus. Harapan: log
   `Consent answer kept until reconnect: session=... accept=True`; setelah
   tersambung `Consent accept sent: session=...` dan sesi aktif di panel.
4. Klik **Tolak** saat putus → setelah reconnect `Consent deny sent`.
5. Klik saat putus, tunggu sampai deadline consent server lewat, baru
   sambungkan → log `Kept consent answer dropped, session no longer pending`
   (tidak ada jawaban basi terkirim, tidak ada dialog baru).
6. Restart server panel saat dialog terbuka → sama seperti langkah 2-3.
7. Akhiri sesi dari panel saat dialog terbuka → dialog menutup sendiri
   (`Consent dialog cancelled`), seperti bagian 2 langkah 6.

## 14. Backoff jaringan maks 60 dtk (W30, CAKRA-6)

1. Matikan server panel (atau blokir port 8443 di firewall PC) ±5 menit.
2. Harapan: `Reconnect dalam ~10s`, ~20, ~40, lalu ~60 dtk berulang (±20%),
   **tidak pernah** 300 dtk.
3. Hidupkan server → agent online paling lambat ±75 dtk kemudian.
4. Token salah (4401), duplikat (4409), dan diganti (4000) tetap memakai jeda
   panjang seperti bagian 4 dan 7.

## 15. Tanpa remote token (W31, CAKRA-6)

1. `.\install.ps1 -Token "<dlp>" -Force` **tanpa** `-RemoteToken`. Harapan:
   peringatan `No -RemoteToken given: Remote Assist task NOT registered ...`;
   `Get-ScheduledTask CakraDlpAgentRemote` → tidak ada. Bila sebelumnya ada
   (instal lama), task dihapus: `Old remote assist task removed`.
2. Instal ulang dengan `-RemoteToken` → task terdaftar dan agent online.
3. Kosongkan `remote_token` di `config.user.json` (biarkan
   `remote_assist_enabled: true`) lalu restart task. Harapan: satu baris log
   `remote_token is empty ...; Remote Assist idles ...`, proses tetap hidup
   (task status Running, **bukan** restart tiap menit, tidak ada `Fatal`).
4. Isi lagi token → dalam ≤ 60 dtk log `remote_token found in config; starting.`
   lalu `Connected`.
5. Set `remote_assist_enabled: false` saat idle → proses keluar (exit 0).

## Catatan

- Jika `install.ps1` memberi peringatan `restart settings unavailable`, task
  memakai pengaturan lama (tanpa restart); trigger berulang tetap aktif.
- Mutex sekarang `Global\CakraDlpRemoteAssist` (satu agent per PC, satu token
  = satu PC). Trade-off: di PC multi-sesi (fast user switching/RDS) hanya sesi
  yang pertama login yang bisa di-remote; sesi lain baru ambil alih setelah
  sesi pertama logoff. Instance lama (build sebelum CAKRA-5, mutex `Local\`)
  dihentikan oleh installer saat task didaftarkan ulang.
- Fallback principal: bila grup Users gagal didaftarkan, installer mencoba
  `schtasks /RU "BUILTIN\Users"` lalu, kalau gagal juga, perilaku lama (akun
  installer) dengan peringatan besar. `/TR` schtasks dibatasi 261 karakter,
  jadi fallback ini bisa gagal bila path instalasi panjang.
- Bagian yang paling perlu dicermati: dialog di runspace STA terpisah
  (`Start-DialogRunspace`) dan penanganan close code 4401.
