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
3. **Snapshot** tetap PNG layar penuh (server menolak non-PNG untuk snapshot).
4. Uji monitor ganda / DPI 150%: gambar mencakup seluruh virtual screen.

## 4. Token tidak valid → backoff (W11)

1. Ubah `remote_token` di `config.user.json` menjadi nilai salah, restart task
   (`Stop-ScheduledTask`/`Start-ScheduledTask CakraDlpAgentRemote`).
2. Harapan: log satu baris `Token remote ditolak server ...` per percobaan,
   jeda ±5 menit (bukan tiap 10 dtk). Berlaku untuk server lama (HTTP 403) dan
   server baru (close 4401 + pesan `error`).
3. Untuk koneksi gagal lain (server mati): jeda naik 10 → 20 → 40 → ... →
   300 dtk dengan jitter, kembali 10 dtk setelah koneksi berhasil.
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
