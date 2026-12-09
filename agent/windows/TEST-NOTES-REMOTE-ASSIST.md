# Catatan uji manual — Remote Assist agent Windows (CAKRA-3)

Perubahan ini **belum diuji di Windows** (dibuat tanpa PowerShell). Jalankan
rencana di bawah pada satu PC Windows nyata (PowerShell 5.1) sebelum rilis.

## Persiapan

1. Salin folder `agent/windows` ke PC uji, jalankan sebagai Administrator:
   `.\install.ps1 -Token "<token dlp>" -RemoteToken "<token remote>"`
2. Di panel buka **DLP → Remote Assist** dan pastikan host muncul online.
3. Pantau log: `Get-Content C:\ProgramData\CakraDlp\logs\remote-assist.log -Wait`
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

## Catatan

- Jika `install.ps1` memberi peringatan `restart settings unavailable`, task
  memakai pengaturan lama (tanpa restart); trigger berulang tetap aktif.
- Bagian yang paling perlu dicermati: dialog di runspace STA terpisah
  (`Start-DialogRunspace`) dan penanganan close code 4401.
