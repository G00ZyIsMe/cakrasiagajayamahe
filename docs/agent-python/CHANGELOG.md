# Changelog — Cakra DLP Agent

## 2.15.0 — 2026-12-20

### CAKRA-93: YARA-X bila yara-python tidak tersedia (Python 3.14)

yara-python 4.5.4 tidak punya wheel untuk Python 3.14, jadi di PC dengan Python 3.14 aturan YARA mati
(uji lapangan, laptop LAPTOP-VCI872R0).

- `malware/yara_detector.py`: `load_yara()` memakai yara-python bila ada, selain itu YARA-X (`yara_x`)
  lewat kelas `YaraX` dengan antarmuka yang sama (compile per namespace, include ditolak, match dengan batas
  waktu, metadata dan tag). Scanner YARA-X dibuat per pemindaian.
- Installer Windows/Linux/macOS: yara-python dulu, lalu `yara-x>=1.0,<2` (hanya wheel). Mode upgrade
  (update otomatis) memasang YARA-X bila PC belum punya mesin YARA.
- `--doctor`: PASS `malware:yara` juga untuk yara-x.
- Panel: aturan yang diunggah di Pengaturan > Malware harus lolos yara-python dan YARA-X; pemeriksa yang
  dipakai tampil di kartu aturan. Server: `yara-x==1.25.0` di `server/requirements.txt`.

## 2.14.1 — 2026-12-19

### CAKRA-92: penyebab Errno 13 di Windows ditemukan dan diperbaiki

Log instalasi 2.14.0 dari laptop uji menunjukkan `icacls` file agent **kosong** (tanpa ACE) sementara
folder induknya benar: admin, SYSTEM dan pengguna sama-sama ditolak, termasuk PowerShell admin.
Penyebabnya langkah `icacls <TargetDir> /inheritance:r /grant:r ... /T` yang menulis ACL ke setiap
file; di Windows 11 26100 file-file itu berakhir dengan DACL kosong. Diuji di PC yang sama: reset
isi folder agar mewarisi ACL folder langsung memulihkan agent (BACA OK, aktivitas PC dan Remote
Assist kembali dalam 1 menit).

- ACL hanya dipasang di folder (`TargetDir`, `state`, `data`, tanpa `/T`); isinya di-`icacls /reset`
  sehingga mewarisi. Hasil akhir sama dengan sebelumnya: kode bisa dibaca Users dan hanya diubah
  admin, `state`/`data` hanya admin/SYSTEM. `dlp_config.json` lama dikunci lebih dulu supaya token
  tidak terbuka selama instalasi.
- Setelah ACL dipasang, installer membuktikan Python admin bisa membaca `dlp_agent.py`.
- Membersihkan instalasi lama: reset pemilik + ACL kini rekursif, jadi file dengan DACL kosong di
  subfolder (mis. `native\fs_guard.py`) bisa dihapus.
- Log instalasi tidak lagi dipenuhi galat `panel_status.json` selama menunggu agent.

## 2.14.0 — 2026-12-19

### CAKRA-90: update agen otomatis

Agen di bawah 2.14.0 tidak bisa update sendiri: pasang 2.14.0 sekali secara manual.

- **`cakra_updater.py`** (baru): entri update bertanda tangan dari panel (`update_payload`, `kind:
  agent_update`, terikat tenant + PC + `seq`, kunci yang sama dengan kebijakan dan harus sudah dipercaya,
  tidak ada TOFU), jendela pemeliharaan + jeda acak, unduhan dari panel sendiri (TLS/pin shipper, Range,
  batas kecepatan, cek disk), SHA-256 + ukuran, folder `update/` milik root/SYSTEM, bongkar aman, cadangan,
  installer mode upgrade, cek sehat 10 menit, pemulihan otomatis, laporan `X-Cakra-Update`. Tidak pernah
  turun versi kecuali `action: rollback` dari panel.
- **Installer**: `install-linux.sh --upgrade`, `install-macos.sh --upgrade`, `Install-PythonAgent.ps1
  -Upgrade` (blok terpisah "CAKRA-90: MODE UPGRADE"): hanya mengganti program; config, token, state tetap;
  tidak pernah mencopot agen. Tugas update baru: `cakra-dlp-update.service` (Linux), LaunchDaemon
  `com.cakra.dlp.update` (macOS), task `CakraDlpUpdate` (Windows, SYSTEM, hanya admin). Uninstall
  menghapusnya juga.
- `install-linux.sh` kini ikut menyalin `malware/yara_default.yar` (sebelumnya tidak tersalin di Linux,
  aturan YARA bawaan tidak termuat).
- `dlp_agent.py`: updater hanya di daemon dengan hak root/admin; `update/health.json` setelah tarik
  config sukses. `cakra_integrity.TRACKED_FILES` + bundel: `cakra_updater.py`.
- **Panel**: Pengaturan > **Update agen** (superadmin + admin, audit `DLP_AGENT_UPDATE_*`): paket di
  `static/downloads` per OS, PC per versi/OS, tertinggal, perlu pasang manual, sedang update, gagal /
  dikembalikan; rollout (pilot -> departemen -> semua, jeda/lanjut/hentikan, rollback); jendela
  pemeliharaan per tenant. `GET /api/dlp/agent/update/package/<nama>` (token PC, Range). Update yang gagal
  / dikembalikan menjadi event kesehatan agen + alert. Panduan: "Update agen otomatis".

Uji Windows (belum dilakukan, butuh PC Windows dengan agen 2.14.0 build cabang ini):
1. Pasang 2.14.0 (Python di `C:\Program Files`, `-PolicyKeyPin` diisi). `Get-ScheduledTask CakraDlpUpdate`
   ada, principal SYSTEM; sebagai pengguna biasa `schtasks /Run /TN CakraDlpUpdate` ditolak.
2. Bangun paket 2.14.1 (naikkan versi di cabang uji), taruh di `static/downloads` panel uji.
3. Panel: jendela "Segera", rollout 2.14.1 pilot = nama PC ini. Dalam ~5 menit: tabel Status PC
   *mengunduh* -> *memasang* -> *berhasil*; `dlp_config.json` `agent_version` 2.14.1, token sama,
   `C:\Program Files\CakraDlpAgent\update\previous` berisi versi lama; service/task jalan lagi.
4. Rollback otomatis: paket 2.14.2 dengan `dlp_agent.py` yang langsung keluar. Setelah 10 menit PC kembali
   ke 2.14.1, alert "Update agen gagal, dikembalikan ke versi lama" di DLP; 2.14.2 tidak dicoba lagi.
5. `Install-PythonAgent.ps1 -Upgrade -Uninstall` ditolak; `-Uninstall` tanpa kode tetap ditolak.

Uji Mac (belum dilakukan): sama dengan langkah 2-4 memakai `cakra-dlp-macos-X.tar.gz`;
`sudo launchctl print system/com.cakra.dlp.update` ada, log `/Library/Logs/CakraDlp/update.log`; Full Disk
Access tetap berlaku setelah update (venv tidak diganti).

### CAKRA-91: pemasangan massal dengan kode pendaftaran

- Panel: Pengaturan > Koneksi > Kode pendaftaran (nama, jumlah PC, berlaku 1-90 hari, departemen dan
  gelombang opsional, token Remote Assist ikut atau tidak). Kode tampil sekali, disimpan sebagai hash,
  bisa dicabut, tercatat di audit. `POST /api/dlp/agent/enroll` dibatasi per IP dan per kode.
- Installer Windows/Linux/macOS dan `.pkg` menerima `-EnrollCode` / `--enroll-code` /
  `CAKRA_ENROLL_CODE` sebagai ganti token; pendaftaran lewat `panel_check.py --enroll` sebelum PC
  diubah. Token tidak pernah tampil di layar atau log.
- Kunci instalasi per PC: pasang ulang di PC yang sama tidak memakai kuota lagi. Uninstall resmi
  menghapus kunci ini, jadi pasang ulang sesudahnya butuh **Izinkan daftar ulang** dari admin.
- Mac tidak menerima token Remote Assist dari kode (Mac belum punya Remote Assist).
- Skrip GPO, Intune/SCCM, Ansible dan Jamf di `deploy/mass-install/`; bab Panduan "Pasang di banyak PC".

### CAKRA-92: installer Windows lebih mudah didiagnosis

Uji lapangan 2.13.0 (Python 3.14): Python admin tidak bisa membuka `dlp_service_windows.py`
(Errno 13) bahkan setelah 25 percobaan, jadi service gagal dan task admin (agen DLP, aktivitas PC)
mati sebelum file terbaca. Pip menampilkan ERROR merah untuk yara-python, dan perintah cek task yang
disarankan installer menyebut `CakraDlpOutlookGuard` yang tidak dipasang.

- Seluruh output installer otomatis disimpan di `%ProgramData%\CakraDlp\logs\install-*.log`
  (hanya admin/SYSTEM, 10 log terakhir). Baris "Host Application" dan nilai token/kode disamarkan.
- yara-python dipasang tanpa output; gagal = satu baris kuning ("belum tersedia untuk Python 3.14").
- Diagnosis Errno 13 menambah: apakah PowerShell admin sendiri bisa membaca file (masalah khusus
  Python atau file/antivirus), pemilik file, tanda Zone.Identifier, path dan versi Python (peringatan
  untuk Python WindowsApps), antivirus terdaftar, Controlled Folder Access dan deteksi Defender.
- Verifikasi menunggu 90 detik. Bila task belum berjalan, installer menunggu file terbaca Python (maks
  ~3 menit), menjalankan ulang task yang mati, lalu memeriksa lagi.
- Perintah cek task memakai pola `CakraDlp*`.

## 2.13.0 — 2026-12-19

Paket `cakra-dlp-python-2.13.0.zip` (Windows), `cakra-dlp-linux-2.13.0.tar.gz` (Ubuntu),
`cakra-dlp-macos-2.13.0.tar.gz` dan `cakra-dlp-macos-2.13.0.dmg` (Mac, belum ditandatangani Apple).

### CAKRA-87: agen Linux fase 2

CAKRA-87: agen Linux fase 2, sesi desktop Ubuntu 22.04 / 24.04 (GNOME, X11 dan Wayland). Versi belum
dinaikkan; zip/tarball dibangun ulang saat rilis.

- **`linux_desktop.py`** (baru): jenis sesi (x11/wayland, juga dari `loginctl` bila unit `--user` tidak
  mewarisi `XDG_SESSION_TYPE`), kemampuan sesi (header `X-Cakra-Desktop`), clipboard, jendela aktif,
  overlay watermark X11, config per pengguna (`--prepare-config`), dan `--status` untuk uji di PC.
- **Clipboard** (`endpoint_vectors.ClipboardScanner`, cabang Linux terpisah): python-xlib di X11 dan di
  XWayland (GNOME Wayland menjembatani clipboard ke XWayland). Perubahan dari event XFixes (bukan baca
  isi tiap 2 detik), isi lewat ConvertSelection (UTF8_STRING/STRING/HTML, INCR sampai 4 MB), file dari
  `text/uri-list` / `x-special/gnome-copied-files`. Blokir = agent menjadi pemilik CLIPBOARD dan menolak
  setiap tempel, lalu popup `notify-send` dan event `clipboard` yang sama dengan Windows. Cadangan:
  `wl-paste --watch` (Wayland dengan data-control: KDE, sway), `xclip`, `xsel`.
- **Aplikasi chat** (`chat_guard`): jendela aktif dari `_NET_ACTIVE_WINDOW` + `_NET_WM_PID` + `WM_CLASS`;
  nama Linux (`zoom`, `whatsapp-for-linux`/`wasistlos`, `zapzap`, `telegram-desktop`, ...) dipetakan ke
  nama aplikasi yang sama dengan Windows, jadi daftar panel (`Zoom.exe`, `Telegram.exe`) berlaku juga.
  Folder kiriman Linux (`~/Downloads/Telegram Desktop`, `~/Documents/Zoom`, `~/.zoom/data/*/*/FileTransfer`,
  `~/Downloads/WhatsApp`); hanya proses milik pengguna ini; folder internal (`~/.config`, `~/.cache`,
  `~/.var/app`, `~/snap`) dilewati. Wayland: jendela aktif hanya untuk aplikasi XWayland (sebagian).
- **Watermark** (`linux_desktop.XOverlay`, dipanggil `cakra_watermark.py` di Linux): satu jendela
  override-redirect per monitor (RandR), tembus klik (input shape kosong), visual ARGB bila ada compositor
  (GNOME selalu), bounding shape dari teks bila tidak ada. Isian, kepekatan, ukuran, sudut dan kerapatan
  sama dengan Windows (`layout()` yang sama); jendela yang ditutup/disembunyikan dibuat ulang dalam 2
  detik. Wayland: status `unsupported` ke panel ("tidak didukung"), tidak pura-pura `on`;
  `linux_watermark_xwayland: true` di config lokal mencoba lewat XWayland (eksperimen, belum diuji di
  GNOME). Service root memeriksa proses overlay di Linux juga (`OverlayGuard`, CAKRA-85 N25).
- **Remote Assist** (`remote_agent.py`): X11 sama dengan Windows (mss, dialog/bar Tk, mode tanya
  dulu/langsung, daftar program, akhiri sesi). Header `X-Cakra-Remote-Screen: ok|unavailable:<alasan>`
  (wayland, no-display, no-tk); bila tidak tersedia setiap permintaan ditolak sebelum dialog apa pun.
  Wayland lewat portal ScreenCast tidak dibuat (pengguna harus memilih layar di dialog GNOME setiap sesi,
  butuh PipeWire/GStreamer). Versi tetap dilaporkan `CakraDlpRemote/<versi>` (>= 2.3.0).
- **Popup**: `user_notice` memakai `notify-send` di sesi pengguna Linux.
- **Installer** `install-linux.sh`: unit `systemd --user` global (`/etc/systemd/user`,
  `WantedBy=graphical-session.target`, `ConditionUser=!@system`) `cakra-dlp-clipboard`,
  `cakra-dlp-watermark`, `cakra-dlp-remote` (hanya dengan `--remote-token`/`CAKRA_REMOTE_TOKEN`), plus
  entri XDG autostart sebagai cadangan. Config bersama `/etc/cakra-dlp/user-config.json` (0644, berisi
  token PC seperti `config-user.json` Windows); `dlp_config.json` tetap 0600. Paket apt opsional
  (`python3-tk libnotify-bin xclip wl-clipboard`) hanya disebut, dipasang hanya dengan
  `--install-optional`. `--no-session` = hanya service root. Uninstall mematikan dan menghapus unit sesi.
  Sandbox service root (CAKRA-85) tidak berubah.
- `requirements.txt`: `python-xlib` (Linux saja, murni Python).
- **Panel**: kolom `dlp_agent_status.agent_desktop` (migrasi otomatis); catatan sesi di bawah OS di
  Dashboard, Pengaturan > Kebijakan dan Kontrol USB ("Sesi Wayland · tidak didukung: watermark, Remote
  Assist · sebagian: aplikasi chat"). Watermark: status `unsupported` = "tidak didukung". Remote Assist:
  PC Linux tanpa layar ditandai dan tombol Minta Sesi mati. Panduan bagian PC Ubuntu / Linux diperbarui.

Uji di PC Ubuntu desktop nyata (belum dilakukan; server uji tidak punya desktop):

1. Pasang paket: `sudo apt install python3 python3-venv clamav clamav-daemon python3-tk libnotify-bin xclip`.
2. Pasang agen dari tarball build cabang ini dengan `CAKRA_REMOTE_TOKEN=...` (token dari halaman Remote
   Assist) dan `--enable-prevent`. Logout lalu login dengan sesi **Ubuntu on Xorg**.
3. `systemctl --user status cakra-dlp-clipboard cakra-dlp-watermark cakra-dlp-remote` = active.
   `/opt/cakra-dlp/venv/bin/python /opt/cakra-dlp/linux_desktop.py --status` menulis `session x11`,
   `clipboard x11`, `remote_screen ok`.
4. Panel: di daftar PC tampil "Sesi X11". Salin teks berisi NIK dari gedit/LibreOffice -> event clipboard di
   DLP Events dalam beberapa detik. Dengan Blokir aktif dan clipboard di daftar Blokir: tempel menghasilkan
   kosong dan muncul popup.
5. Salin file dokumen sensitif di Files (Nautilus) -> event clipboard file.
6. Zoom / Telegram Desktop / whatsapp-for-linux terbuka dan di depan, clipboard berisi NIK -> event
   `chatapp` dengan tujuan aplikasi itu (Telegram: tambahkan `Telegram.exe` di daftar program panel).
   Lampirkan dokumen sensitif di aplikasi -> event `open`. Terima file sensitif di Telegram
   (`~/Downloads/Telegram Desktop`) -> event `cache`, dengan Blokir dikarantina ke
   `~/.local/state/cakra-dlp/quarantine`.
7. Nyalakan watermark di panel -> dalam ~2 menit tampil miring di semua monitor, klik dan ketik tetap jalan,
   tabel watermark "tampil N layar". Cabut/pasang monitor -> menyesuaikan. `pkill -f cakra_watermark.py`
   berulang > 3 menit (atau `systemctl --user stop cakra-dlp-watermark`) -> event "Watermark layar tidak
   berjalan".
8. Remote Assist: Minta Sesi (tanya dulu) -> dialog, Setujui -> bar merah, snapshot dan tampilan langsung
   jalan, daftar program jalan, Akhiri sesi menutup akses. Mode langsung: bar merah tampil dulu baru
   sesi aktif.
9. Logout, login dengan sesi Ubuntu biasa (Wayland): daftar PC menulis "Sesi Wayland · tidak didukung:
   watermark, Remote Assist", tabel watermark "tidak didukung", halaman Remote Assist menandai PC dan
   tombol Minta Sesi mati. Clipboard tetap tertangkap (salin dari aplikasi Wayland seperti gedit) dan
   Blokir tetap mengosongkan tempel.
10. Tanpa `python3-tk`: installer menyebut paketnya; panel Remote Assist menulis "python3-tk belum terpasang".
11. Uninstall dengan kode panel -> `systemctl --user status cakra-dlp-clipboard` tidak ada lagi.

### CAKRA-86: agen di macOS 13+ (Intel dan Apple Silicon)

Agen Windows dan Linux tidak berubah perilakunya
(selain ClamAV milik pengguna yang kini dijalankan sebagai pemiliknya, lihat di bawah).

- `cakra_platform.py` bagian macOS (fungsi `mac_*`, terpisah dari Linux): volume USB dari
  `diskutil list -plist external` + `diskutil info -plist`, hanya volume di `/Volumes/` pada disk fisik
  eksternal. Disk boot selalu dikecualikan, termasuk Mac yang boot dari SSD USB (iMac uji: disk2 USB ->
  kontainer APFS disk3); disk image dan disk internal juga. Remount read-only (`mount -u -r`, cadangan
  `diskutil unmount` + `diskutil mount readOnly`, tanpa force), pengguna di layar (pemilik `/dev/console`),
  pemilik file (uid >= 501), pesan `osascript` lewat `launchctl asuser` (teks lewat argv). `X-Cakra-OS`:
  `macOS 15.4.1 (Intel)` / `macOS 14.5 (Apple Silicon)`.
- `usb_policy.MacBackend` (dipilih otomatis di macOS): blokir panel = volume USB read-only + pengawas
  `/Volumes` tiap 2 detik untuk USB baru; cabut hanya volume yang dibuat read-only oleh agen
  (`state/usb_macos.json`). Blokir sebelum tulis butuh MDM / entitlement Endpoint Security (tidak ada).
- Deteksi USB macOS di `endpoint_vectors`, `endpoint_visibility` (juga event "USB dicolok saat diblokir"),
  `data_flow`. `dlp_agent`: pengguna aktif dan pemilik file saat root, `--enforce-usb-block` macOS,
  doctor dengan cek macOS (USB, disk boot, ClamAV, Full Disk Access).
- Malware: ClamAV (Homebrew) menggantikan Defender di macOS; dicari juga di `/opt/homebrew/bin` dan
  `/usr/local/bin` (PATH LaunchDaemon minimal); socket clamd di `/tmp` tidak dipakai. Semua OS: agen root
  menjalankan program ClamAV yang bukan milik root sebagai pemiliknya (`sudo -n -u #uid`), bukan root.
  Popup malware di macOS = dialog `osascript` yang tertutup sendiri. Folder Unduhan dari `/Users/*`.
- `install-macos.sh` (bash 3.2): cek panel dulu, Python milik root saja (python.org / Command Line
  Tools; Homebrew ditolak, diperiksa tanpa menjalankannya), venv (symlink; build framework menolak `--copies`) di
  `/Library/Application Support/CakraDlp`, config `/etc/cakra-dlp` 0600, state `/var/db/cakra-dlp`,
  LaunchDaemon `com.cakra.dlp.agent` (plistlib + `plutil -lint`, KeepAlive), log + newsyslog, petunjuk
  Full Disk Access, uninstall dengan kode panel (mengembalikan USB read-only). `--prefix` / `--dry-run`.
- `macos/postinstall`, `macos/build-pkg.sh`, `macos/BACA-DULU.txt`: .pkg (payload + postinstall yang
  membaca `cakra-dlp.conf` atau bertanya lewat dialog) di dalam .dmg, TIDAK ditandatangani.
  `deploy/build-python-agent-bundle.py` membuat `cakra-dlp-macos-<versi>.tar.gz` (reproducible); di Mac
  juga .pkg/.dmg (`--no-pkg` untuk mematikan).
- Panel: tidak ada perubahan kode (OS sudah tampil dari `X-Cakra-OS`). Panduan: bagian *Mac*.
- Tes: `agent/python/tests/test_cakra86_macos.py` (plist asli iMac di `tests/macos_fixtures/`),
  `server/core/tests/test_cakra86_macos_agent.py`.

Uji yang butuh root di Mac (belum dilakukan): lihat komentar CAKRA-86 di OTM (langkah untuk iMac).

## 2.12.0 — 2026-12-19

Paket `cakra-dlp-python-2.12.0.zip` dan `cakra-dlp-linux-2.12.0.tar.gz`. Berisi malware fase 2 (CAKRA-83)
dan perbaikan keamanan dari review CAKRA-82:

- CAKRA-85: karantina, enkripsi, dan pemulihan file lewat `safe_fs.py` (tidak mengikuti symlink, junction,
  atau FIFO; Linux: dir-fd + `O_NOFOLLOW`, Windows: reparse point dicek lewat handle). Daftar isi arsip
  dibatasi. Batas pemindaian, pemindai macet, dan watermark yang hilang dilaporkan ke panel
  (`agent_health.py`). Cache ClamAV/Defender tidak lagi menjawab bersih untuk file yang belum dipindai.
  Linux: event ke sesi pemilik file, unit systemd dengan sandbox, installer diperketat.
- CAKRA-84: laporan uninstall offline membawa bukti kode (`uninstall_guard.py`); kode offline punya masa
  berlaku.

CAKRA-83: deteksi malware fase 2 (desain malware-detection.txt, Rangga).

- `malware/yara_detector.py` + `malware/yara_default.yar`: aturan YARA bawaan dan dari panel (yara-python
  opsional; tanpa itu aturan YARA mati dan dilaporkan di doctor dan header `X-Cakra-Malware-Yara`).
- `malware/macro_detector.py`: makro VBA di file Office (OLE dan OOXML `vbaProject.bin`), murni Python.
- `malware/amsi.py`: AMSI Windows via ctypes untuk file skrip.
- `malware/folders.py` + `scanner.py`: file baru di folder Unduhan semua pengguna dan folder dari panel,
  dibatasi laju/ukuran/waktu; Mark-of-the-Web menandai file dari internet (origin `download`).
- Event malware: `fired` (detektor yang menandai) dan `source_url`. Alert DLP menampilkan "terdeteksi oleh".
- Daftar malware bertanda tangan: kunci `yara`, `settings.downloads/macro/amsi/folders`; delta
  (`X-Cakra-Malware-Delta` / `malware_unchanged`) supaya aturan besar tidak dikirim ulang tiap menit.
- Installer Windows/Linux memasang yara-python secara opsional (`--only-binary`), tidak menggagalkan instalasi.
- Panel: Pengaturan > Malware (saklar Unduhan/makro/AMSI, folder lain, Aturan YARA: unggah, periksa, aktif/mati,
  lihat, hapus), kolom YARA/AMSI per PC. Server memeriksa aturan dengan yara-python bila ada, selain itu
  pemeriksa sintaks.

## 2.11.0 — 2026-12-19

CAKRA-65: agen di Ubuntu/Linux (fase 1). Paket Windows `cakra-dlp-python-2.11.0.zip` dan paket Linux
`cakra-dlp-linux-2.11.0.tar.gz`. Agen Windows tidak berubah perilakunya selain header `X-Cakra-OS`.

- **Lapisan platform** `cakra_platform.py`: nama OS (header `X-Cakra-OS`, dikirim semua agen),
  disk USB dari `/sys/block`, mount USB dari `/proc/mounts` (spasi `\040` dibaca benar), pengguna
  aktif saat daemon berjalan sebagai root, aturan udev read-only, `notify-send`. Jalur Windows
  tidak berubah.
- `usb_policy.LinuxBackend`: blokir USB panel di Linux (udev + `blockdev --setro` + remount ro),
  dipilih otomatis di Linux; kunci perangkat = nama disk (`sdb`).
- Deteksi USB Linux di `endpoint_vectors`, `endpoint_visibility`, `data_flow`, `usb_block_events`
  (tidak ada lagi asumsi huruf drive).
- `malware/clamav.py`: ClamAV menggantikan Defender di Linux (`clamdscan --fdpass`, atau `clamscan`);
  bobot agregator sama dengan Defender.
- `dlp_agent.py`: `--enforce-usb-block` Linux memakai backend baru (aturan demo lama yang menulis
  `authorized` dibuang), doctor punya cek Linux (root, USB, blockdev, udev, ClamAV).
- `install-linux.sh`: venv di `/opt/cakra-dlp`, config `/etc/cakra-dlp` (0600), service systemd,
  cek panel dulu, uninstall dengan kode panel. `deploy/build-python-agent-bundle.py` juga membuat
  `cakra-dlp-linux-<versi>.tar.gz` (reproducible) dan menerima `--out`.
- Panel: kolom `agent_os` di `dlp_agent_status` (migrasi otomatis), tampil di Dashboard (Kebijakan
  agent PC), Pengaturan > Kebijakan dan Pengaturan > Kontrol USB. Panduan: bagian *PC Ubuntu / Linux*.
- Tes: `tests/test_cakra65_linux.py` (sysfs palsu, runner palsu), `server/core/tests/test_cakra65_linux_agent.py`.

Uji di PC Ubuntu 22.04/24.04 nyata (belum dilakukan, butuh PC dan USB):

1. Buat token PC di panel, unduh tarball, `sudo apt install python3-venv clamav clamav-daemon`.
2. `sudo CAKRA_DLP_TOKEN=... ./install-linux.sh --panel-url https://... --policy-key-pin ...`
   -> "Agent berjalan dan terhubung ke panel"; panel menampilkan PC dengan "Ubuntu 24.04 LTS".
3. Taruh file berisi NIK berlabel di `~/Documents` -> event DLP dalam 1-2 menit.
4. Colok USB, salin file NIK ke USB -> event `removable`.
5. Pengaturan > Kontrol USB: blokir aktif -> dalam 10-20 detik `touch /media/<user>/<USB>/x`
   gagal "Read-only file system"; cabut-colok USB -> tetap read-only; event "USB dicolok saat
   diblokir"; status PC "diblokir". Matikan blokir -> USB bisa ditulis lagi.
6. Salin file EICAR ke USB, colok -> file dikarantina, alert Malware di panel, notifikasi di layar.
7. `sudo ./install-linux.sh --uninstall` dengan kode salah -> ditolak + alert DLP-TAMPER-001;
   dengan kode dari panel -> terhapus, USB bisa ditulis.

## 2.10.0 — 2026-12-19

Rilis gabungan CAKRA-66 (uninstall hanya dengan kode dari panel), CAKRA-67 (aplikasi chat
desktop) dan CAKRA-68 (watermark layar). Panel: CAKRA-34 (nilai risiko dari agen, dokumen
API ingest) dan CAKRA-72 (bukti insiden berupa file).

### CAKRA-66: uninstall hanya dengan kode dari panel

- Admin membuat **Kode uninstall** untuk satu PC di Pengaturan > Koneksi (baris token PC): tampil sekali,
  24 jam, sekali pakai, tercatat di audit. Kode baru membatalkan kode lama PC itu.
- `Install-PythonAgent.ps1 -Uninstall` butuh `-UninstallCode` (atau env `CAKRA_UNINSTALL_CODE`) dan hak
  Administrator; kode diperiksa sebelum task, service atau folder disentuh. `Deploy-PythonVisibility.ps1
  -Uninstall` dan `dlp_service_windows.py remove` ikut diperiksa.
- Modul baru `uninstall_guard.py`: cek online ke panel (`POST /api/dlp/agent/uninstall`), atau offline
  dengan daftar hash kode bertanda tangan dari config agen (`uninstall_*`, disimpan daemon di
  `state\uninstall_codes.json`). Tidak ada kode atau rahasia tenant di PC.
- Percobaan dengan kode salah: tidak ada yang dihapus, dicatat di `state\logs\uninstall.log`, dan
  menjadi alert **DLP-TAMPER-001** di panel (offline: dikirim saat PC online lagi).
- Task `CakraDlp*` dikunci: hanya SYSTEM dan Administrators yang bisa mengubah atau menghapusnya.
- Batas: administrator lokal tetap bisa menghapus agen secara manual (tidak ada driver kernel).

### CAKRA-68 (watermark layar)

Nama pengguna dan PC tampil samar di layar supaya foto layar bisa dilacak. Bawaan mati.

- **Panel**: Pengaturan > Kebijakan > kartu *Watermark layar*: aktif, berlaku untuk (semua PC,
  departemen tertentu, PC tertentu), teks dengan isian `{nama}` `{user}` `{pc}` `{domain}` `{tanggal}`
  `{jam}` `{unit}`, kepekatan, ukuran huruf, sudut, kerapatan, pratinjau, dan tabel laporan per PC.
  Disimpan sebagai kunci `watermark` kebijakan agent (versi baru, audit `DLP_AGENT_POLICY_CHANGED`);
  simpan kebijakan tanpa kunci itu (halaman/API lama) mempertahankan watermark yang tersimpan. API:
  `GET/PUT /api/dlp/agent/watermark` (admin). Departemen diterjemahkan server ke daftar PC bertanda
  tangan; PC pindah departemen -> versi baru otomatis.
- **Agent**: `cakra_watermark.py` + task **CakraDlpWatermark** (sesi pengguna, pythonw, diulang tiap
  menit). Jendela layered tembus klik per monitor, selalu di atas, DPI aware, teks miring berulang,
  jam per menit, dibuat ulang bila ditutup / monitor berubah. Status `X-Cakra-Watermark` di config
  pull. Agent lama mengabaikan kunci `watermark`; isi yang salah membuat kebijakan ditolak di agent baru.
- Remote Assist: watermark ikut terlihat di tampilan operator dan rekaman; input operator tidak
  terhalang.
- File baru: `cakra_watermark.py` (daftar integritas dan bundel), `Test-DlpWatermark.ps1`.
  `agent_policy.PolicyStore` menerima `reg_value` (tanda versi HKLM sendiri untuk store sesi pengguna).
- Tes: `tests/test_cakra68_watermark.py` (agent), `server/core/tests/test_cakra68_watermark.py`.

### CAKRA-67 (aplikasi chat desktop: WhatsApp Desktop dan Zoom)

Versi realistis (keputusan Admiral 19 Des): blokir per pesan di dalam aplikasi tidak termasuk.

- **Tujuan baru `chatapp`.** Pengaturan > Kebijakan > Tindakan per tujuan: *Aplikasi chat (WhatsApp,
  Zoom)* dengan Blokir / Laporkan (bawaan) / Hanya catat di PC / Tidak dipantau, dan daftar nama
  program yang bisa diubah (Telegram, Teams nanti). Kunci kebijakan bertanda tangan `chat_apps`
  (`action`, `processes`), terpisah dari `prevent_destinations`/`report_destinations` supaya agent
  2.9.0 ke bawah (yang menolak tujuan tak dikenal di daftar itu) tetap menerima kebijakan dan
  mengabaikannya.
- **Clipboard sebelum ditempel.** Modul baru `chat_guard.py`: task `CakraDlpAgentClipboardWatch`
  memeriksa jendela aktif tiap 0,25 detik di antara scan clipboard 2 detik. Jendela WhatsApp
  (`WhatsApp.exe`, `WhatsApp.Root.exe`; jendela `ApplicationFrameHost` diikuti ke proses anaknya) atau
  Zoom aktif dengan clipboard berisi teks atau file sensitif: diperiksa sekali per isi clipboard. Blokir
  mengosongkan clipboard + popup "Tempel ke WhatsApp Desktop diblokir", event `action=block`,
  `dest_type=chatapp`, `destination` = nama aplikasi.
- **File.** File dokumen yang dibuka proses aplikasi chat (psutil `open_files`) dan file baru di folder
  kiriman (`...\Packages\*WhatsAppDesktop*\LocalState\shared\transfers`, `Downloads\WhatsApp`,
  `Documents\Zoom`, `%APPDATA%\Zoom\data\*\*\FileTransfer`) dilaporkan bila sensitif. Blokir: salinan
  di folder kiriman dikarantina + popup. File asli pengguna yang dibuka aplikasi tidak pernah diubah;
  dilaporkan (`report`) dengan popup peringatan, karena unggahannya tidak bisa ditarik.
- **Tidak mungkin dari mode pengguna, didokumentasikan:** blokir drag-drop ke jendela chat (butuh DLL di
  proses aplikasi atau driver filter) dan blokir per pesan.
- Panel: `chatapp` dikenal di ingest, Event DLP (filter tujuan, label "Aplikasi chat"), angka per jalur di
  halaman DLP, Laporan, Dashboard; arah `out`, eksternal, risiko tujuan +20. Agent: kanal skor `chat_app`
  (J=70).
- `dlp_config.json`: `chat_apps` (bawaan report), `chat_files_interval` (10 dtk),
  `endpoint_control.block_chatapp_for_labels`, opsional `chat_app_folders`.
- Tes: `agent/python/tests/test_cakra67_chat_apps.py`, `server/core/tests/test_cakra67_chat_apps.py`.
- `chat_guard.py` masuk daftar bundel dan integritas. Versi agent dan zip bundle belum dinaikkan.

## 2.9.0 — 2026-12-19

Rilis gabungan CAKRA-78 (event blokir USB), CAKRA-79 (deteksi malware fase 1) dan CAKRA-81
(enkripsi, cegah salin dan cetak). Panel: CAKRA-80 (tampilan lebih ringkas).

### CAKRA-81

Enkripsi file, cegah salin (clipboard) dan cegah cetak dari kebijakan panel. Semuanya opt-in:
mode DLP tetap `detect` dan kotak **Blokir aktif** tidak berubah artinya.

- **Enkripsi sebagai tindakan kebijakan.** Pengaturan > Kebijakan > Tindakan per tujuan punya pilihan
  *Enkripsi (mode prevent)* untuk USB, cloud, folder jaringan, dan folder di PC, plus daftar label yang
  dienkripsi (`encrypt_destinations`, `encrypt_labels`). Agent mengganti file sensitif dengan
  `<nama>.cakra` di folder yang sama lalu menghapus salinan jelasnya (diganti nama dulu, ditimpa nol,
  dihapus). Bila salinan jelas tidak bisa dihapus (file dipakai), kontainer dibatalkan: tidak pernah ada
  dua salinan, dan file dikarantina seperti sebelumnya. Event `action=encrypt` (`encrypted_as`,
  `encrypt_kid`) tampil di Event DLP, dihitung di angka Diblokir Dashboard (dengan keterangan "N
  dienkripsi"), dan tidak memuat kunci apa pun. Mode audit, mode detect, PC tanpa `-EnablePrevent`:
  hanya melapor.
- **Kunci per tenant.** Panel membuat pasangan kunci RSA-3072 per tenant saat tujuan Enkripsi pertama
  disimpan. Agent hanya menerima kunci publik (di dalam kebijakan bertanda tangan, divalidasi: >= 3072
  bit, `kid` cocok, tenant sama) dan jadi hanya bisa mengenkripsi. Tiap file punya kunci data AES-256-GCM
  sendiri yang dibungkus RSA-OAEP-SHA256 di header; header ikut diautentikasi (AAD). Kunci privat
  tersegel di server (`secure_store`) dan tidak pernah keluar. Admin membuka file lewat Pengaturan >
  Kebijakan > *File terenkripsi*, atau di server `python -m server.core.dlp_encrypt decrypt --tenant T
  IN.cakra OUT`. Setiap pembukaan (berhasil atau ditolak) tercatat di audit
  (`DLP_FILE_DECRYPTED` / `DLP_FILE_DECRYPT_FAILED`). Kunci lokal lama `encrypted/dlp_secret.key` tidak
  dipakai dan tidak berubah.
- **Cegah salin (clipboard).** Clipboard hanya dikosongkan bila `clipboard` ada di daftar Blokir panel
  (sebelumnya label Rahasia diblokir tanpa melihat daftar panel). Popup Indonesia "Salinan diblokir",
  event `block`. Perbaikan: `OpenClipboard` dicoba ulang sampai 10x (gagal selama aplikasi lain memegang
  clipboard); salinan data yang sama yang disalin lagi tetap dikosongkan (dulu dedup melewatinya);
  task baru **CakraDlpAgentClipboardWatch** memeriksa clipboard tiap 2 detik di sesi pengguna dan hanya
  saat isinya berubah (nomor urut clipboard), menarik kebijakan panel sendiri. Dulu task 5 menit tidak
  pernah tahu mode prevent dari panel dan tidak menangkap salinan.
- **Cegah cetak.** Daemon menahan (pause) job print baru, memeriksa isi spool setelah selesai di-spool
  (maks 15 dtk), lalu membatalkan job sensitif (popup "Cetak dibatalkan", event `block`) atau
  melanjutkannya. Hanya aktif bila mode prevent, `-EnablePrevent`, bukan mode audit, dan `print` ada di
  daftar Blokir. Perbaikan: aksi lama memakai `win32print.JOB_CONTROL_SUSPEND` yang tidak ada, jadi tidak
  pernah berjalan; kini `SetJob` dengan konstanta Windows yang benar (DELETE, lalu CANCEL), mencoba hak
  admin printer dulu. File spool dicari dengan nama 5 digit (`00012.SPL`) dan fallback ke satu-satunya
  `.SPL` baru; spool XPS (zip) dibaca dari `UnicodeString`. Batas jujur: ini tetap sesudah job masuk
  spool, bukan filter driver.
- **Popup** (`user_notice.py`): `WTSSendMessage` ke sesi pengguna, jalan dari service SYSTEM maupun task
  sesi pengguna, tidak menunggu OK. Tidak memuat data sensitif (angka panjang di nama dokumen
  disamarkan). Popup yang sama tidak diulang dalam 10 detik.
- File baru: `cakra_encrypt.py`, `user_notice.py` (masuk daftar integritas dan bundel). Skrip uji Windows:
  `Test-DlpEncryptCopyPrint.ps1`.
- Tes: `tests/test_cakra81_encrypt_prevent.py` (agent), `server/core/tests/test_cakra81_encrypt.py`.

### CAKRA-79 (deteksi malware fase 1)

Demo yang diminta tim: flashdisk berisi file uji EICAR dicolok ke PC ber-agent, agent mendeteksinya,
file dikarantina, alert muncul di panel (daftar alert DLP dan Dashboard). Desain: `malware-detection.txt`
(Rangga). Versi agent dan zip bundle dinaikkan oleh manager saat merge.

- Paket baru `agent/python/malware/`: kontrak detektor (`Candidate`, `Detector`, `DetectorResult`,
  `run_detector` dengan timeout 3 detik, error atau timeout menjadi `unknown`, file hanya dibaca),
  `HashDetector` (daftar blokir/izin dari panel + EICAR bawaan), `DefenderDetector` (`MpCmdRun.exe -Scan
  -ScanType 3 -File ... -DisableRemediation`, batas waktu sendiri; event Defender 1116/1117 lewat
  `wevtutil`; Defender mati/tidak ada = `unknown` dengan alasan), `ScriptDetector` (ps1/js/vbs/hta/lnk/
  bat/cmd, base64 didekode lalu dipindai ulang), `ArchiveDetector` (zip/tar/gz/ISO, dibatasi jumlah,
  ukuran, kedalaman, rasio kompresi; terenkripsi dari USB/email = suspicious), `PeStaticDetector`
  (parser PE murni Python: entropi section > 7.0, trio import injeksi, tanda tangan digital ada/tidak).
- `aggregator.py`: urutan prioritas persis bagian 5 desain (malicious >= 0.8; >= 2 suspicious dari
  detektor berbeda = malicious; fail-closed: program dari USB/email yang tetap unknown = suspicious),
  severity critical/high/medium/low/false_positive, confidence = weighted max.
- `scanner.py` (`MalwareGuard`): saat USB dicolok, seluruh volume dipindai (batas file, ukuran,
  kedalaman, waktu; junction/symlink dilewati) lalu file baru di USB dan file berisiko di folder
  pantauan; file yang sama dengan yang pernah ada di USB dianggap berasal dari USB. Malicious =
  karantina + event + popup Indonesia; suspicious = event + popup saja. Berjalan di thread sendiri.
- `quarantine.py`: `state/quarantine/<id>.bin` (isi di-XOR, tidak bisa dijalankan) + `<id>.json`
  (sha256, path asal, alasan); folder hanya SYSTEM dan Administrators; pulihkan dengan
  `python -m malware.quarantine --state <state> --restore <id>`. File asli dihapus hanya setelah salinan
  diverifikasi sha256; bila USB read-only (kebijakan USB) salinan tetap dibuat dan alasannya dilaporkan.
- `hashlist.py`: daftar hash + saklar `enabled`/`quarantine` dari panel, bertanda tangan RS256 dengan
  kunci yang sama dengan kebijakan agent (pin, tenant, versi naik terus, tanda versi tertinggi di
  registry/file terpisah; `kind=malware_hashes` agar kebijakan agent tidak bisa dipakai ulang).
- Event ke panel: event endpoint dengan objek `malware` (verdict, severity, confidence, reasons,
  detectors, sha256, nama file, asal, perangkat, status karantina). File tidak pernah diunggah.
- `dlp_agent.py`: tick daemon tiap 10 detik, header `X-Cakra-Malware-*` di config pull, opsi
  `--malware-scan <folder>`. Kunci `malware` di `dlp_config.json` (semua bisa dimatikan).
- Belum (fase 2): YARA lengkap, MacroDetector (oletools), BehaviorDetector, LineageDetector lintas host,
  AMSI (butuh DLL native), verifikasi rantai sertifikat Authenticode (WinVerifyTrust), format rar/7z/cab.

### CAKRA-78

Uji nyata 18 Des (LAPTOP-VCI872R0, agent 2.8.3): blokir USB dari panel jalan
(`usb_state=blocked`), tetapi salinan yang diblokir tidak pernah menjadi event/alert. Blokirnya
`WriteProtect` di level Windows, jadi salinan gagal sebelum agent melihat filenya.

- Baru: `usb_block_events.py` (`UsbBlockReporter`, `to_event`). Dipanggil tiap 10 detik dari
  loop daemon (`_usb_policy_tick` -> `_usb_block_tick`) selama kebijakan panel `block_write` dan
  `usb_state=blocked`.
  - USB storage dicolok -> satu event `action=block`, `destination_type=removable`,
    `policy=usb-policy:<policy_id>`, `dest_device_name`/`dest_device_serial`, reason code
    `USB_POLICY_BLOCK`. Dedup per perangkat (`dedup_seconds`, bawaan 300); USB yang sudah
    terpasang saat agent restart tidak dilaporkan ulang.
  - Tulis ke USB ditolak Windows -> event per file (`path`, `origin_app` = aplikasi, user dari
    `SubjectUserName`), reason code `USB_WRITE_DENIED`. Sumber: `wevtutil qe Security` event
    4656/4663, Task 12802 (Removable Storage), Keywords Audit Failure, `EventRecordID` > bookmark;
    `\Device\HarddiskVolumeN` dipetakan ke huruf drive lewat `QueryDosDeviceW`. Dedup per
    file+aplikasi. Hanya akses tulis (WriteData/AppendData/WriteEA/WriteAttributes/DELETE).
  - `auditpol /set /subcategory:{0CCE9245-69AE-11D9-BED3-505054503030} /failure:enable` sekali per
    start (diulang tiap jam bila gagal). Gagal (tanpa admin) = dicatat di log, hanya event USB
    dicolok. Security log tidak terbaca = jeda 10 menit. Tidak pernah menjatuhkan agent.
  - `event_id` sha256 per perangkat/record, jadi retry tidak dobel di server; `audit=false`
    karena blokir USB panel berlaku juga di mode audit (CAKRA-63).
- `usb_policy.device_decision_policy()` / `UsbPolicyManager.decision_policy_id()`: policy_id yang
  memutuskan blokir.
- Installer: langkah "Menyalakan audit Removable Storage"; `usb_block_events.py` ikut disalin dan
  dicatat di manifest integritas. Config baru `usb_block_events`.
- Server tidak berubah: event diterima `/api/dlp/ingest` apa adanya, tampil di Alur Data
  (tujuan = nama USB + SN), membuat alert DLP-ENDPOINT-001 dan masuk angka Diblokir.

## 2.8.4 — 2026-12-17

CAKRA-76, uji nyata di Windows (Python 3.14 untuk semua pengguna): installer memilih mode service,
menghentikan proses lama, lalu gagal di "Memasang Windows service" dengan
`can't open file 'C:\\Program Files\\CakraDlpAgent\\dlp_service_windows.py': [Errno 13] Permission denied`
dan `exit 1`. PC tertinggal tanpa daemon sampai task lama dijalankan manual.

- Diagnosis dari PC yang sama setelah kejadian: ACL file normal (Users RX, Administrators/SYSTEM F,
  tanpa deny), atribut Archive, `python dlp_service_windows.py --help` berhasil, tidak ada service
  lama, tidak ada deteksi Defender. Errno 13 itu **sesaat** (file baru disalin/diberi ACL dipindai
  antivirus, atau file lama delete-pending), bukan masalah hak akses permanen. Karena itu perbaikan
  utamanya **retry**: pre-check dan perintah `install` masing-masing diulang sampai 5 kali dengan jeda
  2 detik. Fallback ke scheduled task admin hanya jaring pengaman bila semua percobaan gagal.
- Service lama (`DLPAgentService` / `pythonservice.exe`) kini juga dihentikan dan dihapus di mode
  service sebelum file disalin.
- Sebelum `install`: proses service lama dihentikan (3x coba) dan Python admin harus bisa membuka
  `dlp_service_windows.py` (5x coba, jeda 2 detik). Perintah `install` sendiri juga diulang
  (5x, jeda 2 detik) bila gagal.
- Pre-check, install, atau start gagal (service tidak Running dalam 20 detik) = diagnosis: alasan,
  file atau folder, atribut, `icacls` file dan TargetDir, status service, proses lama yang masih hidup.
  Service setengah jadi dihapus (`Remove-DLPServiceSafe`, env mesin `CAKRA_DLP_*` dibersihkan),
  lalu installer lanjut dengan scheduled task admin `CakraDlpAgentSystem` (elevated, `-E -s`).
  Verifikasi akhir memeriksa proses daemon task. Ringkasan: `Mode: scheduled task (admin) - service
  gagal, lihat pesan di atas`.
- `-UseService` tetap berhenti (exit 1) dengan diagnosis yang sama.

## 2.8.3 — 2026-12-17

CAKRA-75, installer selesai tanpa galat padahal agent tidak bisa menghubungi panel
(`-PanelUrl https://...:8080`, port http biasa) dan berjalan tanpa hak admin:

- `panel_check.py` (baru): satu config pull lewat `CakraShipper`, jadi TLS, pin, proxy dan token
  sama persis dengan agent. Membedakan DNS/koneksi/timeout, port yang bukan https, sertifikat atau
  pin tidak cocok, token 401/403, galat HTTP lain, alamat yang bukan panel, dan kunci kebijakan
  yang berbeda dari `-PolicyKeyPin`. Token lewat env, tidak pernah dicetak. Cek port http
  biasa dilakukan tanpa token.
- Installer menjalankannya sebelum mengubah apa pun; gagal = exit 1, instalasi lama utuh.
  `-SkipPanelCheck` melewatinya.
- Python yang bisa diubah pengguna biasa = installer berhenti, kecuali `-AllowPerUser`. Fitur yang
  tidak jalan (blokir USB, aktivitas PC, dll.) dan cara memperbaikinya ditampilkan di awal dan akhir.
  `Setup-CakraDlp.ps1` meneruskan kedua opsi.
- Setelah memasang, installer menunggu sampai 60 detik: proses hidup dan config pull pertama
  berhasil (`state/panel_status.json`). Bila belum: lokasi log + 15 baris terakhir, exit 2.
  Service kini dicek lewat statusnya (dulu selalu "belum terlihat").
- Agent menulis hasil config pull ke `logs/dlp-startup.log` setiap kali berubah; service juga
  mencatat start dan crash di sana. Perintah baru `dlp_agent.py --check-panel`.

## 2.8.2 — 2026-12-16

CAKRA-74, installer gagal saat pasang ulang di PC yang sudah punya instalasi lama
(`Get-Content : Access to the path 'C:\Program Files\CakraDlpAgent\dlp_config.json' is denied`):

- `Install-PythonAgent.ps1` membaca template config dari folder zip (`$scriptDir`), bukan dari
  salinan lama di TargetDir. `dlp_config.json` dibuat baru: file kosong dikunci dulu
  (SYSTEM, Administrators, pengguna penginstal: baca), baru token ditulis. Gagal mengunci = berhenti.
- Folder lama: `takeown /A`, ACE eksplisit lama (deny, akun lain) dibuang, lalu dikunci seperti
  CAKRA-37 tanpa `/T` (state\ dan data\ tidak ikut melonggar). File dan subfolder yang akan
  disalin dihapus dulu (hak hapus dari folder induk, dengan `takeown` + `icacls /reset` bila
  ditolak), jadi DACL/pemilik/ACE deny file lama tidak terbawa. Folder bernama `dlp_config.json`
  juga dibersihkan.
- Salin/tulis dengan `-ErrorAction Stop`, dicoba ulang 5 kali (file dipakai / delete-pending);
  gagal terus = pesan jelas, `icacls` file itu, dan perintah perbaikan manual.
- Installer menunggu proses agent lama dan service `DLPAgentService` (pythonservice.exe) benar-benar
  berhenti sebelum menyalin.
- Setiap `icacls`/`takeown` dicek exit code-nya; galat menampilkan hak akses untuk diagnosis.
- `Deploy-PythonVisibility.ps1`: file kode dihapus lalu disalin ulang dengan retry; config yang
  tidak terbaca/tertulis menampilkan `icacls` dan saran memasang ulang dengan installer 2.8.2.

## 2.8.1 — 2026-12-16

CAKRA-71, perbaikan keamanan dari review kode merge 2.7.0/2.8.0 (docs/REVIEW-CAKRA-71.md):

- USB `policy_set`: wajib `signature_v2` yang juga menutup tenant, host, schema dan
  sidik kunci (server baru menambahkannya; v1 tetap untuk agen 2.8.0). Kebijakan
  dengan `scope.host` PC lain ditolak. Panel harus diperbarui sebelum agen 2.8.1.
- Playbook bertanda tangan hanya diterima bila kuncinya sama dengan kunci panel yang
  di-pin (sebelumnya dicek dengan kunci yang datang di respons yang sama).
- `state/policy.json` saat start diperiksa dengan pin/tanda versi yang sama seperti
  saat config pull (tidak bisa diganti file bertanda tangan sendiri atau versi lama).
- Visibility: tidak ada lagi sha256 isi clipboard di `visibility.db` maupun panel
  (data lama dihapus saat start); command line proses disamarkan (password, token,
  `/user:`, query URL); event yang belum terkirim tidak dibuang lebih dulu saat DB penuh
  (`visibility.overflow` mencatatnya); `visibility.log` diputar 5 MB x 3.
- Installer: `$systemDir` yang tidak terdefinisi (installer berhenti di tengah) diperbaiki,
  `remote_incident_db` sisa dibuang; pemilik folder agent dipindah ke Administrators;
  task visibility elevated memakai `-E -s`; log watchdog SYSTEM pindah ke `data\logs`
  (admin-only) dan watchdog menolak junction; token bisa lewat env
  `CAKRA_DLP_TOKEN` / `CAKRA_REMOTE_TOKEN` (Setup tidak lagi menaruh token di command line).
- `Deploy-PythonVisibility.ps1`: cek ACL Python/folder seperti installer, `-E -s`, baseline
  integritas hanya memperbarui file yang disalin.
- `Get-DlpEndpointState.ps1`: token disamarkan juga di pratinjau config yang rusak.
- Browser guard: izin extension hanya `nativeMessaging`; penanda "sudah dicek" tidak lagi
  di DOM; asal pemanggil diambil dari argumen browser. Outlook bridge: SID dari token
  proses, `FILE_FLAG_FIRST_PIPE_INSTANCE`, tidak mati saat semua instance sibuk;
  add-in meng-escape semua karakter kontrol.
- `fs_guard` / `dlp_discovery` melewati junction/symlink; `simhash_file` dibatasi 16 MB;
  `panel_api.py` menolak token dev dan default ke 127.0.0.1; env `CAKRA_DLP_LOG` dihapus;
  peringatan bila DPAPI gagal.

## 2.8.0 — 2026-12-15

- CAKRA-63: `usb_policy.py` menerapkan `policy_set` bertanda tangan dari panel
  (Kontrol USB / REST API): verifikasi pin + RS256 + high-water + tenant/PC, blokir
  registry WriteProtect + read-only per perangkat (`native_usb`), cabut hanya milik
  agent, lapor `X-Cakra-Usb-State`. Blokir panel berlaku di mode audit
  (`PANEL_USB_BLOCK_IN_AUDIT_MODE`). Struktur IOCTL `SET_DISK_ATTRIBUTES` diperbaiki.
- CAKRA-64: `activity_shipper.py` mengirim event visibility ke
  `/api/dlp/activity/ingest` (batch <= 500, kursor di `visibility.db`, backoff,
  batas rate server). `visibility.ship_to_server` bawaan true.

Merge modul referensi 2.5.0 (2026-12-15): dari `CakraDlpAgent-2.5.0-windows.zip`
ke paket 2.6.0 — `policy_engine.py`, `browser_guard.py` (+`extension/`),
`outlook_guard.py` (+`outlook-addin/`), `dlp_discovery.py`, `dlp_fingerprint.py`,
`panel_api.py`, `native/`, `REVISI.md`, `FLOW.md`; `endpoint_vectors.py` mendapat
clipboard context + USB ownership state; `cakra_integrity.py` mendapat hash-chain
atomik. Core 2.6.0 (pipeline CAKRA-39, remote assist 2.6.0, visibility 24x7,
installer C5) tidak digantikan oleh branch 2.5.0.

Wiring 2026-12-15: `dlp_agent.py` memuat `policy_engine` dan consult
decision sebelum fallback legacy; block dari policy engine tetap butuh
`strength=strong`. `_apply_local_prevent()` removable mencoba native per-device
(`features.native_usb=on`) lalu fallback registry global. C5 copy `native/`,
`extension/`, `outlook-addin/`, register browser native host, dan membuat task
`CakraDlpOutlookGuard`. Semua fitur tetap default off/shadow.

## 2.6.0 — 2026-12-14

Merge core 2.6.0 (CAKRA-39) ke paket visibility kustom:

- Pipeline deteksi bertahap `dlp_detect.py` (validasi, konteks, sample-data,
  dedup berbasis isi) dengan fallback `ContentInspector` untuk pola kustom.
- `agent_policy.py`, `data_flow.py`, `evidence_mask.py`, `scan_limits.py`:
  kebijakan panel bertanda tangan, flow label, masking evidence, batas scan.
- Remote assist 2.6.0: consent UI (`consent_ui.py`), TLS pin (`panel_tls.py`),
  sesi per-permintaan; gate insiden lokal 2.4.x tetap dipertahankan.
- Shipper: antrean terenkripsi Fernet, idempoten `event_id`, backoff, retry.
- Endpoint: canary, hash-chain audit, fail-closed dokumen terenkripsi,
  cloud/network prevent mengarantina file sumber.
- Installer: task visibility + watchdog, integritas manifest, daftar modul 2.6.0.
- Ekstensi pemindaian diperluas ke Office/ODF/arsip/email/kunci.
- 97 unit test lulus.

## 2.4.1 — 2026-12-13

Baseline pembanding: **2.4.0** (89 test OK, 1 skipped).

### Fixed

- **Audit DB tamper-evident**: `activity_log` dimigrasi dengan `prev_hash` dan
  `row_hash`; `write_log()` dan insert chain memakai SHA-256 hash-chain.
  `cakra_integrity.verify_activity_chain()` memverifikasi rantai; baris lama
  tanpa hash dilaporkan sebagai `legacy`, bukan false-fail.
- **Encrypted OOXML fail-closed**: sniffing membedakan `.docx/.xlsx/.pptx`
  terenkripsi (OLE2) dari legacy `.doc`; status baru `encrypted_or_error`.
  Di mode prevent, `block_encrypted_docs=true` memblokir dokumen terenkripsi
  pada kanal yang mendukung aksi lokal.
- **Loose-read canary diperketat**: dokumen dikenal yang gagal diparse tidak
  lagi dibaca mentah hanya karena canary aktif, sehingga status terenkripsi
  tetap terlihat dan bisa diblokir.
- **Canary stealth/config**: isi file decoy tidak lagi bertuliskan "canary";
  `canary.token_prefix` bisa diganti, sementara token legacy tetap dikenali.
- **Clipboard browser/Office**: clipboard scanner membaca CF_HTML dan RTF
  selain Unicode/ANSI/CF_HDROP.
- **`chain.cloud_titles` dipakai**: window/proses cloud (Gmail/Drive/dsb.)
  setelah staging menjadi indikator tujuan `upload_web` pada Exfil Storyline.

### Changed

- `agent_version`: **2.4.0 → 2.4.1**; `remote_agent.py` user-agent ikut.
- Config baru: `activity_hash_chain=true`, `block_encrypted_docs=true`,
  `canary.token_prefix` opsional.
- Suite menjadi **97 test OK** (1 skipped di Linux).

### Known limits (masih tersisa)

- Browser/HTTPS upload, Outlook/SMTP, dan web form tetap tidak dicegat;
  storyline memakai inferensi judul window/proses, bukan payload HTTPS.
- USB tetap tanpa write interception real-time; clipboard gambar/OCR belum
  diinspeksi; visibility masih lokal dan tidak dikirim ke panel.
- Validasi Windows live (DPAPI, USB, print, WTS, service/task) tetap wajib di
  endpoint Windows.

### Integrasi paket 24x7

- `VisibilityWatchdog.ps1` tetap disertakan sebagai task SYSTEM yang mengawasi
  `CakraDlpVisibility` lewat heartbeat + process check.
- `Test-DlpVisibilityFull.ps1` tetap disertakan untuk uji E2E file/process/
  activity/idle/USB/lock.
- `endpoint_visibility.py` dan `visibility_agent.py` memakai versi 24x7 yang
  lebih baru; `Deploy-PythonVisibility.ps1` mempertahankan watchdog,
  watch-path, dan refresh baseline integritas.
- USB collector mengenali volume `DRIVE_FIXED` di bus USB lewat `BusTypeUsb`;
  sebelumnya hanya `DRIVE_REMOVABLE`.
- `Test-DlpVisibilityFull.ps1` memakai baseline event ID dan meminta cabut/
  colok ulang bila flashdisk sudah terpasang; saat gagal menampilkan
  disk/volume dan event `usb.connect` terakhir.

## 2.4.0 — 2026-12-13

Baseline pembanding: **2.3.0** (76 test OK, 1 skipped).

### Fixed

- **Chain double incident**: baris `channel=chain` memakai `incident_id`
  induk dari event tujuan/sumber. Ringkasan `run_endpoint()` menghitung
  insiden unik, jadi satu exfil tidak lagi menjadi dua insiden.
- **Chain blind spot**: `ChainDetector.last_status` melaporkan
  `activity`/`visibility` (`ok`, `missing`, `error`); `run_endpoint()`
  mengembalikan `chain_status` + `telemetry_gaps` dan menulis event
  `telemetry_gap` saat `visibility.db` tidak tersedia. `--doctor` menambah
  pemeriksaan `chain_visibility`.
- **Canary registry health**: registry missing/kosong/error terlihat di
  `--doctor`; registry ditulis `0600` di POSIX.
- **Canary scalability/rotation**: `--canary-count` tidak lagi dibatasi 4;
  default maksimum 50, nama file tambahan masuk registry, entri kedaluwarsa
  diabaikan (`canary.rotate_days`, default 30), dan alert berulang dibatasi
  `canary.repeat_hours` (default 1 jam).
- **Renamed canary**: folder canary dipindai tanpa whitelist ekstensi, jadi
  file yang di-rename ke `.dat`/ekstensi asing tetap tertangkap oleh token.
- **Deploy/integrity**: `Deploy-PythonDocumentFix.ps1` dan
  `Deploy-PythonVisibility.ps1` menyalin serta menghitung baseline
  `cakra_canary.py` + `cakra_chain.py`.
- **Chain matching**: arsip dengan nama netral di folder yang sama tetap
  dikenali sebagai staging; `chain.staging_same_dir` dapat dimatikan.
- **Chain performance**: index `idx_activity_ts`, batas
  `max_activity_events`/`max_visibility_events`/`max_sensitive_events`.
- **Hash cost**: `canary.hash_scan` default `false`; hash penuh hanya untuk
  allowlist, canary hash mode, atau finding normal.

### Changed

- `agent_version`: **2.3.0 → 2.4.0**; tag tetap `ref-py`.
- `chain.include_direct` default **false**; set `true` untuk storyline upload
  langsung 2 tahap.
- Chain label memakai label sumber (`Rahasia`/`Sangat Rahasia`) dan
  `recommended_action` konsisten `report` dengan aksi yang tercatat.
- Event chain membawa `parent_incident_id`; `--doctor` menambah baris
  `canary` dan `chain_visibility`.
- `remote_agent.py` user-agent disamakan ke `2.4.0`.
- Upgrade-safe: config lama tanpa section `canary`/`chain` tidak mengaktifkan
  fitur baru; config 2.4.0 tetap opt-in aktif.

### Tests

- Suite menjadi **89 test OK** (1 skipped di Linux): tambah coverage untuk
  parent incident, direct chain opsional, health visibility, archive netral,
  telemetry gap, canary >4, rotasi/expiry, registry missing, renamed canary,
  dan kontrak deploy/config 2.4.0.

## 2.3.0 — 2026-12-13

Baseline pembanding: **2.2.2** (71 test OK, 1 skipped).

### Added

- **Canary Mesh** (`cakra_canary.py`): file jebakan sintetis dengan token
  `CAKRA-CANARY-<12hex>`, registry `state/canary_registry.json`, pencocokan
  token/SHA-256/path. Temuan canary dipaksa menjadi insiden skor 100 dan tidak
  bisa ditekan allowlist atau ambang confidence normal.
- **CLI `--canary-init`** (`--canary-dir`, `--canary-count`) untuk membuat
  canary dan registry di folder yang dipindai.
- **Exfil Storyline** (`cakra_chain.py`): korelasi `activity_log` dan
  `visibility.db` untuk rantai `sensitive → archive staging → destination`.
  Rantai disimpan sebagai channel `chain` dengan `chain_id=CHAIN-<16hex>`,
  skor minimal 90, dan evidence per tahap.
- **Skema `activity_log`**: kolom `content_hash`, `chain_id`, dan index
  `idx_activity_chain`; `write_log()` menerima kedua nilai tersebut.
- **Event chain/canary** membawa metadata `extra` melalui
  `CakraShipper.build_event()`: `chain_id`, `chain_stages`, `canary_id`,
  `severity`.

### Changed

- `agent_version`: **2.2.2 → 2.3.0**; tag tetap `ref-py`.
- `dlp_config.json` dan template mendapat section `canary` dan `chain`.
- Installer menyalin/menghitung baseline untuk `cakra_canary.py` dan
  `cakra_chain.py`; `package_agent.py` ikut membawa kedua modul.
- Exfil Storyline hanya membuat rantai bila tahap staging (arsip/proses)
  terlihat; upload langsung tetap menjadi insiden normal agar tidak dobel.

### Tests

- Suite menjadi **76 test OK** (1 skipped di Linux): tambah
  `tests/test_canary.py` (2 test) dan `tests/test_chain.py` (3 test).
- Test chain mencakup dedup, tanpa staging, dan isolasi antar-user.

## 2.2.2 — 2026-12-13

Baseline pembanding: **2.0.4** (paket hardening awal, 45 test OK).
Rilis ini adalah hasil deep-audit: bug yang bisa ditutup di layer agent sudah
ditutup, lalu paket dirapikan untuk live test Windows.

### Ringkasan

- 45 → **71 test OK** (1 skipped di lingkungan Linux tanpa modul Windows).
- Versi/tag: `2.0.4 / ref-py-e2e` → **`2.2.2 / ref-py`**.
- Cakupan ekstensi: daftar produksi lama → **39 ekstensi** (termasuk file
  konfigurasi/kredensial seperti `.env`, `.pem`, `.key`, `.sql`, `.yaml`, `.xml`).
- Ditambah preflight `--doctor`, `--version`, dan paket zip rilis bersih.

### Added

- **Magic-byte sniffing** di `dlp_document.sniff_extension()`: format dideteksi
  dari isi, bukan nama file. Mendukung PDF, RTF, OLE2, ZIP/OOXML
  (`.docx/.xlsx/.pptx`), dan teks. File `rahasia.docx` yang di-rename `data.bin`
  tetap diperiksa.
- **Scan file tanpa ekstensi dikenal** untuk vektor berisiko tinggi
  (USB/cloud/network), dikontrol `scan_unknown_high_risk` (default `true`).
  Watch path lokal memakai `scan_unknown_watch` (default `false`) agar tidak
  memindai seluruh binary di folder user.
- **Pelacakan file tidak terbaca**: `summary.uninspectable`, `summary.oversize`,
  dan log `inspect_failed` (sekali per dedup window) untuk dokumen
  terenkripsi/rusak/`missing_library`/`too_large`. Sebelumnya file seperti ini
  dilewati diam-diam.
- **Preflight `--doctor`**: cek Python, dependency wajib/opsional, config,
  path, SQLite/WAL, regex pattern, TLS/CA/pin, panel/token, state dir, dan
  baseline integritas. Exit `0` bila tidak ada FAIL; WARN tetap ditampilkan.
- **`--version`**: mencetak versi dan tag agent dari config.
- **Retensi DB**: `activity_retention_days` (default 180) memangkas
  `activity_log` lama sekali sehari di daemon.
- **WAL + busy timeout** pada DB aktivitas: pembaca remote dan penulis service
  tidak saling mengunci; `PRAGMA journal_mode=WAL`, `synchronous=NORMAL`,
  `busy_timeout=5000`.
- **User aktif via WTS**: service LocalSystem mengambil nama user dari sesi
  console aktif (`WTSQuerySessionInformationW`), bukan `SYSTEM`.
- **Integrity gate saat start**: bila `integrity.json` ada dan
  `integrity_enforce=true`, file agent yang berubah/hilang membuat start
  ditolak (exit 3). `--doctor`/`--version` tetap bisa jalan untuk diagnosis.
- **Prevent cloud/network nyata**: `block_upload_for_labels` sekarang dipakai;
  file dipindah keluar folder sync/share ke karantina, bukan hanya dicatat.
- **Installer remote DB**: mode service mengisi `remote_incident_db` user ke
  `activity.db` mesin agar insiden USB/print terlihat oleh remote gate.
- **Paket rilis**: `package_agent.py` membuat zip bersih tanpa DB/kunci/state,
  plus `BUILD-INFO.json` dan `SHA256SUMS.txt` di dalam paket.
- **README.md baru**: quickstart, urutan live test, ekspektasi output,
  troubleshooting, rollback, dan batas yang masih ada.

### Fixed

- **Dedup lintas channel**: key content-only sekarang menyertakan `dest_type`.
  File sama yang disalin ke USB lalu di-upload ke web tidak lagi saling
  menekan dalam window dedup.
- **`incident_on_block`**: `ScoringEngine.mark_incident()` memaksa insiden bila
  aksi nyata adalah blokir, walau skor berada di bawah `incident_min_score`
  (contoh: Rahasia + USB pada jam kerja). Insiden tetap tercatat dan dikirim.
- **Enkripsi fail-closed**: `_encrypt()` tidak lagi memakai fallback XOR.
  Tanpa `cryptography`/DPAPI, enkripsi gagal dengan pesan jelas. Penulisan
  ciphertext atomic (`tmp` + `os.replace`), dan mode nyata memindahkan
  plaintext ke karantina sehingga tidak ada salinan plaintext tertinggal.
- **NPWP**: pattern mendukung format bertitik dan **15 digit tanpa titik**;
  NIK 16 digit baru (NPWP 16 digit) tetap memakai konteks `npwp`.
- **NIK dummy**: `3201010101900001` ditolak validator; NIK uji valid
  `3201011505900001` tetap lolos dengan konteks.
- **CSV injection**: ekspor CSV menetralkan sel yang diawali `=`, `+`, `-`,
  `@`, tab, atau CR.
- **Blokir jujur**: `_block()` mengembalikan “Blokir GAGAL” bila file tidak
  berhasil dipindahkan, bukan mengklaim “Diblokir”.
- **Nama karantina/enkripsi unik**: collision tidak lagi menimpa file dalam
  detik yang sama; dipakai timestamp + counter.
- **Config produksi ketinggalan**: `dlp_config.json` digabung dengan template
  (ekstensi, OCR/document limits, allowlist/excluded patterns), tag uji
  `ref-py-e2e` diganti `ref-py`, versi disamakan `2.2.2`, `dedup_hours` 24.
- **Manifest visibility**: `Deploy-PythonVisibility.ps1` me-refresh
  `integrity.json` setelah menyalin modul visibility.
- **`.msg`** dihapus dari daftar ekstensi produksi (tidak ada extractor).

### Changed

- `dedup_hours`: 6 → **24 jam**; content dedup tetap per channel.
- `agent_version`: 2.0.4 → **2.2.2**; `agent_tag`: `ref-py-e2e` → `ref-py`.
- `file_extensions_to_scan`: sekarang mencakup `.cfg/.conf/.config/.crt/.csr/`
  `.env/.htm/.html/.ini/.key/.markdown/.pem/.properties/.sql/.toml/.xml/`
  `.yaml/.yml` di samping ekstensi Office/arsip lama.
- Flag baru di config: `scan_unknown_high_risk`, `scan_unknown_watch`,
  `log_uninspectable`, `integrity_enforce`, `activity_retention_days`,
  `remote_incident_db`.
- `_block()` tidak lagi memakai `shutil.move` mentah tanpa pemeriksaan;
  fallback copy+delete tetap untuk beda volume.
- Ringkasan endpoint menambah `uninspectable` dan `oversize`; CLI `--endpoint`
  tetap kompatibel.

### Security / Integrity

- Baseline SHA-256 tetap mencakup seluruh modul agent yang dieksekusi service
  (`dlp_agent`, `dlp_document`, `cakra_*`, `endpoint_*`, `remote_agent`, dll).
- Startup gate menutup celah “manifest ditulis tapi tidak pernah dipaksa”.
- Antrean offline tetap Fernet (`enc:`), TLS verify default `true`, pin
  sertifikat 64 hex, playbook RS256 fail-closed.
- Remote gate tetap fail-closed: `incident_id` wajib, skor minimum 70,
  `remote_allow_legacy=false`.

### Tests

- 45 → **71 test OK** (1 skipped).
- File baru: `tests/test_audit_fixes.py` (dedup channel, mark incident,
  encrypt, NPWP, CSV, WAL, integrity gate), `tests/test_endpoint_cloud.py`
  (rename + cloud prevent), `tests/test_precision.py` (port
  `Test-DlpPrecision.ps1`, 13 kasus).
- `tests/test_config_contracts.py` diperluas untuk flag baru.

### Breaking / deployment notes

- Reinstall/deploy ulang agar `dlp_config.json` baru dan `integrity.json`
  terbentuk. Jangan menyalin config lama mentah-mentah.
- `integrity_enforce=true` default: setelah mengubah file agent manual, start
  akan ditolak sampai baseline di-refresh lewat installer/deploy script.
- Mode service: `remote_incident_db` diarahkan ke DB mesin. Pastikan user yang
  menjalankan remote agent punya izin baca ke DB + file WAL (`-wal/-shm`);
  jika tidak, gate tetap fail-closed dan sesi remote ditolak.
- Panel harus mengirim `incident_id` pada consent/session; panel lama bisa
  memakai `remote_allow_legacy=true` hanya untuk uji.

### Known limits (belum berubah di rilis ini)

- Belum ada intercept browser/HTTPS upload, Outlook/SMTP, atau web form.
- USB belum punya write interception real-time; masih scan + registry
  write-protect global (butuh admin).
- Clipboard baru teks/CF_HDROP; belum CF_HTML/RTF/gambar/OCR.
- Dokumen terenkripsi/password-protected dicatat, belum diblokir.
- Belum ada EDM/fingerprint dokumen, OCR gambar non-PDF, atau klasifikasi ML.
- Audit DB lokal belum hash-chain/tamper-evident.
- Visibility masih DB lokal terpisah dan belum masuk scoring/panel.
- Jalur Windows-native (pywin32, DPAPI, print spooler, registry USB, WTS,
  service) baru tervalidasi saat live test; suite CI berjalan di Linux.
