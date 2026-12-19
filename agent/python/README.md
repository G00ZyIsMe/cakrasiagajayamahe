# Agent DLP Python — Cakra

Versi 2.15.0. Server menolak sesi remote dari semua agent Python sebelum 2.3.0:
2.0.0 sampai 2.1.1 dan build 2.2.2 membuka sesi tanpa bertanya ke pengguna, 2.2.0 dan
2.2.1 belum mengenal mode akses langsung. **PC yang masih memakai versi lama harus
diperbarui dengan paket ini sebelum remote assist bisa dipakai lagi.** Halaman Remote
Assist menandai PC tersebut.

Perubahan 2.15.0: aturan YARA jalan di Python 3.14 lewat YARA-X bila yara-python tidak tersedia (CAKRA-93).

Perubahan 2.14.1: installer Windows memasang hak akses di folder saja (file mewarisi), memperbaiki Errno 13 di Windows 11 (CAKRA-92).

Perubahan 2.14.0: update agen otomatis dari panel (CAKRA-90), pemasangan massal dengan kode pendaftaran (CAKRA-91), log instalasi Windows dan diagnosis Errno 13 (CAKRA-92).

Perubahan 2.13.0: agen Mac (CAKRA-86, lihat bagian Mac di bawah) dan sesi desktop Ubuntu: clipboard, aplikasi chat, watermark, Remote Assist (CAKRA-87).

Perubahan 2.12.0: malware fase 2 (YARA, makro Office, AMSI, folder Unduhan; CAKRA-83) dan perbaikan keamanan file karantina/enkripsi (CAKRA-85, CAKRA-84).

Perubahan 2.11.0: agen juga berjalan di Ubuntu/Linux (CAKRA-65, lihat bagian Linux di bawah).

Perubahan 2.10.0 (CAKRA-66 kode uninstall, CAKRA-67 aplikasi chat, CAKRA-68 watermark): lihat bagian masing-masing di bawah.

## Linux: Ubuntu 22.04 / 24.04 (CAKRA-65, sejak 2.11.0)

Agen yang sama berjalan di Ubuntu desktop. Paket: `cakra-dlp-linux-2.15.0.tar.gz`
(dibuat `deploy/build-python-agent-bundle.py` bersama zip Windows). macOS: bagian berikutnya.

Pasang (root, dari folder hasil ekstrak):

```
sudo apt install python3 python3-venv clamav clamav-daemon
sudo CAKRA_DLP_TOKEN=cakra_dlp_... ./install-linux.sh --panel-url https://panel.contoh.id \
     --policy-key-pin <64 hex>
```

Opsi sama dengan `Install-PythonAgent.ps1`: `--tls-pin`, `--watch-path` (boleh diulang),
`--interval`, `--config-refresh`, `--enable-prevent`, `--skip-panel-check`, `--allow-insecure`
(http, uji saja), plus `--python`, `--no-venv`, `--skip-deps`, `--dry-run` dan `--prefix DIR`
(pasang di bawah DIR tanpa root dan tanpa systemctl, untuk uji). `./install-linux.sh --help`.

- Panel dicek lebih dulu dengan `panel_check.py` (alamat, https, pin TLS, token, sidik kunci
  kebijakan); gagal = PC tidak diubah.
- `/opt/cakra-dlp` (program + venv), `/etc/cakra-dlp/dlp_config.json` (0600 root, berisi token),
  `/var/lib/cakra-dlp` (state, log, karantina, 0700), `integrity.json` untuk `--verify-integrity`.
- Service systemd `cakra-dlp.service` (root): `dlp_agent.py --daemon`. Log: `journalctl -u cakra-dlp`.
  CAKRA-85: unit di-sandbox (`ProtectSystem=strict`, `NoNewPrivileges`, `PrivateTmp`,
  `ProtectKernel*`, `CapabilityBoundingSet` terbatas). Yang bisa ditulis hanya `/var/lib/cakra-dlp`,
  `/etc/udev/rules.d` (blokir USB), `/run/mount`, `/home`, `/media`, `/run/media`, `/mnt` dan folder
  `--watch-path` lain. Folder pantau di luar itu yang ditambah manual ke config: tambahkan juga ke
  `ReadWritePaths` (karantina/enkripsi di sana gagal dengan "Read-only file system"). Cek:
  `systemd-analyze security cakra-dlp` (9.4 UNSAFE sebelumnya, 5.7 MEDIUM sekarang; CAP_SYS_ADMIN
  tetap perlu untuk `blockdev`/remount, jadi ini pengaman lapis kedua untuk salah path).
  Semua `python3` yang dijalankan installer sebagai root memakai `-I` (folder kerja / PYTHONPATH tidak
  diimpor); `pip` memakai `--no-cache-dir --prefer-binary`.
  CAKRA-87: fitur yang butuh layar berjalan di unit sesi pengguna (bagian "Sesi desktop" di bawah).
- Folder bawaan: `Documents`/`Dokumen`, `Desktop`, `Downloads`/`Unduhan` setiap pengguna di `/home`.
  Vektor daemon: local, document, removable, cloud, network.
- Setelah pasang, installer menunggu sampai 60 detik sampai `state/panel_status.json` menulis
  terhubung (exit 2 bila tidak, dengan pesan atau log journal).
- Uninstall: `sudo CAKRA_UNINSTALL_CODE=XXXX-XXXX-XXXX-XXXX ./install-linux.sh --uninstall`. Kode
  diperiksa `uninstall_guard.py` (online, atau daftar bertanda tangan saat offline) sebelum apa pun
  disentuh; kode salah = exit 3 + alert DLP-TAMPER-001. Uninstall menghapus aturan udev milik agen
  dan membuat USB terpasang bisa ditulis lagi.

| Fitur | Linux |
|---|---|
| Scan folder, dokumen, cloud/network folder | jalan (pipeline deteksi sama) |
| USB: deteksi mount (`/proc/mounts` + sysfs, bus USB atau removable), scan isi, event | jalan |
| Blokir USB dari panel | jalan sebagai root: aturan udev `/etc/udev/rules.d/99-cakra-dlp-usb-readonly.rules` (`blockdev --setro` saat dicolok, udisks memasang read-only) + USB yang sudah terpasang `--setro` dan `mount -o remount,ro`, diperiksa ulang tiap tick. Status di header `X-Cakra-Usb-*` seperti Windows |
| Event "USB dicolok saat diblokir" (CAKRA-78) | jalan |
| Event per tulis ke USB yang ditolak | belum (Windows memakai Security log 4656/4663; Linux butuh auditd) |
| Malware USB (CAKRA-79) | jalan: ClamAV (`clamdscan --fdpass` bila clamav-daemon jalan, selain itu `clamscan` per drive) menggantikan Defender, plus hash list panel, script, arsip, PE. Header `X-Cakra-Malware-Engine: clamav`; kolom Defender di panel berarti ClamAV untuk PC Linux |
| Popup ke pengguna | `notify-send` ke sesi grafis pengguna aktif (best effort) |
| Kebijakan panel, tanda tangan, pin kunci, token per PC, kode uninstall | jalan |
| Clipboard (CAKRA-87) | X11 jalan; GNOME Wayland jalan lewat jembatan XWayland; KDE/sway lewat `wl-paste --watch` |
| Aplikasi chat (CAKRA-67/87) | X11 jalan; Wayland sebagian (jendela aktif hanya untuk aplikasi XWayland, file tetap diperiksa) |
| Watermark (CAKRA-68/87) | X11 jalan; Wayland **tidak didukung** (status `unsupported` ke panel) |
| Remote Assist (CAKRA-87) | X11 jalan (butuh `python3-tk`); Wayland **tidak didukung** (permintaan ditolak, panel menandai PC) |
| Print, visibility | belum |

Batas: HP (MTP), kartu SD di slot bawaan, dan USB terenkripsi (LUKS, `/dev/mapper`) belum ikut
diblokir/dipindai. Pengguna dengan sudo bisa menghentikan service; jangan beri sudo ke karyawan.
Lapisan OS ada di `cakra_platform.py`; jalur Windows tidak berubah. Semua agen kini mengirim
header `X-Cakra-OS` (mis. `Windows 10`, `Ubuntu 24.04.1 LTS`), ditampilkan panel di daftar PC.

Uji di PC Ubuntu nyata: lihat docs/agent-python/CHANGELOG.md bagian CAKRA-65 dan CAKRA-87.

### Sesi desktop Linux (CAKRA-87)

Clipboard, aplikasi chat, watermark dan Remote Assist harus berjalan di sesi grafis pengguna, bukan di
service root. Installer memasang unit `systemd --user` global di `/etc/systemd/user`
(`WantedBy=graphical-session.target`, `ConditionUser=!@system`, jadi tidak untuk layar login GDM):

| Unit | Perintah | Windows padanannya |
|---|---|---|
| `cakra-dlp-clipboard` | `dlp_agent.py --clipboard-watch --endpoint-interval 2` (+ `--prevent`) | task CakraDlpAgentClipboardWatch |
| `cakra-dlp-watermark` | `cakra_watermark.py` | task CakraDlpWatermark |
| `cakra-dlp-remote` | `remote_agent.py` (hanya dengan `--remote-token` / `CAKRA_REMOTE_TOKEN`) | task CakraDlpRemoteAgent |

Ditambah `/etc/xdg/autostart/cakra-dlp-session.desktop` sebagai cadangan untuk desktop tanpa
`graphical-session.target`. Setiap unit menjalankan `linux_desktop.py --prepare-config` dulu: config
bersama `/etc/cakra-dlp/user-config.json` (0644; berisi token PC ini, sama dengan `config-user.json` di
Windows) disalin ke `~/.config/cakra-dlp/config-user.json` dengan state, log dan karantina di
`~/.local/state/cakra-dlp`. `dlp_config.json` milik service root tetap 0600. Pengguna yang sedang login
mendapat unit saat login berikutnya (installer mencoba menyalakannya langsung lewat
`systemctl --user -M <user>@`). `--no-session` = hanya service root.

Paket apt opsional tidak diunduh installer kecuali dengan `--install-optional`; tanpa itu installer
menyebut yang belum ada: `python3-tk` (dialog + bar Remote Assist), `libnotify-bin` (popup), `xclip`
(cadangan clipboard X11), `wl-clipboard` (clipboard Wayland KDE/sway). `python-xlib` ikut
`requirements.txt` (venv); dengan `--no-venv` pasang `python3-xlib`.

Header ke panel dari loop clipboard: `X-Cakra-Desktop: session=wayland clipboard=xwayland chatapp=partial
watermark=no remote=no`. Panel menampilkannya di bawah nama OS ("Sesi Wayland · tidak didukung: watermark,
Remote Assist"). Cek di PC: `/opt/cakra-dlp/venv/bin/python /opt/cakra-dlp/linux_desktop.py --status`.

**X11 vs Wayland.** Ubuntu 22.04/24.04 masuk ke Wayland secara bawaan; pilih *Ubuntu on Xorg* di layar
login (ikon roda gigi) untuk PC yang butuh watermark atau Remote Assist.

- Clipboard X11: python-xlib. Perubahan dari event XFixes, isi dibaca lewat ConvertSelection (UTF8_STRING,
  STRING, HTML; INCR sampai 4 MB), file dari `text/uri-list`. Blokir = agent menjadi pemilik CLIPBOARD
  dan menolak setiap permintaan tempel (tempel menghasilkan kosong), popup `notify-send`, event sama
  dengan Windows.
- Clipboard GNOME Wayland: GNOME tidak punya protokol data-control, jadi `wl-paste --watch` tidak jalan.
  GNOME menjembatani clipboard Wayland ke XWayland, jadi backend X11 lewat `DISPLAY` dipakai; mengosongkan
  juga lewat jembatan itu. KDE/sway: `wl-paste --watch` + `wl-copy --clear`. Tanpa XWayland dan tanpa
  data-control: clipboard `none` (dilaporkan ke panel).
- Aplikasi chat: jendela aktif dari `_NET_ACTIVE_WINDOW`. Di Wayland hanya aplikasi yang berjalan lewat
  XWayland yang terlihat (Zoom biasanya XWayland; Telegram dan whatsapp-for-linux biasanya Wayland asli).
  File yang dibuka aplikasi (`/proc`) dan folder kiriman tetap diperiksa di kedua sesi.
- Watermark: Wayland (GNOME) tidak mengizinkan jendela biasa tampil di atas semua jendela tanpa extension
  GNOME Shell. Agent melapor `unsupported` ("tidak didukung" di panel). `"linux_watermark_xwayland": true`
  di `dlp_config.json` (lalu `user-config.json`) mencoba overlay lewat XWayland: eksperimen, belum diuji.
- Remote Assist: X11 memakai mss + Tk seperti Windows. Wayland butuh portal ScreenCast (pengguna memilih
  layar di dialog GNOME setiap sesi, PipeWire/GStreamer); belum dibuat. Agent mengirim
  `X-Cakra-Remote-Screen: unavailable:wayland` dan menolak setiap permintaan sebelum dialog apa pun.

Batas: proses sesi berjalan sebagai pengguna, jadi pengguna itu bisa menghentikannya
(`systemctl --user stop`), sama seperti task Windows. Service root memeriksa proses watermark
(`OverlayGuard`) dan melapor bila hilang lebih dari 3 menit. Karantina folder kiriman chat ada di
`~/.local/state/cakra-dlp/quarantine` milik pengguna. Uninstall tidak menghapus data per pengguna.

## macOS 13+ (CAKRA-86, Intel dan Apple Silicon)

Agen yang sama berjalan di macOS 13 Ventura atau lebih baru sebagai LaunchDaemon root.
Paket: `cakra-dlp-macos-<versi>.tar.gz` (dibuat `deploy/build-python-agent-bundle.py`,
reproducible), plus `cakra-dlp-macos-<versi>.pkg` di dalam `.dmg` bila builder dijalankan
di Mac (`pkgbuild`, `productbuild`, `hdiutil`). Di Linux hanya tarball; .pkg/.dmg dibuat di
Mac dari tarball itu: `tar xzf cakra-dlp-macos-<versi>.tar.gz && bash
cakra-dlp-macos-<versi>/macos/build-pkg.sh --out <folder>` (tanpa sudo).

Paket **belum ditandatangani** (belum ada akun Apple Developer). `.dmg` tidak menghindari
Gatekeeper: file `.dmg`/`.pkg` yang diunduh browser mendapat tanda karantina, macOS 15 menolak
membuka dan pengguna harus ke Pengaturan Sistem > Privasi & Keamanan > *Tetap Buka* (macOS
13/14: klik kanan > Buka). Jalur Terminal tidak kena Gatekeeper (curl tidak memberi tanda
karantina, dan skrip yang dijalankan `bash` tidak diperiksa):

```
curl -fLO https://panel.contoh.id/static/downloads/cakra-dlp-macos-<versi>.tar.gz
curl -fLO https://panel.contoh.id/static/downloads/cakra-dlp-macos-<versi>.tar.gz.sha256
shasum -a 256 -c cakra-dlp-macos-<versi>.tar.gz.sha256
tar xzf cakra-dlp-macos-<versi>.tar.gz && cd cakra-dlp-macos-<versi>
sudo CAKRA_DLP_TOKEN=cakra_dlp_... ./install-macos.sh --panel-url https://panel.contoh.id \
     --policy-key-pin <64 hex>
```

`install-macos.sh` (bash 3.2 bawaan macOS cukup) punya opsi yang sama dengan
`install-linux.sh` (`--tls-pin`, `--watch-path`, `--interval`, `--config-refresh`,
`--enable-prevent`, `--skip-panel-check`, `--allow-insecure`, `--skip-deps`, `--dry-run`,
`--prefix DIR`, `--uninstall`), plus `--python` dan `--allow-user-python`.

- Python: python.org (`/Library/Frameworks/Python.framework`, root:admin) lebih dulu, lalu
  `/usr/bin/python3` hanya bila Command Line Tools terpasang (tanpa itu `/usr/bin/python3` cuma
  membuka dialog pemasangan). Python milik pengguna (Homebrew) ditolak: pemiliknya bisa
  menjalankan kode sebagai root lewat agen. Kepemilikan diperiksa **sebelum** python itu
  dijalankan. Paksa dengan `--allow-user-python` (tidak disarankan).
- `/Library/Application Support/CakraDlp` (program + venv),
  `/etc/cakra-dlp/dlp_config.json` (0600 root, berisi token), `/var/db/cakra-dlp` (state,
  karantina, 0700), log `/Library/Logs/CakraDlp/agent.log` (rotasi newsyslog 5 x 5 MB).
- LaunchDaemon `/Library/LaunchDaemons/com.cakra.dlp.agent.plist` (ditulis dengan `plistlib`,
  diperiksa `plutil -lint`): `dlp_agent.py --daemon`, `KeepAlive`, `RunAtLoad`, `Nice` 10,
  `LowPriorityIO`, `Umask` 077. Cek: `sudo launchctl print system/com.cakra.dlp.agent`.
- **Full Disk Access wajib.** macOS (TCC) menolak akses root daemon ke Documents, Desktop,
  Downloads dan volume USB tanpa izin ini. Build framework Python (python.org, Command Line
  Tools) menolak `venv --copies` ("cannot create venvs without using symlinks", terbukti di
  iMac uji), jadi venv memakai symlink dan izin diberikan ke python asli: installer
  menampilkan path-nya (mis. `.../Versions/3.12/bin/python3.12`) dan `Resources/Python.app`.
  Tambahkan di Pengaturan Sistem > Privasi & Keamanan > Akses Disk Penuh, lalu
  `sudo launchctl kickstart -k system/com.cakra.dlp.agent`. Akibatnya skrip lain yang memakai
  python yang sama juga mendapat izin itu; untuk produksi pakai Python khusus agen atau profil
  PPPC lewat MDM. `--doctor` melapor bila folder masih ditolak.
- Paket .pkg: payload di `/Library/Application Support/CakraDlpSetup`, `postinstall` menjalankan
  `install-macos.sh` dengan alamat panel/token dari `cakra-dlp.conf` di samping .pkg, atau
  `/Library/Preferences/cakra-dlp.conf` (root, 0600, dihapus setelah berhasil), atau dialog
  di layar. Isi: `PANEL_URL=`, `TOKEN=`, `POLICY_KEY_PIN=`, `TLS_PIN=` (tidak di-`source`).
- Uninstall: `sudo CAKRA_UNINSTALL_CODE=XXXX-XXXX-XXXX-XXXX "/Library/Application
  Support/CakraDlp/install-macos.sh" --uninstall`: kode diperiksa `uninstall_guard.py` dulu,
  volume USB yang dibuat read-only oleh agen dikembalikan, LaunchDaemon dibongkar.

| Fitur | macOS |
|---|---|
| Scan folder (Documents, Desktop, Downloads tiap pengguna di `/Users`), dokumen, cloud/network | jalan (butuh Full Disk Access) |
| USB: deteksi volume di `/Volumes` dari `diskutil list -plist external` + `diskutil info -plist`, scan isi, event | jalan. Disk boot (juga bila Mac boot dari SSD USB), disk image `.dmg`, disk internal dan volume sistem tidak dihitung |
| Blokir USB dari panel | sebagian, sebagai root: volume USB di-remount read-only (`mount -u -r`, atau `diskutil unmount` + `diskutil mount readOnly`; tanpa force) dan pengawas `/Volumes` tiap 2 detik membuat volume baru read-only. Ada jeda sampai ~2 detik setelah USB dicolok; admin Mac bisa me-mount ulang rw (tick berikutnya memasang lagi). Blokir sebelum tulis butuh MDM atau entitlement Endpoint Security Apple (belum ada) |
| Event "USB dicolok saat diblokir" (CAKRA-78) | jalan |
| Event per tulis ke USB yang ditolak | belum |
| Malware USB / Unduhan (CAKRA-79/83) | jalan: ClamAV dari Homebrew (`brew install clamav`; `/opt/homebrew/bin` atau `/usr/local/bin`) menggantikan Defender, plus hash list, YARA (yara-python, atau YARA-X bila wheel yara-python tidak ada), makro, script, arsip, PE. ClamAV milik pengguna dijalankan sebagai pemiliknya (`sudo -u`), tidak pernah sebagai root. Socket clamd di `/tmp` tidak dipakai. XProtect tidak bisa dipanggil |
| Popup ke pengguna | `osascript` lewat `launchctl asuser` di sesi pengguna pemilik file / pengguna di layar (teks lewat argv, tidak disisipkan ke AppleScript). Malware: dialog yang tertutup sendiri setelah 60 detik |
| Kebijakan panel, tanda tangan, pin kunci, token per PC, kode uninstall | jalan |
| Clipboard, print, aplikasi chat, watermark, Remote Assist, visibility | belum (hanya laporan; butuh agen sesi pengguna + izin Screen Recording/Accessibility) |

`safe_fs.py` memakai `O_NOFOLLOW` + dir-fd yang juga ada di macOS (`os.supports_dir_fd`
mencakup open/stat/unlink/rename/link). `/tmp`, `/var` dan `/etc` di macOS adalah symlink
milik root ke `/private/...` dan tetap diikuti. Fungsi macOS ada di bagian akhir
`cakra_platform.py` (awalan `mac_`), backend blokir di `usb_policy.MacBackend`.

Perubahan 2.9.0 (CAKRA-78, 79, 81; lihat juga bagian malware dan enkripsi di bawah): blokir USB dari panel kini terlihat di
panel. Selama Pengaturan > Kontrol USB memblokir, `usb_block_events.py` mengirim event DLP
`action=block` ke tujuan removable dengan aturan `usb-policy:<policy_id>`: (1) sekali saat USB
storage dicolok (nama + nomor seri USB), dedup per perangkat 5 menit; (2) setiap tulis ke USB
yang ditolak Windows (nama file, aplikasi, user), dibaca dari Security log 4656/4663 Audit
Failure kategori Removable Storage dengan bookmark `EventRecordID` di
`state/usb_block_events.json`, dedup per file+aplikasi 5 menit. Audit subkategori Removable
Storage (Failure) dinyalakan installer dan oleh agent sendiri saat start (butuh admin/SYSTEM);
tanpa hak itu log menulis `audit Removable Storage tidak bisa dinyalakan` dan hanya event (1)
yang dikirim. Config: `usb_block_events: {"enabled", "audit", "dedup_seconds"}`. Event ini
muncul di DLP > Alur Data, alert DLP-ENDPOINT-001, dan angka Diblokir di Dashboard.

Perubahan 2.8.4 (CAKRA-76): kegagalan Errno 13 saat memasang service terbukti sesaat (file baru
dipindai antivirus atau file lama delete-pending), jadi pre-check dan perintah `install` kini diulang
sampai 5 kali (jeda 2 detik). Bila tetap gagal atau service tidak mau berjalan
(contoh: `can't open file ...dlp_service_windows.py: [Errno 13] Permission denied`), installer
menampilkan penyebabnya (`icacls` file dan folder, atribut file, proses service lama), menghapus
service yang setengah terpasang, lalu memasang daemon sebagai scheduled task admin
`CakraDlpAgentSystem`. Blokir USB tetap jalan; ringkasan akhir menulis
`Mode: scheduled task (admin) - service gagal`. Dengan `-UseService` installer tetap berhenti
(exit 1) dengan diagnosis yang sama. Sebelum memasang service, service lama dihentikan dan
installer mengecek Python admin bisa membuka file service (beberapa kali coba).

Perubahan 2.8.3 (CAKRA-75): installer mengecek panel lebih dulu (alamat, https, `-TlsPin`,
token, `-PolicyKeyPin`) dan berhenti sebelum mengubah PC bila gagal; `-SkipPanelCheck` untuk
PC yang belum punya jaringan. Python yang bisa diubah pengguna biasa (mis. di profil pengguna)
juga menghentikan installer, karena blokir USB tidak bisa jalan tanpa hak admin; tambahkan
`-AllowPerUser` bila memang mau. PC lama yang memakai Python seperti itu perlu Python untuk semua
pengguna (atau `-AllowPerUser`) saat diperbarui. Setelah memasang, installer menunggu sampai 60
detik agent berjalan dan mengambil pengaturan; bila belum, isi log ditampilkan (exit 2).
Cek ulang kapan saja: `python dlp_agent.py --config dlp_config.json --check-panel`.

Perubahan 2.8.2 (CAKRA-74): pasang ulang di atas instalasi lama tidak lagi gagal dengan
"Access to the path ...\dlp_config.json is denied". Installer membaca template config dari
folder zip, mengambil alih folder lama untuk Administrators, menghapus file lama sebelum
menyalin (ACL/ACE deny file lama tidak terbawa), mencoba ulang file yang masih dipakai,
dan bila tetap gagal menampilkan `icacls` file itu beserta perintah perbaikannya.

Perubahan 2.8.1 (CAKRA-71): perbaikan keamanan dari review kode, lihat
docs/agent-python/CHANGELOG.md dan docs/REVIEW-CAKRA-71.md. Set kebijakan USB kini
wajib `signature_v2` (tenant dan PC ikut ditandatangani): perbarui panel dulu, baru
agen. Token installer boleh lewat env `CAKRA_DLP_TOKEN` / `CAKRA_REMOTE_TOKEN`.

Perubahan 2.8.0 (CAKRA-63, CAKRA-64):

- **Blokir USB dari panel** (`usb_policy.py`). Pengaturan > Kontrol USB atau REST API
  `/api/v1/policies` (docs/API-KEBIJAKAN-USB.md) menyalakan/mematikan blokir; config
  pull membawa `policy_set` bertanda tangan. Agent memeriksa sidik kunci terhadap pin
  (`policy_key_sha256`, kunci kebijakan CAKRA-35, atau kunci set pertama), tanda tangan
  RS256, versi tidak boleh turun (`policyset.highwater` / HKLM `PolicySetHighWater`),
  tenant dan PC. Set ditolak = set terakhir yang valid tetap berlaku.
  Blokir = registry `WriteProtect` (USB yang dicolok sesudahnya) plus read-only per USB
  yang sudah terpasang bila `features.native_usb` = `on`; berlaku untuk semua file,
  diperiksa ulang tiap 10 detik. Mati/pengecualian = dicabut, hanya yang dipasang agent
  sendiri. Tidak pernah dicabut karena crash atau panel mati. Hasilnya dilaporkan di
  header `X-Cakra-Policyset-Version`, `X-Cakra-Usb-State`, `X-Cakra-Usb-Detail` dan
  tampil di Pengaturan > Kontrol USB.
- Blokir panel juga berlaku di mode audit (`PANEL_USB_BLOCK_IN_AUDIT_MODE` di
  `usb_policy.py`; per PC: `usb_policy: {"block_in_audit_mode": false}`).
  `policy_set_enabled: false` mematikan penerapan di PC uji.
- `native/usb_devices.py`: struktur `SET_DISK_ATTRIBUTES` diperbaiki (IOCTL read-only
  2.7.0 selalu gagal) dan nomor disk fisik terbaca tanpa paket `wmi`.
- **Aktivitas endpoint ke panel** (`activity_shipper.py`). Event `visibility.db`
  dikirim ke `POST /api/dlp/activity/ingest` (docs/DLP-INTEGRASI.md 4.6) dengan token PC
  ini, dari thread di proses `visibility_agent.py` (loop scan DLP tidak menunggu).
  Kursor `activity_ship_cursor` di `visibility.db` naik hanya setelah jawaban 200;
  panel mati, 401/403, 429 dan 5xx = event tetap di PC, kirim ulang dengan backoff
  (Retry-After dipatuhi). Maks 500 event / 1,8 MB per kiriman, 20 request dan 5000
  event per menit. `visibility.ship_to_server` bawaan **true**, tetapi hanya jalan bila
  `visibility.enabled` true dan `panel_url` + `dlp_token` terisi; `false` = hanya
  disimpan di PC. `visibility_agent.py --ship-once` mengirim sekarang, `--summary`
  menampilkan kursor dan antrean.

Perubahan 2.7.0 (CAKRA-60, kerja Rangga "2.6.0 + wiring 2.5" digabung di atas 2.6.1):

- Modul baru, semuanya **mati** di `dlp_config.json` bawaan dan baru jalan bila
  dinyalakan lewat konfigurasi:
  - `policy_engine.py`: aturan bertanda tangan RSA dari panel (`policy_engine.enabled`,
    `pubkey`, `signed_payload`); tanda tangan tidak valid = set ditolak.
  - `native/` (`usb_devices`, `fs_guard`, `print_guard`, `screen_guard`) lewat
    `features.native_usb` / `native_file_access` / `native_print`.
  - `browser_guard.py` + `extension/` (native messaging host) dan `outlook_guard.py` +
    `outlook-addin/`. Installer hanya mendaftarkan host browser dan task
    `CakraDlpOutlookGuard` bila `browser_guard.enabled` / `outlook_guard.enabled` true.
  - `endpoint_visibility.py` + `visibility_agent.py` (event proses, file, clipboard, USB,
    pengguna; tersimpan di `visibility.db` di PC; dikirim ke panel sejak 2.8.0). Task
    `CakraDlpVisibility` dan watchdog-nya hanya dipasang bila `visibility.enabled` true.
  - `cakra_canary.py` (file umpan), `cakra_chain.py` (rangkaian sentuh-arsip-kirim),
    `cakra_scoring.py`, `cakra_integrity.py`, `dlp_fingerprint.py`, `dlp_discovery.py`.
- Antrean shipper bisa dienkripsi (Fernet, `cakra_crypto.py`) dengan `queue_encrypt: true`;
  bawaan mati.
- Remote assist tidak berubah dari 2.6.x: setiap sesi tetap meminta persetujuan
  pengguna, tanpa pengaturan lokal yang melewatinya.
- Pembaca dokumen mengenali `.odt`, `.rtf`, `.zip`, `.eml`, `.msg`; cakupan bawaan
  tetap sama dengan kebijakan bawaan server, tambahkan lewat Pengaturan > Kebijakan
  agen bila perlu. NPWP 15 digit tanpa titik dikenali bila berlabel NPWP.
- `Setup-CakraDlp.ps1`: pasang sekali jalan (cek SHA-256 zip, pip, installer, doctor).
- Uji unit agen: `cd /tmp && python3 -m unittest discover -s <repo>/agent/python/tests
  -t <repo>/agent/python/tests` (103 uji). `panel_api.py` adalah panel acuan kontrak
  2.5 untuk pengembangan, tidak ikut zip.

Perubahan 2.6.1 (CAKRA-58, CAKRA-59):

- `.pptx` masuk `file_extensions_to_scan` bawaan dan jenis file kebijakan bawaan
  server. Pembacanya (`python-pptx`) sudah ada sejak 2.6.0, tetapi file presentasi
  dilewati dengan `EXT_NOT_IN_SCOPE`. Kebijakan panel yang sudah disimpan tidak
  berubah sendiri: tambahkan `.pptx` di Pengaturan > Kebijakan agen > Jenis file.
- NIK dalam ejaan lain (CAKRA-59): angka dan huruf lebar penuh (`ＮＩＫ：３２０１…`)
  dibaca seperti ASCII, label tanpa spasi (`noKTP`, `NomorKTP`, `eKTP`, `noNIK`,
  `NoKK`) dikenali, dan NIK bergrup `320101 150590 0001`, `320101.150590.0001`,
  `3201.0115.0590.0001` atau `32.01.01.150590.0001` menjadi kandidat. Bentuk bergrup
  itu hanya dinilai sebagai NIK (bukan kartu, rekening, NPWP atau telepon) dan tetap
  butuh label NIK atau kolom KTP; label negatif (invoice, order, ref) membatalkannya.

Perubahan 2.6.0 (CAKRA-39, deteksi bertahap; aturan remote tidak berubah):

- Setiap file atau teks melewati urutan tetap: cakupan + pengecualian folder,
  ekstraksi, validasi algoritmik, konteks, skor, dedup, lalu shipper. Event hanya
  dibuat bila lolos 4 cek: jenis data dikenal, valid (struktur NIK: kode provinsi,
  kabupaten/kecamatan bukan 00, tanggal lahir masuk akal; Luhn + awalan jaringan untuk
  kartu; format NPWP; AWS key, JWT, password kuat), ada konteks (label seperti `NIK:`,
  `No. KTP`, `Nomor Induk Kependudukan`, `No. Kartu`, `NPWP`, `No. Rek` di dekat nilai,
  header kolom tabel, atau beberapa kolom KTP), dan bukan data contoh (nomor kartu uji,
  digit berulang/berurutan, baris atau dokumen bertanda CONTOH/SAMPLE/dummy/template).
  Label negatif (`No. Invoice`, `Order ID`, `SKU`, `txid`, `hash`...) membatalkan konteks.
  Tabel label ada di `dlp_detect.py` dan bisa ditambah lewat `context_labels` /
  `context_negative_labels` di config.
- Skor: lolos pada `confidence_min` (bawaan 0.90), kuat pada `confidence_strong` (0.97).
  Blokir lokal hanya untuk temuan kuat, hanya di mode `prevent`, dan tidak pernah di
  mode audit (`audit_mode`, atau nama PC ada di `audit_hosts`; event membawa
  `audit: true`).
- Setiap keputusan punya reason code (`PASS_STRONG`, `PASS_SCORE`, `PATH_EXCLUDED`,
  `SOURCE_CODE_SKIP`, `NO_CONTEXT`, `SAMPLE_DATA`, `DUP_HASH`, ...). Yang dibuang tidak
  dikirim satu per satu: jumlahnya per reason ikut ingest sebagai `decision_stats`, dan
  satu baris tersamar per keputusan ditulis ke `state/decisions.jsonl` (hanya hash path,
  ekstensi, skor, evidence tersamar; rotasi pada `decision_log_max_mb`, satu cadangan
  `.1`).
- Dedup baru: hash isi + aktivitas + tujuan + jendela waktu (`dedup_window_seconds`,
  bawaan 3600). File yang sama disalin ke USB lalu diunggah ke cloud menjadi dua event.
  Event membawa `event_id` (sha256 PC + isi + aktivitas + tujuan + jendela) yang
  dipakai server untuk dedup, plus `content_sha256`, `activity`, `score`, `strength`,
  `reason_codes`, `checks`, `pipeline_version: "2"`. Kunci dedup 2.5 di
  `state/dedup.json` masih dibaca supaya upgrade tidak mengirim ulang semuanya.
- Pengecualian folder dari panel: `path_exclusions` (folder + alasan wajib),
  `allowed_paths` lama tetap berlaku (alasan "legacy allowed_paths"). Kode sumber
  dilewati menurut ekstensi (`source_code_skip`, dengan alasan). Semuanya dari config/
  kebijakan, tidak ada yang dikodekan selain nilai bawaan.
- Ekstraksi dokumen memakai `dlp_document.py` dari tim (DOCX/DOCM, XLSX/XLSM, XLS,
  PPTX, PDF, ODT/ODS/ODP, RTF, EML, ZIP), dengan pengamanan: zip bomb ditolak sebelum
  dibuka, ukuran/halaman/sheet/sel/slide dibatasi, makro tidak pernah dijalankan,
  program luar (OCR, antiword/soffice untuk .doc/.ppt) mati kecuali
  `document_external_tools: true`. Pembaca lama tetap jadi cadangan.
- File baru di paket: `dlp_detect.py`, `dlp_document.py`. Installer menyalinnya.

### Bila pemindaian gagal (fail mode, 2.6.0)

Bawaan semua aktivitas **fail open**: file yang gagal dibaca, rusak, terlalu lama
(`FILE_TIMEOUT`), atau membuat parser error dicatat dengan reason code dan dilewati;
tindakan pengguna tidak pernah diblokir karenanya. `fail_mode` di kebijakan bisa
mengubah per aktivitas menjadi `closed`.

| Aktivitas | Bawaan | Bila `closed` dan scan error (mode prevent, bukan audit) |
|---|---|---|
| clipboard | open: `SCAN_ERROR_FAIL_OPEN`, clipboard tidak disentuh | clipboard dikosongkan, `SCAN_ERROR_FAIL_CLOSED` |
| removable (USB) | open: salinan dibiarkan | USB write-protect, `SCAN_ERROR_FAIL_CLOSED` |
| print | open: job print jalan | job print disuspend, `SCAN_ERROR_FAIL_CLOSED` |
| cloud | open | hanya dicatat `SCAN_ERROR_FAIL_CLOSED` (tidak ada aksi lokal) |
| network | open | hanya dicatat `SCAN_ERROR_FAIL_CLOSED` (tidak ada aksi lokal) |
| local | open | hanya dicatat `SCAN_ERROR_FAIL_CLOSED` (tidak ada aksi lokal) |

File di atas `max_file_mb` dicatat `FILE_TOO_LARGE` dan tidak pernah memblokir.
Mode audit (`audit_mode` / `audit_hosts`) mengalahkan `closed`: tidak ada blokir.

### Uji deteksi (gate CAKRA-39)

Golden set sintetis ada di `tests_golden/` (tidak ikut paket). Dari root repo:

```
python -m agent.python.tests_golden.gate        # precision, recall, FP per 1000 dokumen
python -m agent.python.tests_golden.make_golden # tulis ulang sampel (seed tetap)
python -m server.core.tests.test_dlp_pipeline   # unit test pipeline
```

Gate gagal bila precision < 0.95, FP per 1000 dokumen >= 5, atau recall di bawah
`tests_golden/baseline.json` (detektor 2.5 pada set yang sama). Setiap false positive
dari produksi ditambahkan sebagai kasus baru (data sintetis yang mirip, label `neg`).

Perubahan 2.5.0 (CAKRA-35, kebijakan dari panel; aturan remote tidak berubah):

- Saluran (clipboard, USB, printer, cloud, folder jaringan, folder di PC), folder yang
  dipantau, folder yang dikecualikan, folder cloud/jaringan tambahan, jenis file, batas
  ukuran, interval scan, dan tujuan prevent/report diatur di panel: **Pengaturan >
  Kebijakan**, satu kebijakan per perusahaan (tenant). PowerShell hanya untuk instalasi.
- Agent menariknya bersama config (`--config-refresh`, bawaan 300 detik) dan
  menerapkannya tanpa instal ulang. Kebijakan ditandatangani server (RS256, kunci yang
  sama dengan playbook). Agent menolak kebijakan tanpa tanda tangan, tanda tangan salah,
  kunci lain dari yang di-pin, tenant lain, isi di luar batas, dan versi yang tidak lebih
  baru (tidak bisa diputar ulang). Setiap penolakan: kebijakan terakhir yang valid tetap
  dipakai. Panel tidak terjangkau: kebijakan terakhir yang valid tetap dipakai, juga
  setelah restart (`state/policy.json`, diverifikasi ulang saat start).
- Agent melaporkan nama PC, versi agent, dan versi kebijakan yang berjalan; panel
  menampilkan PC yang tertinggal di Dashboard dan di Pengaturan.
- Selama panel belum menyimpan kebijakan, nilai di `dlp_config.json` yang dipakai. Agent
  lama (sebelum 2.5.0) tetap berjalan dengan file lokalnya; dari panel hanya daftar
  tujuan prevent/report yang mereka ikuti.
- Installer: file baru `agent_policy.py`, opsi `-PolicyKeyPin` (opsional).

Juga di 2.5.0 (CAKRA-30, rekaman Live Desktop):

- Dialog persetujuan dan pemberitahuan mode langsung menyebut bahwa tampilan langsung
  dan gambar layar direkam dan disimpan di server. Agent mengirim `recording_notice`
  saat menerima sesi; server hanya merekam Live Desktop dari sesi yang membawanya
  (agent 2.3.0 sampai 2.4.0 tetap bisa dipakai, tetapi live view-nya tidak direkam).

Perubahan 2.4.0 (CAKRA-32, asal dan tujuan data; aturan remote tidak berubah):

- Event membawa `sha256` file (sampai `hash_max_mb`, bawaan sama dengan `max_file_mb`).
- Asal file: agent mencatat hash file yang terlihat di folder yang dipantau, folder
  cloud, share, dan USB di `state/origin_index.json`. Salinan yang muncul di USB, cloud
  atau share mendapat `origin_type` + `origin_path` tempat sebelumnya.
- Tujuan: nama dan nomor seri USB (label volume + model dan serial disk lewat WMI;
  tanpa WMI nomor seri volume `VOL-xxxx-xxxx`), server share (`\\nas\umum`),
  penyedia dan akun cloud (OneDrive Personal atau Business dari registry/nama folder,
  Google Drive, Dropbox). Salinan ke USB, cloud, share dan print diberi `direction: out`.
- Masuk: file di folder yang dipantau dengan `Zone.Identifier` (hasil unduhan) mendapat
  `origin_type: web` + `origin_url` (tanpa query string); file dari USB ke PC mendapat
  `direction: in`, `origin_type: removable`.
- Daemon memakai notifikasi file system (paket `watchdog`) untuk folder yang dipantau,
  folder cloud, dan USB: salinan singkat ke USB terlihat dalam beberapa detik. Scan
  interval tetap berjalan sebagai jaring pengaman.
- Clipboard: event berisi jenis data, sampel tersamar, dan aplikasi yang menyalin
  (`origin_app`). Teks clipboard tidak di-hash dan tidak dikirim.
- File yang tidak berubah tidak dibaca ulang tiap siklus. Isi yang berubah di path yang
  sama sekarang dilaporkan lagi (kunci dedup memuat hash).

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
| `data_flow.py` | Hash file, indeks asal, detail USB/share/cloud, Zone.Identifier, notifikasi file system |
| `dlp_service_windows.py` | Wrapper Windows service (pywin32), menjalankan `--daemon` |
| `remote_agent.py` | Kanal remote assist: WS `/ws/dlp/remote/agent`, snapshot/frame/proses/koneksi/chat |
| `consent_ui.py` | Dialog persetujuan, bar merah selama sesi, pemberitahuan akses langsung, pesan operator (tkinter) |
| `panel_tls.py` | Pemeriksaan sertifikat panel dan certificate pin |
| `agent_policy.py` | Kebijakan dari panel: verifikasi tanda tangan, anti-replay, simpan versi terakhir yang valid |
| `scan_limits.py` | Batas scan: timeout per file (tanpa signal, jalan di Windows), batas CPU, prioritas rendah |
| `dlp_detect.py` | Pipeline deteksi 2.6: cakupan, validator, konteks, sampel, skor, dedup, reason code, log keputusan |
| `dlp_document.py` | Ekstraksi dokumen dibatasi (Office, PDF, ODF, RTF, EML, ZIP), tanpa makro, anti zip bomb |
| `cakra_watermark.py` | Watermark layar (CAKRA-68): nama pengguna, PC, tanggal dan jam samar di seluruh layar; task sesi pengguna |
| `cakra_platform.py` | Lapisan OS: nama OS (`X-Cakra-OS`), USB Linux (sysfs, udev) dan macOS (diskutil, CAKRA-86), pengguna aktif, pesan |
| `install-linux.sh` / `install-macos.sh` | Installer Linux (systemd) dan macOS (LaunchDaemon); `macos/` berisi postinstall .pkg dan `build-pkg.sh` |
| `safe_fs.py` | CAKRA-85: operasi file tanpa mengikuti link (dir-fd + `O_NOFOLLOW` di Linux/macOS, handle + `FILE_FLAG_OPEN_REPARSE_POINT` di Windows) untuk karantina, enkripsi, restore |
| `agent_health.py` | CAKRA-85: event kesehatan agent ke panel (`kind: agent_health`): pemindaian USB tidak lengkap, pemindai macet, watermark tidak berjalan |
| `cakra_updater.py` | CAKRA-90: update agen otomatis. Daemon: entri update bertanda tangan, unduh + cek SHA-256, permintaan ke tugas update. Tugas update (root/SYSTEM): bongkar aman, cadangan, installer `--upgrade`, cek sehat 10 menit, pemulihan |
| `malware/` | Deteksi malware fase 1 (CAKRA-79): kontrak detektor, Hash, Defender, Script, Archive, PE static, aggregator, karantina, daftar hash bertanda tangan, pemindai USB. Fase 2 (CAKRA-83): YARA, makro Office, AMSI, folder Unduhan |
| `dlp_config.json` | Konfigurasi (panel_url + token diisi installer) |
| `Install-PythonAgent.ps1` | Installer Windows: copy, dependency, service/task DLP, task clipboard + remote |
| `requirements.txt` | Dependency Python |

## Instal Windows (ringkas)

Prasyarat: Windows 10/11, Python 3.10+ dari python.org dengan opsi "tcl/tk and IDLE"
(bawaan), PowerShell sebagai Administrator.

```powershell
# dari folder hasil ekstrak zip
Set-ExecutionPolicy -Scope Process Bypass -Force
# -Token: token milik PC ini (Pengaturan > Koneksi > Token kirim data); satu token per PC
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

# opsional: pin kunci tanda tangan kebijakan (Pengaturan > Kebijakan di panel)
.\Install-PythonAgent.ps1 -PanelUrl "https://panel.contoh.id" -Token "cakra_dlp_..." `
  -PolicyKeyPin "<64 digit hex>"
```

**Yang tetap di installer** (tidak bisa dari panel): pemasangan pertama, alamat panel
(`-PanelUrl`), token perangkat (`-Token`, `-RemoteToken`), pin TLS (`-TlsPin`), pin kunci
kebijakan (`-PolicyKeyPin`), scheduled task Windows (`-Interval` sebagai bawaan,
`-ConfigRefresh`, `-EnablePrevent`, `-UseTask`/`-UseService`), dan uninstall. Semua
yang lain diatur di panel.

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
# kode dari panel: Pengaturan > Koneksi > token PC ini > Kode uninstall (24 jam, sekali pakai)
.\Install-PythonAgent.ps1 -Uninstall -UninstallCode XXXX-XXXX-XXXX-XXXX
```

## Kode uninstall (CAKRA-66)

Pegawai tidak bisa mencopot agen sendiri. Semua jalur uninstall resmi butuh kode dari panel:

- **Membuat kode (admin).** Pengaturan > Koneksi > tabel *Token terdaftar* > **Kode uninstall** di baris
  token PC itu, pilih alasan. Kode `XXXX-XXXX-XXXX-XXXX` tampil sekali, berlaku 24 jam, sekali pakai,
  hanya untuk PC token itu. Kode baru membatalkan kode lama PC yang sama. Pembuatan tercatat di audit
  (`DLP_UNINSTALL_CODE_ISSUED`, tanpa kodenya). Token bersama (lama) dan token yang belum dipakai PC
  mana pun tidak bisa diberi kode.
- **Memeriksa kode (PC).** `Install-PythonAgent.ps1 -Uninstall` (Administrator) memanggil
  `uninstall_guard.py` sebelum menghapus apa pun. Kode lewat env `CAKRA_UNINSTALL_CODE`, tidak
  di command line. Online: `POST /api/dlp/agent/uninstall` dengan token PC ini; panel memeriksa PC,
  umur, sekali pakai, lalu menghabiskan kodenya. Panel tidak terjangkau: kode dicocokkan dengan daftar
  hash bertanda tangan (`uninstall_payload` di config agen, kunci RS256 yang sama dengan kebijakan
  agen) yang disimpan daemon di `state\uninstall_codes.json`. Daftar itu berisi SHA-256 bergaram per
  PC dari 5 kode berikutnya, bukan kodenya dan bukan rahasia tenant: kode 80 bit acak (HMAC kunci server)
  tidak bisa ditebak dari hash-nya. Pemakaian offline dilaporkan saat PC online lagi.
- **Kode salah, kedaluwarsa, sudah dipakai, atau milik PC lain:** tidak ada yang dihapus (exit 3),
  dicatat di `state\logs\uninstall.log`, dan menjadi event DLP + alert **DLP-TAMPER-001 "Percobaan
  mencopot agen DLP"** di panel (online langsung; offline lewat `state\uninstall_pending.jsonl` yang
  dikirim daemon). Lebih dari 10 percobaan salah per jam per PC: panel menjawab 429.
- **Jalur lain:** `Deploy-PythonVisibility.ps1 -Uninstall -UninstallCode ...` dan
  `python dlp_service_windows.py remove` (dengan env `CAKRA_UNINSTALL_CODE`) memakai pemeriksaan yang
  sama. Agent lama tanpa `uninstall_guard.py` diperiksa dengan salinan dari folder zip.
- **Pengerasan mode user.** Folder agen hanya bisa ditulis SYSTEM dan Administrators (CAKRA-37); sejak
  CAKRA-66 task `CakraDlp*` juga dikunci (`D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;AU)`): pengguna biasa
  bisa melihat tetapi tidak bisa mengubah, mematikan, atau menghapusnya.

**Batas jujur:** administrator lokal tetap bisa menghentikan proses, menghapus task/service dan folder
secara manual. Tanpa driver kernel tidak ada perlindungan diri. Untuk Satsiber: pegawai jangan diberi
hak administrator lokal; dengan itu jalur uninstall resmi tertutup dan setiap percobaan terlihat di panel.

## Update agen otomatis (CAKRA-90, mulai 2.14.0)

Panel: **Pengaturan > Update agen** (hanya superadmin dan admin, semua perubahan di audit
`DLP_AGENT_UPDATE_*`). Admin memilih paket yang sudah ada di `server/web/static/downloads`
(`cakra-dlp-python-X.zip`, `cakra-dlp-linux-X.tar.gz`, `cakra-dlp-macos-X.tar.gz`; berkas `.sha256` di
sampingnya harus cocok), membuat rollout (PC pilot -> departemen -> semua PC; jeda, lanjut, hentikan,
hanya bisa diperluas) dan mengatur jendela pemeliharaan per tenant (bawaan 19:00-06:00 jam PC +
Sabtu/Minggu, atau "segera"; jeda acak per PC, batas KB/detik). Admin panel tidak bisa mengunggah paket.

**Entri bertanda tangan.** Tiap tarik config, PC di dalam rollout menerima `update_payload` /
`update_signature` / `update_pubkey` / `update_key_sha256`: JSON kanonik `kind: agent_update` dengan
tenant, PC, `seq`, `rollout_id`, `action` (`update`/`rollback`), versi, paket per OS (nama, SHA-256,
ukuran), jendela, `issued_at`, `expires_at` (update 60 hari, rollback 7 hari). Ditandatangani kunci
RS256 yang sama dengan kebijakan agen. Agen hanya menerima entri dari kunci yang **sudah** dipercaya
(pin `-PolicyKeyPin`/`--policy-key-pin`, atau kunci kebijakan yang berjalan); tanpa itu entri ditolak
(tidak ada TOFU untuk update). Entri untuk PC lain, tenant lain, `seq` lebih kecil dari yang pernah
diterima (`update.highwater`, di Windows juga HKLM `UpdateHighWater`), kedaluwarsa, atau isi aneh
ditolak dan dilaporkan `state=refused`. Agen < 2.14.0 mengabaikan kunci ini (pasang 2.14.0 sekali manual).

**Alur di PC.**
1. Daemon (root/SYSTEM saja; loop sesi pengguna tidak pernah memasang): versi target berlaku untuk PC ini
   (lebih baru, atau lebih lama hanya dengan `action: rollback`), jendela terbuka, jeda acak lewat ->
   unduh `GET /api/dlp/agent/update/package/<nama>` dengan token PC, TLS dan pin yang sama dengan
   pengiriman event, lanjut dari `.part` (Range), batas kecepatan, cek ruang disk (3x ukuran) -> cek
   ukuran + SHA-256 -> `update/request.json` -> jalankan tugas update. Folder `update/` di samping
   `state/` (Linux `/var/lib/cakra-dlp/update`, macOS `/var/db/cakra-dlp/update`, Windows
   `<TargetDir>\update`) dibuat 0700 milik root/SYSTEM. Unduhan gagal dicoba 3 kali (jeda 15 menit).
2. Tugas update (Linux `cakra-dlp-update.service`, macOS LaunchDaemon `com.cakra.dlp.update`, Windows
   task `CakraDlpUpdate` sebagai SYSTEM, hanya SYSTEM/Administrators yang boleh menjalankan; ketiganya
   juga jalan saat boot): `cakra_updater.py --config <cfg> --run`. Cek ulang SHA-256 dan lokasi paket,
   bongkar aman (tanpa path absolut, `..`, symlink, hardlink, device; maks 5000 file / 600 MB), paket
   wajib berisi `dlp_agent.py`, `uninstall_guard.py`, `cakra_updater.py`, installer OS dan
   `dlp_config.json` dengan versi yang sama, cadangkan program yang berjalan ke `update/previous`, lalu
   jalankan installer paket baru dalam mode upgrade.
3. Mode upgrade installer (`install-linux.sh --upgrade`, `install-macos.sh --upgrade`,
   `Install-PythonAgent.ps1 -Upgrade`): hanya mengganti file program, mengganti `agent_version` di config
   (`cakra_updater.py --set-version`), menulis ulang `integrity.json`, memastikan tugas update ada, lalu
   menjalankan ulang service. Config, token, pin, state, venv, unit sesi dan task tidak disentuh; tidak
   butuh kode uninstall dan **tidak pernah mencopot agen** (gabungan dengan `--uninstall` ditolak). pip
   hanya bila `requirements.txt` berubah.
4. Agen baru menulis `update/health.json` setelah tarik config sukses. Tidak ada dalam 10 menit
   (atau installer gagal) -> program lama dipulihkan dari cadangan, `agent_version` dikembalikan, service
   dijalankan ulang, hasil `rolled_back`. PC mati di tengah masa tunggu: tugas boot memberi 10 menit lagi.
   Hasil (`ok`/`failed`/`rolled_back`) dilaporkan lewat header `X-Cakra-Update` +
   `X-Cakra-Update-Detail`; panel mencatatnya dan membuat event kesehatan agen + alert ("Update agen gagal,
   dikembalikan ke versi lama"). `seq` yang gagal tidak dicoba lagi sampai admin mengubah rollout.

**Batas.** Windows: update otomatis hanya untuk Python dan folder agen yang cuma bisa diubah admin (mode
service atau task admin); mode `-AllowPerUser` tidak mendapat task update. Pemulihan mengembalikan file
program, bukan paket pip di venv. Jam PC yang sangat salah membuat entri dianggap kedaluwarsa / dari masa
depan. `"auto_update": false` di `dlp_config.json` mematikan updater di PC itu.
## Banyak PC: kode pendaftaran (CAKRA-91)

Untuk ratusan PC, admin membuat **kode pendaftaran** di panel (Pengaturan > Koneksi >
Kode pendaftaran: nama, jumlah PC, berlaku 1-90 hari (bawaan 7), departemen dan
gelombang rilis opsional, token Remote Assist ikut atau tidak). Installer menerima kode
itu sebagai ganti token; PC mendaftar sendiri dan menerima token PC-nya:

```powershell
$env:CAKRA_ENROLL_CODE = "CKE-....."
.\Install-PythonAgent.ps1 -PanelUrl "https://panel" -PolicyKeyPin "<64 hex>"
```
```bash
sudo CAKRA_ENROLL_CODE="CKE-....." ./install-linux.sh --panel-url https://panel --policy-key-pin <64 hex>
sudo CAKRA_ENROLL_CODE="CKE-....." ./install-macos.sh --panel-url https://panel --policy-key-pin <64 hex>
```

- Pendaftaran berjalan lewat `panel_check.py --enroll` (TLS, pin dan proxy sama dengan
  agent) **sebelum** PC diubah. Gagal (kode salah, kedaluwarsa, dicabut, kuota habis,
  PC sudah terdaftar) = installer berhenti dengan pesan panel, PC tidak diubah.
- Token hasil pendaftaran ditulis ke config persis seperti `-Token` / `-RemoteToken`.
  Tidak pernah tampil di layar atau log.
- Kunci instalasi acak (`%ProgramData%\CakraDlp\enroll.key` di Windows,
  `/etc/cakra-dlp/enroll.key` di Linux/Mac, hanya root/admin) dikirim bersama kode.
  Installer yang diulang di PC yang sama memakai kunci yang sama: tokennya diganti
  tanpa izin admin dan tanpa memakai kuota lagi. Uninstall resmi menghapus kunci ini,
  jadi PC yang dipasang ulang sesudahnya perlu **Izinkan daftar ulang** dari admin.
- PC lain dengan nama yang sudah punya token ditolak (409), kecuali admin menekan
  **Izinkan daftar ulang** di baris token itu (berlaku 3 hari); token lama lalu dicabut.
- Paket .pkg Mac: `ENROLL_CODE=CKE-...` di `cakra-dlp.conf` sebagai ganti `TOKEN=`.
- Mac tidak menerima token Remote Assist dari kode (Mac belum punya Remote Assist).
- Kode uninstall (CAKRA-66) berlaku untuk PC yang mendaftar dengan kode, sama seperti PC lain.
- Skrip GPO, Intune/SCCM, Ansible dan Jamf: `deploy/mass-install/`.

## Deteksi malware (CAKRA-79, fase 1)

USB dicolok -> agent memindai volumenya -> file berbahaya dikarantina -> alert di panel (daftar alert
DLP dan angka Malware di Dashboard). File tidak pernah diunggah; yang dikirim hanya hash, nama file,
alasan, dan hasil tiap detektor.

| Detektor | Apa yang dinilai |
|---|---|
| `hash` | daftar blokir/izin dari panel (bertanda tangan) + file uji EICAR bawaan |
| `defender` | Microsoft Defender: `MpCmdRun.exe -Scan -ScanType 3 -File <path> -DisableRemediation` dan event 1116/1117 (`wevtutil`). Defender mati atau tidak ada = `unknown` dengan alasan, detektor lain tetap jalan |
| `script` | ps1/js/vbs/hta/lnk/bat/cmd, base64 didekode lalu dipindai ulang |
| `archive` | zip/tar/gz/ISO, dibatasi jumlah entri, ukuran, kedalaman; isi tiap entri dinilai lagi; terenkripsi dari USB/email = suspicious |
| `pe_static` | entropi section > 7.0, trio import injeksi, ada/tidaknya tanda tangan digital |

Verdict akhir dari `malware/aggregator.py` (bagian 5 desain): malicious dengan confidence >= 0.8, atau
>= 2 suspicious dari detektor berbeda = malicious; program dari USB/email yang tetap unknown =
suspicious (fail-closed). malicious: karantina + alert + popup; suspicious: alert + popup.

Karantina: `<state>\quarantine\` (hanya SYSTEM dan Administrators). Daftar dan pulihkan (admin, di PC itu):

    python -m malware.quarantine --state "C:\Program Files\CakraDlpAgent\state" --list
    python -m malware.quarantine --state "C:\Program Files\CakraDlpAgent\state" --restore <id>

CAKRA-85 (temuan CAKRA-82 N1-N3): agent berjalan sebagai root/SYSTEM di folder milik pengguna, jadi
karantina, enkripsi kebijakan (`cakra_encrypt.py`), blokir/enkripsi lama di `dlp_agent.py` dan
restore bekerja lewat handle (`safe_fs.py`), bukan lewat path: symlink/junction milik pengguna di
path ditolak (symlink milik root seperti `/home -> /data/home` tetap diikuti), file khusus (FIFO,
device) ditolak tanpa menunggu, file dihapus lewat handle/dir-fd yang sama dengan yang disalin,
file baru dibuat dengan nama acak (`O_EXCL` / `CREATE_NEW`) dan diberi nama akhir tanpa menimpa.
Restore menulis hanya ke folder asal (atau `--to`), menolak bila folder itu atau nama tujuannya link,
dan di Linux mengembalikan pemilik dan mode file asli. Batas pemindaian yang tercapai (jumlah file,
kedalaman, waktu, file terlalu besar, arsip terlalu besar) dikirim ke panel sebagai event
"Pemindaian virus USB tidak lengkap"; program dari USB di atas `max_file_mb` tetap di-hash dan
dicek antivirus, lalu dianggap mencurigakan (fail-closed). Pemindai yang macet lebih dari ~13 menit
dilaporkan ("Pemindaian virus macet") dan diganti pemindai baru (`agent_health.py`).

Pindai manual: `python dlp_agent.py --config dlp_config.json --malware-scan E:\`. Pengaturan di kunci
`malware` pada `dlp_config.json`; saklar `enabled` dan `quarantine` juga bisa diatur dari panel
(Pengaturan > Malware). Tes: `python agent/python/tests/test_malware.py`.

## Deteksi malware fase 2 (CAKRA-83)

| Modul | Isi |
|---|---|
| `malware/yara_detector.py` + `yara_default.yar` | Aturan YARA: set bawaan Cakra (EICAR, PowerShell download cradle / `-EncodedCommand`, webshell PHP/ASPX/JSP, pola pencuri kata sandi, catatan tebusan, LNK ke PowerShell/mshta) plus file aturan dari panel. Dikompilasi sekali per perubahan, satu namespace per file, `include` ditolak; file yang gagal dikompilasi dibuang dan dilaporkan, sisanya tetap jalan. `meta.severity` high -> berbahaya, medium -> mencurigakan. Maks 50 MB per file, timeout YARA 4 detik |
| `malware/macro_detector.py` | Makro VBA di doc/dot/xls/xlt/ppt dan docm/xlsm/pptm/xlsb (`vbaProject.bin`). Pembaca OLE (MS-CFB) dan dekompresi VBA (MS-OVBA) murni Python, tanpa olefile/oletools. Auto-run (AutoOpen, Document_Open, Workbook_Open, ...) + panggilan berbahaya (Shell, WScript.Shell, URLDownloadToFile, PowerShell, XMLHTTP, ADODB.Stream, API Win32) -> berbahaya; makro biasa -> mencurigakan rendah; dokumen terenkripsi / VBA tak terbaca -> unknown (uninspectable). Belum: makro Excel 4.0 (XLM), VBA di dalam `.ppt` biner (hanya "ada makro"), VBA stomping (p-code) |
| `malware/amsi.py` | AMSI Windows lewat `ctypes` (`amsi.dll`: AmsiInitialize/AmsiOpenSession/AmsiScanBuffer) untuk file skrip (ps1 js vbs bat hta wsf, maks 2 MB, dikirim sebagai UTF-16). Tidak butuh DLL native. `AMSI_RESULT_DETECTED` -> berbahaya. Mati di Linux. Batas: hanya file di disk, bukan kode fileless saat jalan |
| `malware/folders.py` | Folder Unduhan semua profil (`C:\Users\*\Downloads`, `/home/*/Downloads`), folder tambahan dari panel (`~\Desktop` = di tiap profil, `%VAR%` diperluas), Mark-of-the-Web (`Zone.Identifier`, ZoneId >= 3 = dari internet, HostUrl ikut di event), pembatas laju, polling bila watchdog tidak ada |

Alur per file: Hash -> YARA, Script, Macro, AMSI, PE static -> Defender/ClamAV dan Archive (dilewati bila
sudah ada hasil berbahaya >= 0.9) -> aggregator. Ada batas waktu total per file (`file_budget_seconds`, 15).
File di folder PC (bukan USB) melewati pembatas laju (`folder_files_per_minute`, 60; sisanya antre maks
2000), batas ukuran (`folder_max_file_mb`, 64), dan file unduhan yang belum selesai (.crdownload/.part)
dilewati. Event malware membawa `fired` (detektor yang menandai) dan `source_url` (dari Mark-of-the-Web).

Dari panel (payload bertanda tangan yang sama, kunci baru diabaikan agen 2.9-2.11): `settings.downloads`,
`macro`, `amsi`, `folders`, dan `yara` (`rules` yang aktif + `disabled_defaults`). Agen mengirim
`X-Cakra-Malware-Delta: 1`; panel lalu menjawab `malware_unchanged` tanpa payload selama versi PC sudah
terbaru. Header status: `X-Cakra-Malware-Yara` (`missing`, `off`, `on:<n>[,err:<n>]`), `X-Cakra-Malware-Amsi`.

**yara-python** opsional. Wheel resmi ada di PyPI untuk Windows (win_amd64, win32) dan Linux (manylinux
x86_64/aarch64), Python 3.8 sampai 3.13; belum ada untuk Python 3.14. **CAKRA-93:** bila yara-python tidak bisa
dipasang, installer Windows, Linux dan macOS memasang **YARA-X** (`yara-x`, satu wheel abi3 untuk Python 3.9+ di
Windows, Linux dan macOS). Agen memakai yara-python bila ada, selain itu YARA-X lewat antarmuka yang sama
(`malware/yara_detector.py`, kelas `YaraX`): namespace per file panel, `include` selalu ditolak, metadata
severity dan tag terbaca. Upgrade otomatis (CAKRA-90) memasang YARA-X di PC yang belum punya mesin YARA.
Panel memeriksa aturan yang diunggah dengan yara-python **dan** YARA-X (bila ada di server), karena YARA-X sedikit
lebih ketat untuk beberapa aturan lama. Keduanya gagal dipasang = instalasi tetap lanjut, aturan YARA mati,
`--doctor` menulis WARN `malware:yara`, kolom YARA di panel "tidak terpasang", detektor lain tetap jalan.
Dengan `requirements-hashes.txt` paket ini harus ada di file hash itu supaya terpasang.
Tes: `python agent/python/tests/test_cakra83_malware.py` (contoh OLE/OOXML dibuat di tes; tes YARA asli
berjalan dengan yara-python atau YARA-X, dilewati bila keduanya tidak ada).

**Belum ada:** BehaviorDetector, LineageDetector lintas host, verifikasi rantai sertifikat Authenticode,
format rar/7z/cab, AMSI untuk kode fileless (butuh provider DLL di tiap script host).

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

### Uji kebijakan dari panel (Windows, 2.5.0)

1. Pasang paket 2.5.0 dengan installer seperti biasa (token channel `endpoint`).
2. Panel, sebagai admin: **Pengaturan > Kebijakan**. Tabel "PC dan versi kebijakan"
   menampilkan PC ini dengan status *file lokal* setelah tarikan config pertama
   (paling lama `-ConfigRefresh`, bawaan 5 menit).
3. Isi "Folder dipantau" dengan `C:\UjiPanel` (buat foldernya), simpan. Versi naik.
4. Tunggu satu interval config. Di PC:
   `Get-Content "$env:LOCALAPPDATA\CakraDlp\state\policy.json"` (mode task tanpa admin)
   atau `C:\Program Files\CakraDlpAgent\state\policy.json` berisi versi baru. Salin
   file berisi NIK uji ke `C:\UjiPanel`: event muncul di DLP > Alur Data. File yang sama
   di `Documents` (folder lama) tidak lagi dipindai sebagai folder di PC.
5. Pada tarikan berikutnya status PC menjadi *terbaru* di Pengaturan dan Dashboard.
6. Matikan saluran Clipboard, simpan, tunggu satu interval: salin teks NIK; tidak ada
   event clipboard baru.
7. Tambahkan `C:\UjiPanel\Publik` ke "Folder dikecualikan": file NIK di sana tidak
   dilaporkan.
8. Uji tolak: cabut jaringan PC lalu restart task `CakraDlpAgentSystem`: agent tetap
   memakai folder `C:\UjiPanel` (log daemon: `kebijakan panel : versi N (applied)`).
9. Uji pin: pasang ulang dengan `-PolicyKeyPin 0000…0000` (64 nol). Log daemon:
   `[policy] DITOLAK: kunci panel berbeda...`; Pengaturan menandai PC *ditolak*.
   Pasang ulang dengan pin yang benar (ditampilkan di Pengaturan > Kebijakan).
10. Agent lama (2.4.0) di PC lain tetap berjalan dengan `dlp_config.json`-nya dan tidak
    muncul di tabel versi kebijakan.

### Uji asal dan tujuan data (Windows, 2.4.0)

Pakai data buatan saja.

1. Buat `Documents\nasabah.csv` berisi baris NIK uji di atas. Tunggu satu siklus (atau
   `py dlp_agent.py --endpoint`). Event `local` tampil di DLP, tab Alur Data.
2. Colok USB, salin file itu ke USB. Dalam beberapa detik (daemon dengan watchdog) atau
   paling lambat satu interval: event `removable` dengan arah **keluar**, asal
   `Documents\nasabah.csv`, tujuan `LABEL (Model) (SN ...)`. Cek nomor seri dengan
   `Get-CimInstance Win32_DiskDrive | Select Model,SerialNumber`.
3. Salin lalu hapus lagi dalam 5 detik: event tetap ada (butuh `watchdog`; cek
   `py -c "import watchdog"`).
4. Salin file lain dari USB ke `Documents`: arah **masuk**, asal USB.
5. Unduh file CSV uji lewat browser ke `Downloads`: asal **web** dengan alamat unduhan
   tanpa query string. Cek stream: `Get-Content file.csv -Stream Zone.Identifier`.
6. Salin ke `OneDrive` pribadi dan ke `OneDrive - <Organisasi>`: penyedia `OneDrive
   Personal` / `OneDrive Business` dan akunnya. Ulangi untuk Google Drive dan Dropbox.
7. Salin ke share `\\server\share` atau drive yang di-map: tujuan `\\server\share`.
8. Salin NIK ke clipboard dari Excel: event clipboard dengan sampel tersamar dan
   aplikasi `EXCEL.EXE`, tanpa NIK utuh.
9. `state\origin_index.json` ada dan tidak bisa dibaca pengguna biasa (hak akses folder
   `state` dari installer).

## Vektor dan perilaku

| Vektor | Detect | Prevent (jika destination diizinkan server & temuan kuat) |
|---|---|---|
| clipboard | lapor | clipboard dikosongkan + popup (CAKRA-81) |
| removable | lapor | USB write-protect via registry (butuh admin); atau **Enkripsi** (`.cakra`) |
| print | lapor | job print dibatalkan + popup (CAKRA-81; pywin32) |
| cloud | lapor | karantina file; atau **Enkripsi** |
| network | lapor | karantina file; atau **Enkripsi** |
| local | lapor | **Enkripsi** bila dipilih di kebijakan |
| chatapp | lapor | WhatsApp Desktop / Zoom: clipboard dikosongkan sebelum ditempel, salinan di folder kiriman dikarantina (CAKRA-67; Linux: CAKRA-87) |

Prevent hanya aktif bila:
- `mode` dari server = `prevent`, dan
- `dest_type` ada di `prevent_destinations` server, dan
- skor temuan >= `confidence_strong` (bawaan 0.97, temuan "kuat"), dan
- bukan mode audit (`audit_mode` / `audit_hosts`), dan
- installer dijalankan dengan `-EnablePrevent` (task memakai `--prevent`; service
  memakai `CAKRA_DLP_PREVENT=1`) atau CLI `--prevent`.
Tanpa itu, agent hanya melapor (default aman).

### Enkripsi, cegah salin dan cegah cetak (CAKRA-81)

Opt-in dari Pengaturan > Kebijakan (mode DLP tetap `detect` sampai *Blokir aktif* dinyalakan):

- **Enkripsi**: pilih *Enkripsi (mode prevent)* untuk USB / cloud / folder jaringan / folder di PC dan
  centang label (Rahasia, Internal). File sensitif diganti `<nama>.cakra` di folder yang sama, salinan
  jelas dihapus; event `action=encrypt`. Agent hanya memegang kunci publik tenant (RSA-3072 di kebijakan
  bertanda tangan), jadi PC tidak bisa membuka file. Admin membuka lewat panel (kartu *File
  terenkripsi*) atau `python -m server.core.dlp_encrypt decrypt --tenant T IN.cakra OUT` di server;
  tiap pembukaan masuk audit. Format dan kunci: `cakra_encrypt.py` (agent), `dlp_encrypt.py` (server).
  Panel yang belum mengirim kunci: file tidak diubah, dilaporkan saja.
- **Clipboard**: dicegah bila `clipboard` ada di daftar Blokir. Task `CakraDlpAgentClipboardWatch`
  (sesi pengguna, 2 detik, hanya saat clipboard berubah) mengosongkan clipboard dan menampilkan popup.
  Butuh `-EnablePrevent`. Hanya clipboard di sesi pengguna yang bisa dilihat; service SYSTEM tidak.
- **Cetak**: dicegah bila `print` ada di daftar Blokir. Daemon menahan job baru, memeriksa spool, lalu
  membatalkan (popup) atau melanjutkan. Tanpa syarat prevent, job print tidak disentuh sama sekali.
  Catatan: ini setelah job masuk spool; filter driver native belum ada.
- Uji di Windows: `Test-DlpEncryptCopyPrint.ps1 -Test All -UsbDrive E:`.

### Aplikasi chat desktop: WhatsApp Desktop dan Zoom (CAKRA-67)

Tujuan sendiri di Pengaturan > Kebijakan: *Aplikasi chat (WhatsApp, Zoom)* dengan pilihan Blokir,
Laporkan (bawaan), Hanya catat di PC, atau Tidak dipantau, plus daftar nama program
(`WhatsApp.exe`, `WhatsApp.Root.exe`, `Zoom.exe`; tambah `Telegram.exe`, `ms-teams.exe` dsb. tanpa
mengubah kode). Disimpan di kunci kebijakan `chat_apps`, bukan di `prevent_destinations`, supaya
agent 2.9.0 ke bawah tetap menerima kebijakan. Event: `dest_type=chatapp`, `destination` = nama
aplikasi ("WhatsApp Desktop", "Zoom").

Berjalan di task `CakraDlpAgentClipboardWatch` (sesi pengguna), modul `chat_guard.py`. Linux (CAKRA-87):
unit `cakra-dlp-clipboard`, nama program Linux dipetakan ke nama aplikasi yang sama (`zoom` -> Zoom,
`whatsapp-for-linux`/`zapzap` -> WhatsApp Desktop, `telegram-desktop` -> Telegram); lihat "Sesi desktop Linux".

| Sumber | Yang dilihat | Blokir |
|---|---|---|
| clipboard | jendela aktif = aplikasi chat dan clipboard berisi teks/file sensitif (dicek tiap 0,25 detik) | clipboard dikosongkan + popup "Tempel ke ... diblokir", event `block` |
| cache | file baru di folder kiriman aplikasi (WhatsApp `LocalState\shared\transfers`, `Documents\Zoom`, dll.) | salinan dipindah ke karantina + popup, event `block` |
| open | file dokumen yang sedang dibuka proses aplikasi chat (lampiran, drag-drop) | **tidak bisa**: file asli pengguna tidak diubah; popup peringatan, event `report` |

Batas yang jujur:
- Pesan yang diketik di dalam aplikasi tidak bisa diblokir per pesan; aplikasinya mengenkripsi sendiri.
- Drag-drop file ke jendela chat tidak bisa dicegat dari mode pengguna (butuh DLL yang disuntikkan ke
  proses aplikasi atau driver filter). Agent baru melihatnya setelah aplikasi membuka file
  (sumber *open* / *cache*), jadi unggahan itu dilaporkan, bukan dicegah.
- Clipboard: polling 0,25 detik. Pengguna yang menempel kurang dari itu setelah pindah jendela bisa lolos.
- Folder kiriman: lokasi bawaan bisa berubah antar versi aplikasi. Tambah folder lain di
  `dlp_config.json` lokal: `"chat_app_folders": {"WhatsApp Desktop": ["D:\\WA"]}`.
- File lama di folder kiriman (lebih dari 1 jam saat agent mulai) tidak dilaporkan ulang.
- Blokir butuh mode prevent (*Blokir aktif*), `-EnablePrevent`, bukan mode audit, dan temuan kuat,
  sama seperti tujuan lain. Label: `endpoint_control.block_chatapp_for_labels` (Rahasia, Internal).
### Watermark layar (CAKRA-68)

Nama pengguna, nama PC, tanggal dan jam tampil samar dan miring di seluruh layar, supaya foto layar
bisa dilacak ke orang dan PC-nya. Linux (CAKRA-87): unit `cakra-dlp-watermark`, hanya sesi X11; Wayland
melapor `unsupported` (lihat "Sesi desktop Linux"). Bawaan **mati**; dinyalakan di Pengaturan > Kebijakan > kartu
*Watermark layar* (lalu **Simpan watermark**). Kartu ini butuh kebijakan agent PC yang sudah pernah
disimpan, karena watermark adalah satu kunci (`watermark`) di kebijakan bertanda tangan yang sama.

- **Pengaturan**: berlaku untuk semua PC, departemen tertentu (PC dimasukkan ke departemen di tab
  Kontrol USB), atau PC tertentu; teks dengan isian `{nama}` (nama tampilan Windows, cadangan akun
  login), `{user}`, `{pc}`, `{domain}`, `{tanggal}` (`19-12-2026`), `{jam}` (`08:05`), `{unit}`
  (departemen); wajib ada `{nama}` atau `{user}`. Kepekatan 3-40 %, ukuran huruf 10-48 pt, sudut -90
  sampai 90 derajat (positif = naik ke kanan), kerapatan 1 (jarang) sampai 5 (rapat). NIK karyawan
  belum ada sumbernya di agent.
- **Departemen**: agent tidak tahu departemennya sendiri, jadi panel menerjemahkannya ke daftar PC
  (`targets`, ikut ditandatangani). PC yang dipindah departemen membuat panel menerbitkan versi
  kebijakan baru otomatis (aktor `sistem:watermark`) pada tarikan config berikutnya.
- **Agent**: task **CakraDlpWatermark** (`pythonw cakra_watermark.py --config config-user.json`, sesi
  pengguna, diulang tiap 1 menit; satu proses per sesi lewat mutex) menarik kebijakan sendiri tiap
  2 menit ke `state\watermark\` (tanda versi terpisah dari daemon). Per monitor satu jendela layered
  (`WS_EX_LAYERED|TRANSPARENT|TOPMOST|TOOLWINDOW|NOACTIVATE`): tembus klik, tidak di taskbar/Alt-Tab,
  tidak mengambil fokus, per-monitor DPI aware. Jam diperbarui tiap menit; monitor ditambah/dicabut,
  jendela ditutup atau disembunyikan proses lain: dibuat ulang dalam 2 detik. Proses dimatikan: task
  menjalankannya lagi dalam 1 menit. Panel tidak terjangkau: pengaturan terakhir yang valid tetap.
- **Remote Assist**: watermark ikut terlihat di tampilan operator dan rekaman (operator melihat yang
  dilihat pengguna). Klik dan ketikan operator tetap sampai ke aplikasi karena jendelanya tembus klik.
- **Status ke panel**: header `X-Cakra-Watermark` (`on`/`off`/`error`) dan
  `X-Cakra-Watermark-Detail` (`screens=2`, alasan mati, atau galat) di config pull task ini; panel
  menampilkannya di tabel kartu Watermark layar ("tidak melapor" setelah 15 menit tanpa laporan).
  Log: `%LOCALAPPDATA%\CakraDlp\state\watermark\watermark.log`.
- **Batas**: pengguna biasa bisa mematikan prosesnya (kembali dalam 1 menit) dan foto tetap bisa
  dipotong/diedit; watermark mempersulit, bukan mencegah. CAKRA-85: status di atas dilaporkan proses
  milik pengguna sendiri, jadi service (SYSTEM) juga memeriksa proses overlay di sesi pengguna aktif
  (`OverlayGuard`); hilang lebih dari 3 menit = event "Watermark layar tidak berjalan" (severity
  medium) ke DLP Events. Service hanya melihat prosesnya: proses palsu bernama sama atau jendela yang
  ditutupi tidak terdeteksi. Aplikasi layar penuh eksklusif (game, beberapa
  pemutar video) bisa menutupinya.
- Cek cepat: `python cakra_watermark.py --config "%LOCALAPPDATA%\CakraDlp\config-user.json" --status`
  (cetak versi kebijakan dan teks yang akan tampil), `--preview "{nama} {pc} {jam}" --seconds 20`
  (tampilkan tanpa panel). Uji lengkap: `Test-DlpWatermark.ps1`.

## Remote assist

Linux (CAKRA-87): unit `cakra-dlp-remote` di sesi pengguna, hanya X11 dan dengan `python3-tk`; lihat
bagian "Sesi desktop Linux".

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
- `prevent_destinations` / `report_destinations` menentukan aksi. Tujuan yang tidak ada
  di kedua daftar hanya dicatat di PC, tidak dikirim.
- Kebijakan bertanda tangan (`policy_version`, `policy_payload`, `policy_signature`,
  `policy_pubkey`, `policy_key_sha256`, 2.5.0): lihat perubahan 2.5.0 di atas. Nilainya
  menimpa `watch_paths`, `cloud_paths`, `network_paths` (bila daftar di panel tidak
  kosong), `allowed_paths`, `file_extensions_to_scan`, `max_file_mb`, saluran aktif dan
  interval scan. Header yang dikirim agent: `X-Cakra-Host`, `X-Cakra-Agent-Version`,
  `X-Cakra-Policy-Version`, `X-Cakra-Policy-State` (`local`, `applied`, `rejected`),
  `X-Cakra-Policy-Error`.
- Kunci panel di-pin: `policy_key_sha256` di config, atau kunci dari kebijakan pertama
  yang diterima. Versi dan kunci tertinggi juga dicatat di luar `state\policy.json`
  (registry `HKLM\SOFTWARE\CakraDlp\PolicyHighWater` + file `policy.highwater` di
  folder agent), jadi menghapus `policy.json` TIDAK lagi mereset kunci atau versi.
  Catatan itu hanya berlaku untuk panel (`panel_url`) dan pin yang sama: setelah kunci
  panel diganti, pasang ulang dengan `-PolicyKeyPin` baru; pindah ke panel lain cukup
  pasang ulang dengan `-PanelUrl` baru. `-Uninstall` menghapus catatan itu.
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

Setiap event masuk `state/queue.jsonl` dulu, lalu dikirim. Antrean bertahan saat agent
atau PC restart, dan scan tetap berjalan selama panel tidak terjangkau.

- Batas: `queue_max_events` (bawaan 50000) dan `queue_max_mb` (bawaan 20). Bila penuh,
  event terlama dibuang dan dihitung (`dropped` di `state/shipper_state.json`).
- Gagal kirim: coba lagi dengan jeda 5, 10, 20 ... detik, maksimal 15 menit, dengan
  jitter 50-100 % supaya PC tidak menyerbu panel bersamaan. `Retry-After` dari panel
  (429/503) dipatuhi sampai 1 jam. Selama jeda, `flush()` tidak membuka koneksi.
- Idempoten: setiap event membawa `event_id`; event tanpa `event_id` diberi sha256 dari
  JSON kanoniknya. `event_id` yang sudah diterima panel disimpan (20000 terakhir,
  `ack_ids_max`) dan tidak pernah dikirim lagi, juga setelah restart. Batch yang dikirim
  ulang setelah timeout aman karena panel juga dedup pada `event_id`.
- Panel menolak batch (400/413/422): batch diperkecil; satu event yang tetap ditolak
  dibuang supaya antrean tidak macet (`rejected` di state).
- `decision_stats` (jumlah per reason code) digabung dan ikut batch berikutnya. Tanpa
  event baru, statistik dikirim sendiri paling cepat tiap `stats_flush_seconds` (900).

Dedup deteksi `state/dedup2.json` (2.6.0) mencegah event yang sama (isi + aktivitas + tujuan)
terkirim berulang dalam satu jendela `dedup_window_seconds`. `state/dedup.json` dan
`dedup_hours` dari versi lama hanya dibaca saat upgrade.

## Perilaku saat error

Bawaan untuk semua aktivitas (clipboard, USB, printer, cloud, folder jaringan, folder di
PC): **fail-open**. Error di agent tidak pernah memblokir pengguna; file yang gagal
diperiksa dilewati dan dicatat dengan reason code.

| Kejadian | Perilaku |
|---|---|
| Panel mati / jaringan putus | Event tetap antre, scan jalan terus, dikirim saat panel kembali |
| Antrean penuh | Event terlama dibuang dan dihitung |
| File lebih besar dari `max_file_mb` | Dilewati (`FILE_TOO_LARGE`) |
| Baca file lebih dari `per_file_timeout_seconds` (bawaan 10) | Dilewati (`FILE_TIMEOUT`); pembacaan yang macet ditinggal di latar, paling banyak 4 sekaligus; di atas itu file dilewati dengan `SCAN_ABANDONED` sampai ada yang selesai (CAKRA-40) |
| Pembaca file error | Dilewati (`SCAN_ERROR_FAIL_OPEN`) |
| CPU agent di atas `cpu_max_percent` (bawaan 25 % dari satu core) | Scan diperlambat (jeda antar file), tidak berhenti |
| State/antrean tidak bisa ditulis | Dicatat di log, agent jalan terus |

Di Windows daemon berjalan dengan prioritas *below normal* (lewat `psutil`; tanpa
`psutil` prioritas tidak diubah). Kebijakan panel boleh mengubah perilaku per aktivitas
(`fail_mode`), tetapi bawaannya tetap open.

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
  "queue_max_events": 50000,
  "per_file_timeout_seconds": 10,
  "cpu_max_percent": 25,
  "agent_state_dir": "./state",
  "watch_paths": ["./data"],
  "cloud_paths": [],
  "network_paths": [],
  "realtime_watch": true,
  "watch_settle_seconds": 1.5,
  "origin_index_max": 20000
}
```

Kunci baru di 2.4.0 dan 2.5.0 (`policy_key_sha256`) opsional; config lama tetap berjalan
dengan nilai bawaan. Nilai folder, jenis file, ukuran dan saluran di file ini hanya
berlaku selama panel belum menyimpan kebijakan.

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
  `python-pptx` dan `xlrd` (opsional) untuk `.pptx/.xls`. Tanpa itu file tersebut
  dilewati dengan reason `EXTRACT_UNSUPPORTED` (bukan error). `.docx` tetap terbaca
  tanpa python-docx (XML langsung).
- `watchdog` dipasang installer. Daemon memakainya untuk bereaksi dalam beberapa detik
  (ReadDirectoryChangesW). Tanpa paket itu daemon hanya memakai scan interval.
  Matikan dengan `"realtime_watch": false`.
- Indeks asal (`state/origin_index.json`) menyimpan hash, path, dan waktu, paling banyak
  `origin_index_max` file (bawaan 20000, kira-kira 4 MB). Isi file tidak disimpan.
- Daemon (service/task admin) dan task clipboard memakai folder `state` yang berbeda,
  jadi masing-masing punya indeks sendiri. Asal untuk USB, cloud, dan share datang dari
  daemon, yang memindai semua vektor.
- Mail client lokal (Outlook) belum dipantau. Lampiran ke Gmail atau mailbox pribadi
  datang dari gateway email dan ekstensi browser (CAKRA-33).
- Log remote assist: `%LOCALAPPDATA%\CakraDlp\state\remote_agent.log`.
- Zip dibuat dengan `deploy/build-python-agent-bundle.py` di repo.
