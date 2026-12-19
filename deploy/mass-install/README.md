# Pasang agen DLP di banyak PC (CAKRA-91)

Skrip siap pakai untuk memasang agen Cakra DLP di ratusan PC dengan **kode
pendaftaran**, tanpa membuat token satu per satu. Penjelasan lengkap (dengan
langkah di panel) ada di Panduan, bab *Pasang di banyak PC*.

Cara kerjanya:

1. Admin membuat kode di panel: **Pengaturan > Koneksi > Kode pendaftaran**
   (nama, jumlah PC, masa berlaku 1-90 hari, departemen dan gelombang rilis
   opsional, token Remote Assist ikut dibuat atau tidak). Kode tampil sekali.
2. Installer dijalankan dengan kode itu (`-EnrollCode`, `--enroll-code`, atau env
   `CAKRA_ENROLL_CODE`). PC mendaftar sendiri ke panel dan menerima token PC-nya
   sendiri (terkunci ke nama PC itu), plus token remote bila kode mengizinkan.
3. PC muncul di **Token terdaftar** dengan nama kodenya. Setelah semua PC
   terpasang, **cabut kodenya**. PC yang sudah terdaftar tetap jalan.

Butuh agen versi 2.14.0 atau lebih baru (versi pertama dengan `-EnrollCode`).

| Berkas | Untuk |
|---|---|
| `gpo-startup.ps1` | Windows, Group Policy: skrip startup komputer (SYSTEM) |
| `intune-install.ps1`, `intune-uninstall.ps1`, `intune-detect.ps1` | Windows, Intune Win32 app (juga SCCM / ConfigMgr) |
| `ansible-cakra-dlp.yml` | Ubuntu 22.04 / 24.04, Ansible |
| `jamf-install.sh` | macOS, Jamf Pro atau MDM lain yang menjalankan skrip root |

Aturan penting:

- Kode tidak pernah ditaruh di baris perintah: skrip membacanya dari berkas
  (`enroll-code.txt`), Ansible Vault, atau parameter Jamf, lalu meneruskannya lewat
  env `CAKRA_ENROLL_CODE`. Token hasil pendaftaran tidak pernah tampil di layar/log.
- PC yang sudah punya token di panel ditolak (HTTP 409). Untuk memasang ulang PC itu:
  **Token terdaftar > Izinkan daftar ulang** (3 hari), lalu jalankan installer lagi;
  token lamanya langsung dicabut. Installer yang diulang di PC yang sama (kunci
  instalasi yang sama) tidak perlu izin dan tidak memakai kuota lagi.
- Kode salah dibatasi per alamat IP (10 per 10 menit), lalu IP itu menunggu.
- Uninstall tetap butuh kode uninstall per PC (CAKRA-66). Uninstall massal
  sengaja tidak bisa.

Uji sintaks yang dipakai saat membuat skrip ini: PowerShell 7 parser
(`[System.Management.Automation.Language.Parser]::ParseFile`) untuk semua `.ps1`,
`ansible-playbook --syntax-check`, `bash -n` dan `shellcheck` untuk `jamf-install.sh`.
