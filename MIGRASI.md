# CAKRA SIAGA — Migrasi ke VM Baru

Dua cara. Keduanya butuh VM Linux dengan akses internet.

---

## Cara 1 — Zip migrasi (paling mudah, bawa .env + API key)

1. **Di VM lama** — zip sudah dibuat di `~/.local/`:
   ```
   ~/.local/CAKRA SIAGA-bundle-<tanggal>.zip
   ```
   Salin ke VM baru (scp/rsync/USB):
   ```bash
   scp ~/.local/CAKRA SIAGA-bundle-*.zip user@VM-BARU:~/
   ```

2. **Di VM baru** — ekstrak & install:
   ```bash
   sudo apt-get update && sudo apt-get install -y unzip   # bila belum ada
   unzip CAKRA SIAGA-bundle-*.zip -d CAKRA SIAGA
   cd CAKRA SIAGA
   sudo bash install.sh
   ```

   `.env` Anda (termasuk semua API key) ikut di dalam zip → langsung jalan,
   tanpa konfigurasi ulang. Installer hanya menyiapkan Docker & menjalankan.

---

## Cara 2 — Install bersih (tanpa .env lama)

```bash
cd CAKRA SIAGA
sudo bash install.sh
```
Installer akan:
- memasang **Docker** + **Compose** bila belum ada,
- **membuat `.env` baru** dengan password & passphrase acak (ditampilkan sekali),
- build image & menjalankan semua service,
- verifikasi dashboard hidup di `http://<IP-VM>:18000/`.

Lalu edit `.env` untuk mengisi API key intel (LeakIX, VirusTotal, dst).

---

## Perintah berguna

| Aksi | Perintah |
|---|---|
| Lihat log | `docker compose logs -f orchestrator` |
| Stop | `docker compose down` |
| Update / restart | `bash update.sh` |
| Hapus semua | `bash uninstall.sh` (tambah `--purge` utk hapus data & .env) |

## Port

| Service | Port host |
|---|---|
| Dashboard / panel | **18000** |
| Lab merah | 8080 |

Buka firewall/security-group untuk port 18000 bila akses dari luar.

> **Catatan keamanan:** `.env` berisi kredensial & API key. Jaga zip migrasi
> seperti menjaga kunci — jangan taruh di tempat publik.
