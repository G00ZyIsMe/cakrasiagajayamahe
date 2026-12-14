# Deploy CAKRA SIAGA — Fresh Server, Native, Tanpa ngrok

Runbook ini untuk instalasi **baru** di server Linux yang sudah bisa diakses sebagai
`root`, tanpa membawa database, laporan, kunci SSH, atau `.env` dari mesin lama.

Target yang dipakai:

| Item | Nilai |
|---|---|
| Server | `157.20.159.35` |
| App dir | `/opt/cakra-siaga-live` |
| Port backend | `127.0.0.1:18090` (lokal, HTTP polos) |
| Port publik | nginx TLS (`443`/`8443`) — satu-satunya yang dibuka |
| Service | `cakra-siaga-live` |
| URL | `https://<domain>/` lewat nginx |
| Database | `/opt/cakra-siaga-live/data/garuda.db` — **baru** |
| ngrok | **tidak dipakai** |

Status deploy aktual (2026-12-06): **LIVE** di `http://157.20.159.35:18090/`
(sebelum CAKRA-6; sekarang backend wajib di belakang nginx TLS),
service `cakra-siaga-live` aktif, DB baru `findings=0 alerts=0 servers=0`,
tanpa ngrok. Kredensial ada di `/root/cakra-siaga-live.credentials` (jangan
disalin ke repo).

Prinsipnya:

1. **Jangan copy** `data/`, `reports/`, `.env`, `data/ssh/`, `data/edr_agents/`, atau
   `garuda.db` dari mesin lama.
2. **Jangan jalankan** `install.sh` — itu menyalakan Docker demo stack
   (`portal-data-satuan` yang sengaja rentan + `attack-stream`).
3. **Jangan sentuh** instalasi lama di `/opt/cakra-siaga-current` atau port `18082`.
4. Database baru dibuat otomatis saat service pertama kali start.
5. Aplikasi listen di `127.0.0.1:18090` saja; publik hanya lewat nginx TLS
   (bagian 9). Port 18090 membawa token dalam HTTP polos — jangan dibuka di
   firewall. Tidak ada tunnel.

---

## 0. Ringkasan satu layar

Di mesin lokal:

```bash
cd /home/glorys/.opencode/bin/GarudaOpsec/GarudaOpsec
bash deploy/build-bundle.sh /tmp/opencode/cakra-siaga-live.tar.gz
```

Upload:

```bash
scp /tmp/opencode/cakra-siaga-live.tar.gz root@157.20.159.35:/tmp/
scp deploy/fresh-install.sh root@157.20.159.35:/tmp/
```

Di server:

```bash
ssh root@157.20.159.35
APP_DIR=/opt/cakra-siaga-live PORT=18090 SERVER_IP=157.20.159.35 \
  BUNDLE=/tmp/cakra-siaga-live.tar.gz \
  bash /tmp/fresh-install.sh
```

Setelah selesai:

```bash
cat /root/cakra-siaga-live.credentials
curl -s http://127.0.0.1:18090/api/health
systemctl status cakra-siaga-live --no-pager
```

Pasang nginx TLS (bagian 9), lalu buka:

```
https://<domain>/
```

---

## 1. Preflight

### 1.1 Akses SSH

```bash
ssh -o BatchMode=yes root@157.20.159.35 'id; hostname; cat /etc/os-release | head -3'
```

Harus mengembalikan `uid=0(root)`. Kalau `Permission denied`, pasang public key
operator ke `/root/.ssh/authorized_keys` di server, atau gunakan password root
yang valid. Installer tidak bisa jalan tanpa akses root.

### 1.2 OS dan Python

```bash
cat /etc/os-release
python3 --version
```

Python yang didukung: **3.10 – 3.12**. Demo jalan di 3.10.12 (Ubuntu 22.04),
image Docker juga 3.10 (`server/Dockerfile`, bisa diganti lewat
`--build-arg PYTHON_VERSION=3.12`). Catatan: Python 3.10 sudah EOL
(Oktober 2026) — upgrade demo dan image ke 3.12 **bersamaan**, jangan salah
satu saja. `regex==2026.9.29` sengaja di-pin karena rilis terakhir dengan wheel
cp310; naikkan hanya setelah pindah ke 3.11+.
Kalau `python3 -m venv` belum ada, installer memasang `python3-venv`.

### 1.3 Port

```bash
ss -ltnp | grep -E ':(18090|18082|80|443)\b' || true
```

Port `18090` harus kosong. Port `18082` adalah instalasi lama — jangan dipakai
untuk deploy ini.

### 1.4 Firewall provider

Installer **tidak** membuka port apa pun. Uvicorn bind `127.0.0.1:18090`, jadi
port itu memang tidak boleh dibuka. Di firewall host dan cloud/provider buka:

- TCP `22` — SSH
- TCP `443` (atau `8443`) — nginx TLS

Kalau dulu sempat menjalankan installer lama, tutup lagi:
`ufw delete allow 18090/tcp` / `firewall-cmd --permanent --remove-port=18090/tcp`.

---

## 2. Build bundle bersih di mesin lokal

Jalankan dari root repo:

```bash
cd /home/glorys/.opencode/bin/GarudaOpsec/GarudaOpsec
bash deploy/build-bundle.sh /tmp/opencode/cakra-siaga-live.tar.gz
```

Script menghasilkan:

```
/tmp/opencode/cakra-siaga-live.tar.gz
<sha256>
```

Yang **tidak** ikut:

- `.git/`
- `.venv/`
- `data/` dan seluruh isinya
- `reports/`
- `.env`, `.env.bak-*`
- `*.db`, `*.db-wal`, `*.db-shm`
- `*.log`, `*.pid`
- `__pycache__/`, `*.pyc`
- `CAKRA-SIAGA.md` (dokumen lama berisi kredensial)

Verifikasi manual:

```bash
tar -tzf /tmp/opencode/cakra-siaga-live.tar.gz | grep -E '(^|/)(data|reports|\.env|\.git)(/|$)' \
  && echo 'BUNDLE KOTOR — JANGAN UPLOAD' \
  || echo 'bundle bersih'
```

Ukuran normal sekitar **600–700 KB**. Kalau jauh lebih besar, ada file runtime
yang ikut — periksa ulang.

---

## 3. Upload ke server

```bash
scp /tmp/opencode/cakra-siaga-live.tar.gz root@157.20.159.35:/tmp/
scp /home/glorys/.opencode/bin/GarudaOpsec/GarudaOpsec/deploy/fresh-install.sh \
    root@157.20.159.35:/tmp/
```

Cek checksum di server:

```bash
sha256sum /tmp/cakra-siaga-live.tar.gz
```

Samakan dengan output `build-bundle.sh` di lokal.

---

## 4. Jalankan installer

```bash
ssh root@157.20.159.35
APP_DIR=/opt/cakra-siaga-live \
PORT=18090 \
SERVER_IP=157.20.159.35 \
BUNDLE=/tmp/cakra-siaga-live.tar.gz \
bash /tmp/fresh-install.sh
```

Yang dilakukan installer:

1. `apt-get install` Python, venv, pip, curl, sqlite3, openssl, tar.
2. Membuat user sistem `cakra` (tanpa shell login).
3. Mengekstrak bundle ke `/opt/cakra-siaga-live` — direktori harus kosong.
4. Membuat `.venv` dan memasang `server/requirements.txt`.
5. Membuat `data/`, `reports/`, `data/dlp-spool/` baru.
6. Menulis `.env` baru dengan password admin dan vault acak.
7. Menulis `tools/scope.manifest.json` produksi — hanya `localhost`,
   `127.0.0.1`, dan IP server; bukan `0.0.0.0/1`.
8. Menulis dan menyalakan `cakra-siaga-live.service`.
9. **Tidak** membuka port firewall; uvicorn hanya bind `127.0.0.1`
   (ubah lewat `BIND_HOST=...` hanya kalau tahu risikonya).
10. Health check, login test, lalu menyimpan kredensial ke
    `/root/cakra-siaga-live.credentials`.

Installer **berhenti** kalau:

- `APP_DIR` tidak kosong,
- bundle membawa `data/garuda.db`,
- port `18090` sudah dipakai,
- service tidak sehat setelah 90 detik.

Ambil kredensial:

```bash
cat /root/cakra-siaga-live.credentials
```

Formatnya:

```
URL=http://127.0.0.1:18090/
# Public URL = nginx TLS site (deploy/nginx-cakra-siaga.conf)
HEALTH=http://127.0.0.1:18090/api/health
USER=admin
PASSWORD=<acak>
TOKEN=<token login pertama>
APP_DIR=/opt/cakra-siaga-live
SERVICE=cakra-siaga-live
```

Simpan password itu. File kredensial mode `600`, hanya root.

---

## 5. Verifikasi

### 5.1 Service

```bash
systemctl status cakra-siaga-live --no-pager
journalctl -u cakra-siaga-live -n 50 --no-pager
```

Harus `active (running)`, tanpa traceback.

### 5.2 Health dan mode

```bash
curl -s http://127.0.0.1:18090/api/health | python3 -m json.tool
```

Contoh:

```json
{
  "status": "ok",
  "service": "garuda-opsec",
  "mode": "live",
  "auth_enabled": true
}
```

`mode` harus `live`, bukan `playback`.

### 5.3 Login

```bash
TOK=$(curl -s -X POST http://127.0.0.1:18090/api/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<PASSWORD_DARI_CREDENTIALS>"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')

curl -s http://127.0.0.1:18090/api/state \
  -H "Authorization: Bearer $TOK" | python3 -m json.tool | head -40
```

### 5.4 Bukti database baru

```bash
sqlite3 /opt/cakra-siaga-live/data/garuda.db \
  "SELECT 'findings='||(SELECT COUNT(*) FROM findings)||
          ' alerts='||(SELECT COUNT(*) FROM alerts)||
          ' servers='||(SELECT COUNT(*) FROM servers)||
          ' users='||(SELECT COUNT(*) FROM users);"
```

Harus:

```
findings=0 alerts=0 servers=0 users=2
```

`users=2` adalah `admin` dan `superadmin` yang di-seed dari `.env`.
`audit` boleh berisi beberapa baris startup — itu bukan data lama.

Cek tidak ada file lama:

```bash
find /opt/cakra-siaga-live/data -maxdepth 2 -type f -printf '%p %s\n'
```

Yang boleh ada hanya database baru, `audit.jsonl`, dan direktori runtime yang
dibuat aplikasi. Tidak boleh ada `garuda.db` lama, `vault.enc` lama, atau
`ssh/id_ed25519` lama.

### 5.5 UI

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18090/
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOK" http://127.0.0.1:18090/siem
```

Keduanya `200`.

### 5.6 Dari luar

Dari mesin lain:

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://<domain>/api/health
# harus timeout / refused — backend tidak boleh terjangkau langsung:
curl -s -m 5 -o /dev/null -w '%{http_code}\n' http://157.20.159.35:18090/api/health
```

Kalau HTTPS timeout: nginx belum jalan atau port TLS belum dibuka di firewall
provider. Kalau port 18090 menjawab dari luar: unit masih memakai
`--host 0.0.0.0` (pasang drop-in di bagian 8).

---

## 6. Konfigurasi `.env` yang dipakai

File: `/opt/cakra-siaga-live/.env`, mode `600`, owner `cakra`.

```dotenv
GARUDA_ADMIN_PASSWORD=<acak>
GARUDA_VAULT_PASSPHRASE=<acak>

DATA_DIR=/opt/cakra-siaga-live/data
REPORTS_DIR=/opt/cakra-siaga-live/reports
SSH_DIR=/opt/cakra-siaga-live/data/ssh
DLP_SPOOL_DIR=/opt/cakra-siaga-live/data/dlp-spool

BASE_URL=http://127.0.0.1:18090
SCOPE_MANIFEST=/opt/cakra-siaga-live/tools/scope.manifest.json
SCOPE_STRICT=true
DEMO_MODE=live
GARUDA_SIGMA_DIR=/opt/cakra-siaga-live/rules/sigma

PATROL_INTERVAL=30
PATROL_TIMEOUT=20
JOB_TIMEOUT=300
SANDBOX_DYNAMIC=0
```

Catatan:

- `GARUDA_ADMIN_PASSWORD` kosong = auth mati dan proses menolak start.
- `CAKRA_LEGACY_MODULES` sengaja tidak ada: API modul lama (C2, fleet, EDR,
  radar, hunting, sandbox, sebagian SIEM/SOAR) menjawab 404 dan patrol fleet,
  hunt terjadwal, serta kesehatan sumber SIEM tidak jalan. Isi `1` hanya kalau
  instalasi itu masih butuh modul lama; daftarnya di `server/core/legacy.py`.
- `DEMO_MODE=live` adalah default untuk instalasi baru. Operator masih bisa
  mengganti ke `playback` dari UI; nilai tersimpan di tabel `runtime_settings`.
- `SCOPE_STRICT=true` membuat target di luar manifest ditolak.
- `SANDBOX_DYNAMIC=0` karena service tidak diberi akses Docker socket.
  Sandbox dinamis bisa diaktifkan terpisah kalau memang dibutuhkan.
- API key LLM/intel dibiarkan kosong; fitur terkait akan skip, bukan crash.

---

## 7. Scope manifest produksi

File: `/opt/cakra-siaga-live/tools/scope.manifest.json`

```json
{
  "version": "1.0",
  "issued_to": "CAKRA SIAGA live operator",
  "valid_from": "2026-12-06T00:00:00Z",
  "valid_until": "2027-12-06T23:59:59Z",
  "allowed_targets": [
    { "kind": "host", "value": "localhost" },
    { "kind": "host", "value": "127.0.0.1" },
    { "kind": "host", "value": "157.20.159.35" }
  ],
  "denied_everywhere_else": true,
  "on_violation": "hard-refuse + audit-log entry 'SCOPE_VIOLATION'"
}
```

Tambahkan target hanya kalau memang ada izin:

```json
{ "kind": "host", "value": "10.10.0.5" }
{ "kind": "cidr", "value": "10.10.0.0/24" }
```

Jangan pernah memakai `0.0.0.0/1` di server publik.

---

## 8. systemd unit

File: `/etc/systemd/system/cakra-siaga-live.service`

```ini
[Unit]
Description=CAKRA SIAGA live SOC platform
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=cakra
Group=cakra
WorkingDirectory=/opt/cakra-siaga-live
EnvironmentFile=/opt/cakra-siaga-live/.env
Environment=PYTHONUNBUFFERED=1
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=/opt/cakra-siaga-live/.venv/bin/uvicorn server.app:app --host 127.0.0.1 --port 18090 --proxy-headers --ws-ping-interval 30 --ws-ping-timeout 60 --ws-per-message-deflate false --ws-max-size 25165824 --timeout-keep-alive 30 --timeout-graceful-shutdown 10 --log-config /opt/cakra-siaga-live/deploy/uvicorn-log.json
Restart=always
RestartSec=3
TimeoutStopSec=20
KillSignal=SIGINT
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/cakra-siaga-live/data /opt/cakra-siaga-live/reports
UMask=0077
LimitNOFILE=65535
CapabilityBoundingSet=
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
```

Perintah:

```bash
systemctl daemon-reload
systemctl enable --now cakra-siaga-live
systemctl restart cakra-siaga-live
systemctl stop cakra-siaga-live
journalctl -u cakra-siaga-live -f
```

**Satu worker.** Jangan tambahkan `--workers 2+`; state aplikasi
(rate-limit login, terminal WebSocket, cache) ada di memori. Proses kedua pada
`DATA_DIR` yang sama menolak start: "sudah dipakai proses server lain".

### 8.1 Tuning uvicorn (CAKRA-6)

Flag yang sama dipakai di `deploy/fresh-install.sh`, drop-in
`deploy/systemd/cakra-siaga-live.service.d/uvicorn.conf`, dan `CMD` di
`server/Dockerfile`. Semua sudah dicek ada di uvicorn 0.40.

| Flag | Nilai | Alasan |
|---|---|---|
| `--host` | `127.0.0.1` | Hanya nginx yang publik; port 18090 HTTP polos membawa token (D5). |
| `--proxy-headers` | aktif | IP klien asli dari `X-Forwarded-For` nginx (default trust `127.0.0.1`). |
| `--ws-ping-interval` / `--ws-ping-timeout` | `30` / `60` | Default 20/20 memutus semua WebSocket kalau event loop tersendat >20–40 dtk. 30/60 tetap mendeteksi koneksi mati, tapi lebih sabar. |
| `--ws-per-message-deflate` | `false` | Frame Remote Assist berisi base64 JPEG/PNG yang hampir tidak bisa dikompresi; zlib per dashboard hanya membakar CPU di event loop tunggal (W28). |
| `--ws-max-size` | `25165824` (24 MiB) | `MAX_SNAPSHOT_BYTES` = `MAX_FRAME_BYTES` = 8 MiB biner → ±10,7 MiB setelah base64, plus amplop JSON. 24 MiB memberi ruang ~2× tanpa membuka pintu pesan raksasa. Default 16 MiB bisa memutus snapshot multi-monitor dengan kode 1009 (W16). Kalau batas di `remote_assist.py` dinaikkan, naikkan ini ke ±1,5× batas baru × 4/3. |
| `--timeout-keep-alive` | `30` | Default 5 dtk terlalu pendek di belakang nginx (koneksi upstream sering ditutup lalu dibuka ulang). |
| `--timeout-graceful-shutdown` | `10` | SSE `/api/stream` dan WebSocket tidak pernah selesai sendiri; tanpa batas, restart menunggu sampai systemd `TimeoutStopSec` (20 dtk) lalu SIGKILL. |
| `--log-config` | `deploy/uvicorn-log.json` | Sama dengan log default uvicorn, plus filter `server.log_filters.RedactTokenFilter`: `token=`, `access_token=`, `refresh_token=` di access log dan baris handshake WebSocket jadi `token=***` (W18). |

Tidak dipasang (sengaja): `--limit-concurrency` (SSE + WebSocket dihitung
sebagai koneksi; batas yang salah langsung menolak dashboard dengan 503),
`--workers` (lihat di atas), dan `uvicorn[standard]` (uvloop/httptools) — boleh
dicoba nanti, tapi ubah satu hal per deploy.

Instalasi lama (unit masih `--host 0.0.0.0` atau memakai `bind-local.conf`):

```bash
install -D -m 0644 /opt/cakra-siaga-live/deploy/systemd/cakra-siaga-live.service.d/uvicorn.conf \
  /etc/systemd/system/cakra-siaga-live.service.d/uvicorn.conf
rm -f /etc/systemd/system/cakra-siaga-live.service.d/bind-local.conf
systemctl daemon-reload && systemctl restart cakra-siaga-live
systemctl show cakra-siaga-live -p ExecStart --no-pager
journalctl -u cakra-siaga-live -n 50 --no-pager | grep -c 'token=[^*]' || true   # harus 0 untuk baris baru
```

---

## 9. Tanpa ngrok

Installer tidak memasang dan tidak menjalankan ngrok. Tidak ada `ngrok.yml`,
tidak ada token tunnel, tidak ada port `4040`.

Cek:

```bash
pgrep -af ngrok || echo 'ngrok tidak jalan'
ss -ltnp | grep 4040 || echo 'tidak ada dashboard ngrok'
```

Akses publik **hanya** lewat reverse proxy TLS. Template nginx lengkap:
`deploy/nginx-cakra-siaga.conf` (sesuaikan `server_name`, port `listen`, dan
path sertifikat). Isinya yang wajib:

- `location /ws/`: `proxy_http_version 1.1`, `Upgrade $http_upgrade`,
  `Connection upgrade`, `proxy_read_timeout 3600s`, `proxy_buffering off`.
- `location = /api/stream` (SSE): `proxy_buffering off`,
  `proxy_read_timeout 3600s`.
- `X-Forwarded-For` / `X-Forwarded-Proto` supaya `--proxy-headers` bekerja.
- `client_max_body_size 64m`.
- **Access log tanpa query string.** Format bawaan nginx (`combined`) memakai
  `$request`, yang ikut mencatat `?token=...` dari `/api/stream`, `/ws/...`,
  dan link unduhan. Template memakai `log_format cakra_noargs` dengan `$uri`
  (tanpa argumen) dan tanpa `$http_referer`.

```nginx
log_format cakra_noargs '$remote_addr - [$time_local] "$request_method $uri $server_protocol" '
                        '$status $body_bytes_sent $request_time "$http_user_agent"';
access_log /var/log/nginx/cakra-siaga.access.log cakra_noargs;
```

Log nginx lama yang sudah berisi token: hapus/rotasi
(`/var/log/nginx/*.log*`) setelah format baru aktif.

Alternatif Caddy (tidak menulis access log kecuali ada direktif `log`):

```
cakra.example.com {
    encode gzip
    reverse_proxy 127.0.0.1:18090
}
```

---

## 10. Update kode tanpa menghapus data

Jangan ekstrak ulang ke direktori yang berisi `data/`. Gunakan `rsync` dengan
exclude runtime:

```bash
# lokal
rsync -av --delete \
  --exclude '.git' --exclude '.venv' \
  --exclude 'data' --exclude 'reports' \
  --exclude '.env' --exclude '__pycache__' --exclude '*.pyc' \
  ./ root@157.20.159.35:/opt/cakra-siaga-live/

# server
ssh root@157.20.159.35
/opt/cakra-siaga-live/.venv/bin/pip install -r /opt/cakra-siaga-live/server/requirements.txt
systemctl restart cakra-siaga-live
curl -s http://127.0.0.1:18090/api/health
```

`--delete` tidak akan menghapus `data/` dan `reports/` karena keduanya
di-exclude.

---

## 11. Backup dan restore

Backup konsisten SQLite:

```bash
systemctl stop cakra-siaga-live
mkdir -p /root/cakra-backup
sqlite3 /opt/cakra-siaga-live/data/garuda.db \
  ".backup '/root/cakra-backup/garuda-$(date +%F-%H%M).db'"
tar -czf /root/cakra-backup/cakra-live-$(date +%F-%H%M).tar.gz \
  -C /opt/cakra-siaga-live data reports .env
systemctl start cakra-siaga-live
```

Restore:

```bash
systemctl stop cakra-siaga-live
tar -xzf /root/cakra-backup/cakra-live-YYYY-MM-DD-HHMM.tar.gz \
  -C /opt/cakra-siaga-live
chown -R cakra:cakra /opt/cakra-siaga-live/data /opt/cakra-siaga-live/reports
chmod 600 /opt/cakra-siaga-live/.env
systemctl start cakra-siaga-live
```

Backup berisi `.env` dan kunci SSH fleet — perlakukan sebagai rahasia.

---

## 12. Troubleshooting

| Gejala | Cek | Perbaikan |
|---|---|---|
| `Permission denied (publickey,password)` | `ssh -v root@...` | Pasang public key operator di `/root/.ssh/authorized_keys`, atau pakai password root yang valid |
| Service gagal start | `journalctl -u cakra-siaga-live -n 100` | Biasanya `GARUDA_ADMIN_PASSWORD` kosong, port dipakai, atau dependency pip gagal |
| `Address already in use` | `ss -ltnp \| grep 18090` | Ganti `PORT`, atau hentikan proses yang memakai port |
| Health 200 lokal, timeout luar | `nginx -t`, `ufw status`, firewall provider | Buka TCP 443/8443 (nginx), **bukan** 18090 |
| WebSocket putus tiap ±60 dtk | `proxy_read_timeout` di `location /ws/` | Set `3600s`; pastikan header `Upgrade`/`Connection` diteruskan |
| WebSocket ditutup kode 1009 | `--ws-max-size` di ExecStart | Pakai `25165824` (bagian 8.1) |
| Login 401 | `.env` dan `/root/cakra-siaga-live.credentials` | Pastikan password sama; restart setelah mengubah `.env` |
| DB tidak muncul | `ls -la data/` | Service belum pernah start; cek log startup |
| `database is locked` | `fuser data/garuda.db` | Hanya satu worker; jangan jalankan dua instance dengan `DATA_DIR` sama |
| UI 404 | `curl -I /` | Pastikan `server/web/templates/ui/` ikut terupload |
| `ModuleNotFoundError` | `.venv/bin/pip list` | Jalankan ulang `pip install -r server/requirements.txt` |

---

## 13. Checklist keamanan

- [ ] Password admin acak, bukan `CakraSiaga#2026`, bukan password lama.
- [ ] `.env` mode `600`, owner `cakra`.
- [ ] `data/` mode `700`; `reports/` mode `750`.
- [ ] `SCOPE_STRICT=true`; manifest tidak memakai `0.0.0.0/1`.
- [ ] Port 18090 **tidak** terbuka dari luar (`--host 127.0.0.1`, tidak ada `ufw allow 18090`).
- [ ] Access log nginx memakai `cakra_noargs`; `journalctl` tidak berisi `token=` selain `token=***`.
- [ ] Tidak ada ngrok/tunnel.
- [ ] Tidak ada database/laporan/kunci SSH dari mesin lama.
- [ ] `GARUDA_VAULT_PASSPHRASE` disimpan di password manager.
- [ ] Backup `.env` dan `data/` terenkripsi.
- [ ] Update sistem: `apt update && apt upgrade`.
- [ ] TLS (nginx/Caddy) di depan backend — wajib.

---

## 14. Yang tidak boleh dilakukan

1. **Jangan** `scp data/garuda.db` ke server baru.
2. **Jangan** copy `data/ssh/`, `data/edr_agents/`, `vault.enc`, atau `reports/`
   dari instalasi lama.
3. **Jangan** memakai `.env` lama; password dan passphrase harus baru.
4. **Jangan** menjalankan `install.sh` di server publik — itu demo Docker stack.
5. **Jangan** memakai port `18082`; itu instalasi lama.
6. **Jangan** menjalankan dua instance dengan `DATA_DIR` yang sama.
7. **Jangan** menambahkan `--workers 2+`.
8. **Jangan** membuka `0.0.0.0/1` di scope manifest.

---

## 15. Perintah cepat

```bash
# status
systemctl status cakra-siaga-live --no-pager
journalctl -u cakra-siaga-live -n 80 --no-pager

# health
curl -s http://127.0.0.1:18090/api/health

# restart
systemctl restart cakra-siaga-live

# kredensial
cat /root/cakra-siaga-live.credentials

# DB fresh
sqlite3 /opt/cakra-siaga-live/data/garuda.db \
  "SELECT COUNT(*) FROM findings; SELECT COUNT(*) FROM alerts; SELECT COUNT(*) FROM servers;"

# port
ss -ltnp | grep 18090

# file runtime
find /opt/cakra-siaga-live/data -maxdepth 2 -type f -printf '%p %s\n'
```
