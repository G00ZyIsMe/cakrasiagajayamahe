# Deploy CAKRA SIAGA di Server Linux (native + systemd)

Runbook ini untuk instalasi **produksi satu node** di Ubuntu 22.04/24.04 atau Debian 12.
Target akhir: panel di `https://<domain>` (TLS), app listen di `127.0.0.1:8080`,
data di `/opt/cakra-siaga/data`, jalan sebagai service systemd yang auto-restart.

> Jangan pakai `install.sh` untuk produksi. Script itu menyalakan **docker-compose
> demo stack**, termasuk `portal-data-satuan` yang sengaja rentan dan
> `attack-stream` yang menembaki target itu. Stack tersebut hanya untuk lab
> terisolasi, bukan server yang menghadap internet.

---

## 0. Arsitektur yang dipakai

```
Internet ──443──> Caddy/nginx ──127.0.0.1:8080──> uvicorn (1 worker)
                                                     │
                                        /opt/cakra-siaga/data (SQLite WAL,
                                        audit.jsonl, sandbox_samples, ssh keys)
                                        /opt/cakra-siaga/reports
                                        rules/sigma/*.yml (6 rule)
```

Komponen opsional:
- **Sandbox analisis** butuh Docker + image `garuda-sandbox-worker:latest`.
- **EDR** butuh agent di endpoint (dibangun dari panel).
- **Fleet** butuh akses SSH ke host target + entri di scope manifest.

---

## 1. Prasyarat

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip openssh-client \
                    sqlite3 curl git rsync ufw chrony jq
python3 --version   # minimal 3.11
```

Kalau `python3 -m venv` gagal dengan pesan `ensurepip is not available`,
paket `python3-venv` belum terpasang — itulah kenapa masuk daftar di atas.

---

## 2. User, direktori, dan kode

```bash
sudo useradd --system --create-home --home-dir /opt/cakra-siaga \
             --shell /usr/sbin/nologin cakra
```

Copy kode dari mesin development (repo ini belum punya git remote):

```bash
# di mesin dev
rsync -av --exclude '.venv' --exclude 'data' --exclude 'reports' \
      --exclude '.env' --exclude '__pycache__' \
      ./ user@SERVER:/tmp/cakra-siaga/

# di server
sudo rsync -a /tmp/cakra-siaga/ /opt/cakra-siaga/
sudo chown -R cakra:cakra /opt/cakra-siaga
sudo chmod 750 /opt/cakra-siaga
```

---

## 3. Virtualenv & dependensi

```bash
sudo -u cakra python3 -m venv /opt/cakra-siaga/.venv
sudo -u cakra /opt/cakra-siaga/.venv/bin/pip install -U pip wheel
sudo -u cakra /opt/cakra-siaga/.venv/bin/pip install \
     -r /opt/cakra-siaga/server/requirements.txt
```

Verifikasi import:

```bash
sudo -u cakra /opt/cakra-siaga/.venv/bin/python -c \
  "import fastapi, uvicorn, httpx, paramiko, yaml, argon2, nacl; print('deps OK')"
```

Kalau ada paket yang gagal build: `sudo apt install -y build-essential libffi-dev libssl-dev`,
ulangi pip install.

---

## 4. Konfigurasi `.env`

Buat password dan passphrase acak:

```bash
ADMIN_PASS="$(openssl rand -base64 24 | tr -d '/+=' | head -c 24)"
VAULT_PASS="$(openssl rand -hex 24)"
echo "ADMIN_PASS=$ADMIN_PASS"
echo "VAULT_PASS=$VAULT_PASS"
```

Simpan kedua nilai itu di password manager. Lalu buat file:

```bash
sudo tee /opt/cakra-siaga/.env >/dev/null <<EOF
# ── wajib ────────────────────────────────────────────────
GARUDA_ADMIN_PASSWORD=$ADMIN_PASS
GARUDA_VAULT_PASSPHRASE=$VAULT_PASS
GARUDA_TOKEN_TTL=28800

DATA_DIR=/opt/cakra-siaga/data
REPORTS_DIR=/opt/cakra-siaga/reports
SSH_DIR=/opt/cakra-siaga/data/ssh

# target yang boleh dipindai (harus ada di scope manifest)
BASE_URL=http://127.0.0.1:8080
SCOPE_MANIFEST=/opt/cakra-siaga/tools/scope.manifest.json
SCOPE_STRICT=true

# ── opsional: LLM (agent analis/radar) ───────────────────
KELONTONGAI_API_KEY=
KELONTONGAI_BASE_URL=https://api.kelontongai.id/v1
ROUTER_MODEL_CLASSIFY=
ROUTER_MODEL_ANALYZE=
ROUTER_MODEL_PROSE=
LLM_TIMEOUT_SECONDS=45
LLM_TEMPERATURE=0
LLM_MAX_TOKENS=700

# ── opsional: threat intel (kosong = dilewati) ───────────
VT_API_KEY=
ABUSEIPDB_API_KEY=
OTX_API_KEY=
INTELX_API_KEY=
LEAKIX_APIKEY=
IPINFO_API_KEY=
RAPIDAPI_KEY=
RAPIDAPI_HOST=
VIT_API_KEY=
THREATFOX_AUTH_KEY=

# ── opsional: demo/lab ───────────────────────────────────
DEMO_MODE=playback
EOF

sudo chown cakra:cakra /opt/cakra-siaga/.env
sudo chmod 600 /opt/cakra-siaga/.env
```

**Wajib diperhatikan:**

1. `GARUDA_ADMIN_PASSWORD` kosong = **auth OFF**. `auth.py` menolak start
   kecuali `GARUDA_DEMO_MODE=1`. Jangan pernah biarkan kosong di server.
2. `.env` dibaca oleh `server/__init__.py` dari root repo — bukan dari
   `/etc`. Jangan dipindah.
3. `SCOPE_STRICT=true` membuat Scout/agent **hard-refuse** target di luar
   manifest. Default `tools/scope.manifest.json` berisi CIDR `0.0.0.0/1`
   (setengah internet) dan `valid_until` 2026-11-30. Untuk produksi:
   - hapus CIDR `0.0.0.0/1`,
   - ganti `valid_until`,
   - isi hanya host/CIDR yang Anda punya izin tertulis.

Contoh manifest produksi minimal:

```json
{
  "version": "1.0",
  "issued_to": "PT Anda",
  "valid_from": "2026-11-16T00:00:00WIB",
  "valid_until": "2027-11-16T23:59:59WIB",
  "allowed_targets": [
    { "kind": "host", "value": "127.0.0.1" },
    { "kind": "cidr", "value": "10.10.0.0/24" }
  ],
  "denied_everywhere_else": true,
  "on_violation": "hard-refuse + audit-log entry 'SCOPE_VIOLATION'"
}
```

---

## 5. Permission data

```bash
sudo -u cakra mkdir -p /opt/cakra-siaga/data /opt/cakra-siaga/reports
sudo chmod 700 /opt/cakra-siaga/data
sudo chmod 750 /opt/cakra-siaga/reports
```

Schema DB dibuat otomatis saat startup (`CREATE TABLE IF NOT EXISTS` +
`ALTER TABLE` untuk kolom baru). Tidak ada migrasi manual.

---

## 6. Service systemd

```bash
sudo tee /etc/systemd/system/cakra-siaga.service >/dev/null <<'EOF'
[Unit]
Description=CAKRA SIAGA SOC platform
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=cakra
Group=cakra
WorkingDirectory=/opt/cakra-siaga
ExecStart=/opt/cakra-siaga/.venv/bin/uvicorn server.app:app \
          --host 127.0.0.1 --port 8080 --proxy-headers \
          --ws-ping-interval 30 --ws-ping-timeout 60 \
          --ws-per-message-deflate false --ws-max-size 25165824 \
          --timeout-keep-alive 30 --timeout-graceful-shutdown 10 \
          --log-config /opt/cakra-siaga/deploy/uvicorn-log.json
Restart=always
RestartSec=3
TimeoutStopSec=20
KillSignal=SIGINT
Environment=PYTHONUNBUFFERED=1
Environment=PYTHONDONTWRITEBYTECODE=1
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/cakra-siaga/data /opt/cakra-siaga/reports
LimitNOFILE=65535
# aktifkan hanya jika sandbox dinamis dipakai:
# SupplementaryGroups=docker

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now cakra-siaga
```

Arti flag uvicorn ada di `docs/DEPLOY-FRESH-SERVER.md` bagian "Tuning
uvicorn". Ringkasnya: bind `127.0.0.1` saja (port 8080 tidak boleh dibuka di
firewall), ping WebSocket 30/60 detik, kompresi WebSocket mati, batas pesan
24 MiB, dan `--log-config` yang menyamarkan `?token=` di log.

**Satu worker saja.** State aplikasi (`_RUNS`, rate-limit login, cache radar,
terminal WebSocket) ada di memori. Proses kedua pada `DATA_DIR` yang sama
(termasuk `--workers 2+`) menunggu 10 detik lalu menolak start dengan pesan
"sudah dipakai proses server lain". Kuncinya (`DATA_DIR/server.lock`) lepas
sendiri saat proses mati; file itu tidak perlu dihapus.

---

## 7. Reverse proxy + TLS

### Opsi A — Caddy (paling singkat, TLS otomatis)

```bash
sudo apt install -y debian-keyring debian-archive-keyring apt-transport-https
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
  | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
  | sudo tee /etc/apt/sources.list.d/caddy-stable.list
sudo apt update && sudo apt install -y caddy
```

`/etc/caddy/Caddyfile` (Caddy tidak menulis access log kecuali ada direktif
`log`; kalau ditambah, jangan aktifkan pencatatan query string karena berisi
`?token=`):

```
cakra.example.com {
    encode gzip
    reverse_proxy 127.0.0.1:8080
}
```

```bash
sudo systemctl reload caddy
```

Caddy menangani HTTPS dan WebSocket (`/ws/terminal/...`) otomatis.

### Opsi B — nginx + certbot

```bash
sudo apt install -y nginx certbot python3-certbot-nginx
```

`/etc/nginx/sites-available/cakra-siaga` (template lengkap dengan TLS:
`deploy/nginx-cakra-siaga.conf`):

```nginx
# Access log tanpa query string: $uri tidak membawa ?token=...
log_format cakra_noargs '$remote_addr - [$time_local] "$request_method $uri $server_protocol" '
                        '$status $body_bytes_sent $request_time "$http_user_agent"';

server {
    listen 80;
    server_name cakra.example.com;
    client_max_body_size 64m;
    access_log /var/log/nginx/cakra-siaga.access.log cakra_noargs;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location /ws/ {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        proxy_buffering off;
    }

    # SSE dashboard: jangan di-buffer
    location = /api/stream {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;
        proxy_read_timeout 3600s;
    }
}
```

```bash
sudo ln -s /etc/nginx/sites-available/cakra-siaga /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d cakra.example.com
```

Tanpa domain (IP publik saja): lewati TLS dulu, akses `http://IP` lewat
proxy, dan batasi dengan firewall/VPN. Jangan buka `8080` ke publik.

---

## 8. Firewall & waktu

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
sudo systemctl enable --now chrony   # deteksi berbasis jendela waktu butuh clock akurat
```

---

## 9. Verifikasi setelah deploy

```bash
# 1. service hidup?
systemctl is-active cakra-siaga
journalctl -u cakra-siaga -n 50 --no-pager

# 2. health langsung
curl -s http://127.0.0.1:8080/api/health
# {"status":"ok","service":"garuda-opsec",...}

# 3. login
TOKEN=$(curl -s -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<ADMIN_PASS>"}' \
  http://127.0.0.1:8080/api/login | jq -r .token)
echo "${TOKEN:0:12}…"

# 4. state
curl -s -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8080/api/state | jq '{alerts:(.alerts|length), findings:(.findings|length)}'
```

Smoke test deteksi (membuktikan SIEM→SOAR jalan):

```bash
SRC=$(curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"smoke","kind":"log"}' \
  "http://127.0.0.1:8080/api/siem/sources?tenant=default")
SRC_TOKEN=$(echo "$SRC" | jq -r .token)

python3 - "$SRC_TOKEN" <<'PY'
import json, sys, time, urllib.request
tok = sys.argv[1]
evs = [{"ts": time.time()-30+i*2, "type": "auth", "action": "fail",
        "src_ip": "203.0.113.99", "user": "root", "service": "ssh",
        "host": "smoke-host"} for i in range(8)]
req = urllib.request.Request("http://127.0.0.1:8080/api/siem/ingest",
    data=json.dumps({"events": evs}).encode(),
    headers={"Content-Type": "application/json", "X-Source-Token": tok})
print(json.loads(urllib.request.urlopen(req, timeout=20).read()))
PY

curl -s -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:8080/api/siem/state?tenant=default" \
  | jq '[.detections[] | select(.rule_id=="AUTH-BRUTE-001")] | length'
# harus >= 1
```

Buka `https://cakra.example.com`, login `admin` / `<ADMIN_PASS>`, cek:
- Dashboard: KPI, Live Alert terisi setelah ingest.
- SecOps → SIEM: deteksi muncul; XDR Graph menampilkan node.
- SOAR: insiden dibuat.
- Reports: `POST /api/run` menghasilkan `reports/latest.html`.

---

## 10. Komponen opsional

### 10a. Sandbox malware (butuh Docker)

```bash
sudo apt install -y docker.io
sudo systemctl enable --now docker
cd /opt/cakra-siaga
sudo docker build -t garuda-sandbox-worker:latest sandbox/worker
sudo usermod -aG docker cakra
sudo systemctl edit cakra-siaga
# isi drop-in:
# [Service]
# SupplementaryGroups=docker
sudo systemctl restart cakra-siaga
```

Tanpa Docker, submit sandbox akan error `docker not available`.

### 10b. EDR agent di endpoint

1. Login ke panel → menu EDR → buat build agent (pilih OS/arsitektur).
2. Download file `.py`, copy ke endpoint, jalankan sebagai root lewat systemd.
3. Agent polling `/api/edr/telemetry` tiap 15 detik memakai `X-Agent-Key`.

Catatan keamanan: key ditanam **per build**, bukan per endpoint. Satu key bocor
= penyerang bisa memalsukan `host_id` mana pun. Buat build terpisah per
kelompok endpoint dan rotasi dengan rebuild bila bocor.

### 10c. Fleet management

1. Panel membuat keypair SSH di `data/ssh/` saat startup pertama.
2. Tambahkan public key ke host target.
3. Daftarkan host di menu Fleet; host **wajib** ada di scope manifest.
4. Patroli berjalan tiap `PATROL_INTERVAL` detik (default 30) dan bersifat
   sekuensial — untuk banyak host, naikkan interval atau bagi per kelompok.

---

## 11. Backup & retensi

`/usr/local/sbin/cakra-backup.sh`:

```bash
#!/usr/bin/env bash
set -euo pipefail
D=/opt/cakra-siaga
B=/var/backups/cakra-siaga/$(date +%F)
mkdir -p "$B"
sqlite3 "$D/data/garuda.db" ".backup '$B/garuda.db'"
tar -czf "$B/state.tgz" -C "$D" data reports .env
find /var/backups/cakra-siaga -mindepth 1 -maxdepth 1 -mtime +14 -exec rm -rf {} +
```

```bash
sudo chmod 750 /usr/local/sbin/cakra-backup.sh
echo '15 2 * * * root /usr/local/sbin/cakra-backup.sh' \
  | sudo tee /etc/cron.d/cakra-backup
```

Rotasi audit log (`/etc/logrotate.d/cakra-siaga`):

```
/opt/cakra-siaga/data/audit.jsonl {
    daily
    rotate 14
    compress
    missingok
    notifempty
    copytruncate
}
```

---

## 12. Update aplikasi

```bash
sudo systemctl stop cakra-siaga
sudo /usr/local/sbin/cakra-backup.sh
# copy kode baru (tanpa menimpa data/, reports/, .env)
sudo rsync -a --exclude 'data' --exclude 'reports' --exclude '.env' \
     /tmp/cakra-siaga-new/ /opt/cakra-siaga/
sudo chown -R cakra:cakra /opt/cakra-siaga
sudo -u cakra /opt/cakra-siaga/.venv/bin/pip install \
     -r /opt/cakra-siaga/server/requirements.txt
sudo systemctl start cakra-siaga
curl -s http://127.0.0.1:8080/api/health
```

Schema DB termigrasi otomatis saat startup. Tetap backup sebelum update.

---

## 13. Troubleshooting

| Gejala | Penyebab umum | Perbaikan |
|---|---|---|
| 502 dari Caddy/nginx | app mati / port salah | `systemctl status cakra-siaga`, `journalctl -u cakra-siaga -n 100` |
| Login gagal, log `AUTH_DISABLED` | `GARUDA_ADMIN_PASSWORD` kosong / `.env` tidak terbaca | isi `.env`, `chmod 600`, restart |
| `database is locked` | tulis bersamaan / backup / disk lambat | satu worker, backup di luar jam sibuk, cek `df -h` |
| `scope-locked` / `SCOPE_VIOLATION` | target tidak ada di manifest atau `valid_until` lewat | perbarui manifest, restart |
| Sandbox `docker not available` | Docker belum ada / user bukan anggota grup | langkah 10a |
| Terminal WebSocket gagal | proxy tidak meneruskan `Upgrade` | blok `location /ws/` di nginx / Caddy default |
| Fleet SSH gagal | key belum dipasang / host key berubah | cek `data/ssh/`, `known_hosts`, akses SSH |
| CPU tinggi | FIM path terlalu luas / patroli terlalu sering | persempit `WATCH_PATHS`, naikkan `PATROL_INTERVAL` |
| `reports/latest.html` gagal | permission `reports/` | `chown cakra:cakra reports`, `chmod 750` |

---

## 14. Checklist keamanan

- [ ] TLS aktif, hanya 80/443 terbuka; `8080` tidak pernah publik.
- [ ] `GARUDA_ADMIN_PASSWORD` kuat dan tersimpan di password manager.
- [ ] `.env` mode 600, owner `cakra`.
- [ ] Scope manifest minimal (tanpa `0.0.0.0/1`), `valid_until` diperbarui.
- [ ] `SCOPE_STRICT=true`.
- [ ] Service jalan sebagai user non-root, `NoNewPrivileges=true`.
- [ ] Docker socket hanya diberikan bila sandbox dinamis benar-benar dipakai.
- [ ] Backup harian + retensi 14 hari + salinan off-site.
- [ ] `audit.jsonl` dirotasi.
- [ ] Update OS & dependency rutin; reboot setelah kernel update.
- [ ] Pertimbangkan VPN/allowlist IP untuk panel admin.
- [ ] Jangan pernah menjalankan `install.sh` (demo stack) di server produksi.

---

## 15. Batasan yang harus diketahui sejak awal

- **SQLite single-writer.** Cocok untuk puluhan endpoint dan puluhan event/detik.
  Untuk ratusan endpoint dengan ingest tinggi, migrasi ke Postgres (roadmap M1).
- **Satu proses uvicorn.** Tidak ada HA; restart = downtime beberapa detik.
- **Findings pipeline bukan scanner sungguhan.** Scout hanya memprobe 2 path
  hardcoded (`/login`, `/admin`). Jangan jual sebagai vulnerability scanner.
- **EDR agent masih prototipe**: key per-build, belum ada revoke/rotate otomatis,
  FIM re-hash seluruh `WATCH_PATHS` tiap siklus — batasi path di endpoint besar.
- **Sandbox dinamis** bergantung pada Docker dan tidak tahan malware evasif.
- **Tidak ada self-service password reset.** Buat user operator dari panel
  (role admin), bukan berbagi akun `admin`.
