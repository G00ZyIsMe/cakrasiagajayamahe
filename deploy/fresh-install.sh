#!/usr/bin/env bash
# CAKRA SIAGA — fresh native install for a clean Ubuntu/Debian host.
# Run as root on the target server:
#   APP_DIR=/opt/cakra-siaga-live PORT=18090 SERVER_IP=157.20.159.35 \
#   BUNDLE=/tmp/cakra-siaga-live.tar.gz bash /tmp/fresh-install.sh
#
# This script NEVER copies data/, reports/, .env, or an existing SQLite DB.
# It creates a new database on first service start.
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/cakra-siaga-live}"
PORT="${PORT:-18090}"
SERVER_IP="${SERVER_IP:-157.20.159.35}"
BUNDLE="${BUNDLE:-/tmp/cakra-siaga-live.tar.gz}"
SERVICE="cakra-siaga-live"
APP_USER="cakra"

say() { printf '\033[1;33m[cakra]\033[0m %s\n' "$*"; }
ok()  { printf '\033[0;36m  ok\033[0m %s\n' "$*"; }
die() { printf '\033[0;31m  fail\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "jalankan sebagai root"
[ -f "$BUNDLE" ] || die "bundle tidak ada: $BUNDLE"

case "$APP_DIR" in
  /|/opt|/opt/|/usr|/etc|/var) die "APP_DIR terlalu berbahaya: $APP_DIR" ;;
esac

if ss -ltn "sport = :$PORT" 2>/dev/null | grep -q LISTEN; then
  die "port $PORT sudah dipakai. Pilih PORT lain."
fi

say "install paket sistem"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends \
  python3 python3-venv python3-pip curl ca-certificates sqlite3 openssl tar iproute2

NOLOGIN="$(command -v nologin || echo /bin/false)"
if ! id "$APP_USER" >/dev/null 2>&1; then
  useradd --system --home-dir "$APP_DIR" --no-create-home --shell "$NOLOGIN" "$APP_USER"
  ok "user $APP_USER dibuat"
else
  ok "user $APP_USER sudah ada"
fi

say "siapkan direktori $APP_DIR"
install -d -m 0750 -o "$APP_USER" -g "$APP_USER" "$APP_DIR"
if find "$APP_DIR" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
  if [ "${RESUME:-0}" = "1" ] && [ -f "$APP_DIR/server/app.py" ]; then
    ok "resume instalasi yang sudah ada"
  else
    die "$APP_DIR tidak kosong. Ini installer fresh; pakai direktori baru atau RESUME=1."
  fi
else
  tar -xzf "$BUNDLE" -C "$APP_DIR"
fi
[ -f "$APP_DIR/server/app.py" ] || die "bundle tidak berisi server/app.py"
chown -R "$APP_USER:$APP_USER" "$APP_DIR"
[ -f "$APP_DIR/server/requirements.txt" ] || die "requirements.txt hilang"
[ ! -e "$APP_DIR/data/garuda.db" ] || die "bundle membawa data/garuda.db — dibatalkan"
ok "kode diekstrak"

say "buat virtualenv + dependensi"
runuser -u "$APP_USER" -- env HOME="$APP_DIR" python3 -m venv "$APP_DIR/.venv"
runuser -u "$APP_USER" -- "$APP_DIR/.venv/bin/pip" install -U pip wheel
runuser -u "$APP_USER" -- "$APP_DIR/.venv/bin/pip" install -r "$APP_DIR/server/requirements.txt"
runuser -u "$APP_USER" -- "$APP_DIR/.venv/bin/python" -c \
  "import fastapi, uvicorn, httpx, paramiko, yaml, argon2, nacl; print('deps OK')"

install -d -m 0700 -o "$APP_USER" -g "$APP_USER" "$APP_DIR/data"
install -d -m 0750 -o "$APP_USER" -g "$APP_USER" "$APP_DIR/reports"
install -d -m 0700 -o "$APP_USER" -g "$APP_USER" "$APP_DIR/data/dlp-spool"

ADMIN_PASS="$(openssl rand -base64 32 | tr -d '/+=' | cut -c1-24)"
VAULT_PASS="$(openssl rand -hex 24)"
VALID_UNTIL="$(date -u -d '+1 year' +%Y-%m-%dT23:59:59Z 2>/dev/null || echo 2027-12-31T23:59:59Z)"

say "tulis .env baru (tidak memakai .env lama)"
cat > "$APP_DIR/.env" <<EOF
GARUDA_ADMIN_PASSWORD=$ADMIN_PASS
GARUDA_VAULT_PASSPHRASE=$VAULT_PASS
GARUDA_TOKEN_TTL=28800

DATA_DIR=$APP_DIR/data
REPORTS_DIR=$APP_DIR/reports
SSH_DIR=$APP_DIR/data/ssh
DLP_SPOOL_DIR=$APP_DIR/data/dlp-spool

BASE_URL=http://$SERVER_IP:$PORT
SCOPE_MANIFEST=$APP_DIR/tools/scope.manifest.json
SCOPE_STRICT=true
DEMO_MODE=live
GARUDA_SIGMA_DIR=$APP_DIR/rules/sigma

PATROL_INTERVAL=30
PATROL_TIMEOUT=20
JOB_TIMEOUT=300
SANDBOX_DYNAMIC=0

KELONTONGAI_API_KEY=
KELONTONGAI_BASE_URL=https://api.kelontongai.id/v1
LLM_TIMEOUT_SECONDS=45
LLM_TEMPERATURE=0
LLM_MAX_TOKENS=700
EOF
chown "$APP_USER:$APP_USER" "$APP_DIR/.env"
chmod 600 "$APP_DIR/.env"

say "tulis scope manifest produksi (tanpa 0.0.0.0/1)"
cat > "$APP_DIR/tools/scope.manifest.json" <<EOF
{
  "version": "1.0",
  "issued_to": "CAKRA SIAGA live operator",
  "valid_from": "2026-12-06T00:00:00Z",
  "valid_until": "$VALID_UNTIL",
  "allowed_targets": [
    { "kind": "host", "value": "localhost" },
    { "kind": "host", "value": "127.0.0.1" },
    { "kind": "host", "value": "$SERVER_IP" }
  ],
  "denied_everywhere_else": true,
  "on_violation": "hard-refuse + audit-log entry 'SCOPE_VIOLATION'"
}
EOF
chown "$APP_USER:$APP_USER" "$APP_DIR/tools/scope.manifest.json"

say "tulis systemd unit $SERVICE"
cat > "/etc/systemd/system/$SERVICE.service" <<EOF
[Unit]
Description=CAKRA SIAGA live SOC platform
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$APP_USER
Group=$APP_USER
WorkingDirectory=$APP_DIR
EnvironmentFile=$APP_DIR/.env
Environment=PYTHONUNBUFFERED=1
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=$APP_DIR/.venv/bin/uvicorn server.app:app --host 0.0.0.0 --port $PORT --proxy-headers
Restart=always
RestartSec=3
TimeoutStopSec=20
KillSignal=SIGINT
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$APP_DIR/data $APP_DIR/reports
UMask=0077
LimitNOFILE=65535
CapabilityBoundingSet=
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
EOF

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
  ufw allow "$PORT"/tcp
  ok "ufw allow $PORT/tcp"
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port="$PORT"/tcp
  firewall-cmd --reload
  ok "firewalld allow $PORT/tcp"
fi

say "start $SERVICE"
systemctl daemon-reload
systemctl enable --now "$SERVICE"

HEALTH=""
for _ in $(seq 1 45); do
  if HEALTH="$(curl -fsS --max-time 2 "http://127.0.0.1:$PORT/api/health" 2>/dev/null)"; then
    break
  fi
  HEALTH=""
  sleep 2
done
if [ -z "$HEALTH" ]; then
  systemctl --no-pager --full status "$SERVICE" || true
  journalctl -u "$SERVICE" -n 100 --no-pager || true
  die "service tidak sehat"
fi
printf '%s\n' "$HEALTH"

TOKEN="$(curl -fsS --max-time 5 -X POST "http://127.0.0.1:$PORT/api/login" \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin).get("token",""))')"
[ -n "$TOKEN" ] || die "login admin gagal — cek journalctl -u $SERVICE"

STATE="$(curl -fsS --max-time 5 "http://127.0.0.1:$PORT/api/state" \
  -H "Authorization: Bearer $TOKEN")"
printf '%s\n' "$STATE" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("state mode:", d.get("mode"), "findings:", len(d.get("findings", [])), "alerts:", len(d.get("alerts", [])))'

umask 077
cat > /root/cakra-siaga-live.credentials <<EOF
URL=http://$SERVER_IP:$PORT/
HEALTH=http://$SERVER_IP:$PORT/api/health
USER=admin
PASSWORD=$ADMIN_PASS
TOKEN=$TOKEN
APP_DIR=$APP_DIR
SERVICE=$SERVICE
EOF

if [ -f "$APP_DIR/data/garuda.db" ]; then
  sqlite3 "$APP_DIR/data/garuda.db" \
    "SELECT 'findings='||(SELECT COUNT(*) FROM findings)||' alerts='||(SELECT COUNT(*) FROM alerts)||' audit='||(SELECT COUNT(*) FROM audit)||' servers='||(SELECT COUNT(*) FROM servers);"
fi

ok "selesai"
printf '\nURL      : http://%s:%s/\n' "$SERVER_IP" "$PORT"
printf 'User     : admin\n'
printf 'Password : %s\n' "$ADMIN_PASS"
printf 'Creds    : /root/cakra-siaga-live.credentials\n'
printf 'Service  : systemctl status %s\n' "$SERVICE"
printf 'Logs     : journalctl -u %s -f\n' "$SERVICE"
