#!/usr/bin/env bash
# =============================================================
#  CAKRA SIAGA — Node Bootstrap (onboarding server klien)
#
#  Tujuan: server klien mana pun menjadi node Cakra yang terkelola
#  dalam SATU perintah, idempoten, aman dijalankan ulang.
#
#  Yang dilakukan script ini DI SERVER KLIEN:
#    1. Deteksi OS/arsitektur + python3 + sshd.
#    2. Pasang public key panel (fetch dari panel) ke authorized_keys
#       user yang dipilih → panel SSH keyless (tanpa password).
#    3. (Opsional) pasang bore tunnel balik ke panel bila klien di
#       belakang NAT/CGNAT — panel menjangkau klien lewat bore.pub.
#    4. Daftarkan node ke Fleet panel via API (enroll) → auto-recon.
#    5. Pasang self-heal timer systemd (re-enroll berkala bila putus).
#
#  Scope-lock ROE panel tetap berlaku — host klien harus masuk
#  tools/scope.manifest.json, kalau tidak enroll ditolak panel.
#
#  Pemakaian (di SERVER KLIEN, sebagai root):
#    CAKRA_PANEL=http://157.20.159.35:18082 \
#    CAKRA_TOKEN=<token_admin_panel> \
#    bash cakra-node.sh
#
#  Opsi env:
#    NODE_NAME=web-prod-01     (default: hostname)
#    NODE_USER=root            (user SSH yang dipakai panel, default root)
#    NODE_SSH_PORT=22          (default: autodetect dari sshd)
#    NODE_HOST=1.2.3.4         (IP/host yang dipakai panel utk SSH; default auto)
#    BORE_ENABLE=1             (aktifkan tunnel bore.pub utk klien NAT)
#    BORE_PORT=24522           (port tunnel; default: bebas/reuse)
#    HEAL_ENABLE=1             (pasang systemd timer self-heal harian)
#
#  Perintah:
#    bash cakra-node.sh            -> setup/upgrade (aman diulang)
#    bash cakra-node.sh status     -> status node + tunnel
#    bash cakra-node.sh uninstall  -> cabut key, timer, dan tunnel bore
# =============================================================

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'
info() { echo -e "${BLUE}[INFO]${NC} $1"; }
ok()   { echo -e "${GREEN}[OK]${NC} $1"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
die()  { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

[[ $EUID -ne 0 ]] && die "Jalankan sebagai root (sudo bash cakra-node.sh)"

exec 9>/var/run/cakra-node.lock
flock -n 9 || die "Ada proses cakra-node lain yang sedang jalan"

PANEL="${CAKRA_PANEL:-}"
TOKEN="${CAKRA_TOKEN:-}"
NODE_NAME="${NODE_NAME:-$(hostname -s 2>/dev/null || hostname)}"
NODE_USER="${NODE_USER:-root}"
NODE_HOST="${NODE_HOST:-}"
BORE_ENABLE="${BORE_ENABLE:-0}"
BORE_PORT="${BORE_PORT:-}"
HEAL_ENABLE="${HEAL_ENABLE:-1}"
STATE_DIR=/root/.cakra-node
KEY_MARK="garuda-panel"

mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR"

tcp_ok() { timeout 6 bash -c "echo > /dev/tcp/$1/$2" 2>/dev/null; }

# ---------- deteksi dasar ----------
ARCH=$(uname -m); OS=$(. /etc/os-release 2>/dev/null; echo "${ID:-unknown}")
ok "Node: ${NODE_NAME} (${OS}, ${ARCH})"

command -v python3 >/dev/null 2>&1 || {
    warn "python3 belum ada — mencoba install…"
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -y -q && apt-get install -y -q python3 || die "python3 gagal dipasang"
    elif command -v dnf >/dev/null 2>&1; then dnf install -y python3 || die "python3 gagal dipasang"
    elif command -v yum >/dev/null 2>&1; then yum install -y python3 || die "python3 gagal dipasang"
    else die "python3 tidak ada & package manager tidak dikenali"; fi
}
ok "python3: $(python3 --version 2>&1)"

SSH_PORT="${NODE_SSH_PORT:-}"
if [[ -z $SSH_PORT ]]; then
    SSH_PORT=$(awk 'tolower($1)=="port" {print $2}' /etc/ssh/sshd_config 2>/dev/null | tail -1)
    if command -v ss >/dev/null 2>&1; then
        _p=$(ss -tlnp 2>/dev/null | awk '/sshd/ {n=split($4,a,":"); print a[n]; exit}')
        [[ -n $_p ]] && SSH_PORT=$_p
    fi
    SSH_PORT=${SSH_PORT:-22}
fi
ok "Port SSH lokal: $SSH_PORT (user: $NODE_USER)"

# ---------- API helper ----------
api() { # METHOD PATH [JSON]
    local m=$1 p=$2 d=${3:-}
    curl -sS --noproxy '*' --max-time 20 -X "$m" \
        -H "Authorization: Bearer ${TOKEN}" -H 'Content-Type: application/json' \
        ${d:+-d "$d"} "${PANEL}${p}"
}

# ---------- aksi ----------
ACTION=${1:-setup}

case "$ACTION" in
    status)
        echo -e "${GREEN}===== STATUS NODE CAKRA =====${NC}"
        if [[ -s $STATE_DIR/node.json ]]; then cat "$STATE_DIR/node.json"; echo; fi
        if systemctl is-active --quiet cakra-node-heal.timer 2>/dev/null; then
            ok "Self-heal timer aktif"; systemctl list-timers cakra-node-heal.timer --no-pager 2>/dev/null | tail -2
        else warn "Self-heal timer tidak aktif"; fi
        if systemctl is-active --quiet bore.service 2>/dev/null; then
            ok "Bore tunnel aktif"; systemctl status bore.service --no-pager -l 2>/dev/null | head -5
        fi
        exit 0 ;;
    uninstall)
        warn "Mencabut node Cakra…"
        # cabut key panel dari authorized_keys user
        home=$(getent passwd "$NODE_USER" | cut -d: -f6)
        ak="$home/.ssh/authorized_keys"
        [[ -f $ak ]] && sed -i "/${KEY_MARK}/d" "$ak" && ok "Key panel dicabut dari $ak"
        systemctl disable --now cakra-node-heal.timer 2>/dev/null
        rm -f /etc/systemd/system/cakra-node-heal.{service,timer}
        if [[ -f /etc/systemd/system/bore.service ]]; then
            systemctl disable --now bore.service 2>/dev/null
            rm -f /etc/systemd/system/bore.service
            sed -i '/bore\.pub$/Id' /etc/hosts 2>/dev/null
            ok "Bore tunnel dicabut"
        fi
        systemctl daemon-reload
        rm -rf "$STATE_DIR"
        ok "Node bersih. (Entri Fleet di panel hapus manual bila perlu.)"
        exit 0 ;;
    setup) : ;;
    *) die "Argumen tidak dikenal: $ACTION (setup|status|uninstall)" ;;
esac

# ---------- SETUP ----------
[[ -z $PANEL ]] && die "CAKRA_PANEL belum di-set. Contoh: CAKRA_PANEL=http://157.20.159.35:18082"
[[ -z $TOKEN ]] && die "CAKRA_TOKEN belum di-set (token admin panel, dari /api/login)"

info "Menghubungi panel: $PANEL"
HEALTH=$(curl -sS --noproxy '*' --max-time 15 "$PANEL/api/health" 2>/dev/null) \
    || die "Panel tidak terjangkau: $PANEL"
echo "$HEALTH" | grep -q '"status":"ok"' || die "Panel merespons tapi bukan health OK: $HEALTH"
ok "Panel sehat"

# ---------- 1. pasang key panel ----------
info "Mengambil public key panel…"
PUB=$(api GET /api/fleet/pubkey | python3 -c 'import sys,json;print(json.load(sys.stdin).get("key",""))' 2>/dev/null)
[[ -z $PUB ]] && die "Gagal ambil public key panel (token valid? /api/fleet/pubkey ada?)"
ok "Key panel diterima"

home=$(getent passwd "$NODE_USER" | cut -d: -f6)
[[ -z $home || ! -d $home ]] && die "Home user $NODE_USER tidak ditemukan"
sshdir="$home/.ssh"; ak="$sshdir/authorized_keys"
mkdir -p "$sshdir" && chmod 700 "$sshdir" && touch "$ak" && chmod 600 "$ak"
chown -R "$NODE_USER:$NODE_USER" "$sshdir" 2>/dev/null || chown -R "$NODE_USER:" "$sshdir"

if grep -q "$KEY_MARK" "$ak" 2>/dev/null; then
    # pastikan key yang terpasang = key panel terbaru
    if ! grep -qF "$PUB" "$ak"; then
        sed -i "/${KEY_MARK}/d" "$ak"
        echo "$PUB" >> "$ak"
        ok "Key panel diperbarui di $ak"
    else
        ok "Key panel sudah terpasang (idempoten)"
    fi
else
    echo "$PUB" >> "$ak"
    ok "Key panel dipasang ke $ak (SSH keyless aktif)"
fi

# ---------- 2. tentukan host yang dipakai panel ----------
if [[ -z $NODE_HOST ]]; then
    NODE_HOST=$(curl -sS --noproxy '*' --max-time 8 https://ifconfig.me 2>/dev/null \
                || curl -sS --noproxy '*' --max-time 8 https://api.ipify.org 2>/dev/null \
                || hostname -I 2>/dev/null | awk '{print $1}')
fi
[[ -z $NODE_HOST ]] && die "Tidak bisa menentukan IP node. Set manual: NODE_HOST=x.x.x.x"
ok "Host node (untuk panel SSH): $NODE_HOST"

# ---------- 3. bore tunnel opsional (klien NAT/CGNAT) ----------
if [[ $BORE_ENABLE == 1 ]]; then
    info "BORE_ENABLE=1 — memasang tunnel balik via bore.pub…"
    BORE_BIN=/usr/local/bin/bore
    case "$ARCH" in
        x86_64)  BA="x86_64-unknown-linux-musl" ;;
        aarch64) BA="aarch64-unknown-linux-musl" ;;
        armv7l)  BA="armv7-unknown-linux-musleabihf" ;;
        *) die "Arsitektur $ARCH belum didukung bore" ;;
    esac
    if ! [[ -x $BORE_BIN ]]; then
        url="https://github.com/ekzhang/bore/releases/download/v0.5.1/bore-v0.5.1-${BA}.tar.gz"
        curl -sSL --noproxy '*' --fail --max-time 120 "$url" -o /tmp/bore.tgz \
            && tar -xzf /tmp/bore.tgz -C /tmp && mv /tmp/bore "$BORE_BIN" && chmod +x "$BORE_BIN" \
            || die "Gagal memasang bore"
        rm -f /tmp/bore.tgz
    fi
    ok "bore: $("$BORE_BIN" -V 2>&1)"

    # DNS fix bore.pub (pola dari payload/bore.sh)
    _DOM=bore.pub
    if ! tcp_ok "$(getent ahostsv4 $_DOM 2>/dev/null | awk '{print $1; exit}')" 7835; then
        PUBIP=$(curl -sS --noproxy '*' --max-time 8 "https://dns.google/resolve?name=${_DOM}&type=A" 2>/dev/null \
                | grep -o '"data":"[0-9.]*"' | head -n1 | cut -d'"' -f4)
        if [[ $PUBIP =~ ^[0-9.]+$ ]] && tcp_ok "$PUBIP" 7835; then
            cp -a /etc/hosts /etc/hosts.bore.bak 2>/dev/null
            sed -i '/bore\.pub$/Id' /etc/hosts
            echo "$PUBIP $_DOM" >> /etc/hosts
            ok "DNS bore.pub di-pin -> $PUBIP"
        fi
    fi

    # port: arg > reuse > bebas
    SVC=/etc/systemd/system/bore.service
    REUSE=$(grep -oE -- '--port [0-9]+' "$SVC" 2>/dev/null | awk '{print $2}' | head -1)
    if [[ $BORE_PORT =~ ^[0-9]+$ ]]; then TP=$BORE_PORT
    elif [[ -n $REUSE ]]; then TP=$REUSE
    else
        while :; do TP=$(( (RANDOM % 25000) + 20000 ))
            ss -tlnH 2>/dev/null | awk '{print $4}' | grep -q ":${TP}$" || break; done
    fi
    cat > "$SVC" <<EOF
[Unit]
Description=Bore Tunnel (node Cakra) ke bore.pub
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
Type=simple
ExecStart=$BORE_BIN local ${SSH_PORT} --to bore.pub --port ${TP}
Restart=always
RestartSec=5
User=root
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable bore.service >/dev/null 2>&1
    systemctl restart bore.service 2>/dev/null
    sleep 4
    if journalctl -u bore.service -n 5 --no-pager 2>/dev/null | grep -q "listening at bore.pub"; then
        ok "Tunnel aktif: panel dapat SSH via bore.pub port $TP"
        NODE_HOST="bore.pub"; SSH_PORT=$TP
        echo "NODE_HOST=bore.pub" > "$STATE_DIR/tunnel.env"
        echo "NODE_SSH_PORT=$TP" >> "$STATE_DIR/tunnel.env"
    else
        warn "Tunnel belum listening — lanjut tanpa tunnel (NODE_HOST=$NODE_HOST:$SSH_PORT)"
    fi
fi

# ---------- 4. enroll ke Fleet panel ----------
info "Mendaftarkan node ke Fleet panel…"
BODY=$(python3 - <<PY
import json
print(json.dumps({"name": "${NODE_NAME}", "host": "${NODE_HOST}",
                  "ssh_port": int("${SSH_PORT}"), "user": "${NODE_USER}"}))
PY
)
RESP=$(api POST /api/fleet/enroll "$BODY")
echo "$RESP" | grep -q '"ok":true' || {
    ERR=$(echo "$RESP" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("error","?"))' 2>/dev/null)
    die "Enroll ditolak panel: ${ERR:-$RESP}
→ Pastikan host $NODE_HOST masuk tools/scope.manifest.json di panel (scope-lock ROE)."
}
ok "Node ter-enroll di Fleet (auto-recon berjalan di panel)"

# ---------- 5. self-heal timer ----------
if [[ $HEAL_ENABLE == 1 ]]; then
    SELF=$(readlink -f "$0" 2>/dev/null || echo "$0")
    cat > /etc/systemd/system/cakra-node-heal.service <<EOF
[Unit]
Description=Cakra node self-heal (re-verify key & enroll)
[Service]
Type=oneshot
Environment=CAKRA_PANEL=$PANEL
Environment=CAKRA_TOKEN=$TOKEN
Environment=NODE_NAME=$NODE_NAME
Environment=NODE_USER=$NODE_USER
Environment=NODE_HOST=$NODE_HOST
Environment=NODE_SSH_PORT=$SSH_PORT
Environment=BORE_ENABLE=$BORE_ENABLE
Environment=BORE_PORT=$BORE_PORT
Environment=HEAL_ENABLE=0
ExecStart=/bin/bash $SELF
EOF
    cat > /etc/systemd/system/cakra-node-heal.timer <<'EOF'
[Unit]
Description=Cakra node self-heal harian
[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=1800
[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now cakra-node-heal.timer >/dev/null 2>&1
    ok "Self-heal timer harian aktif"
fi

# ---------- simpan state ----------
cat > "$STATE_DIR/node.json" <<EOF
{
  "panel": "$PANEL",
  "name": "$NODE_NAME",
  "host": "$NODE_HOST",
  "ssh_port": $SSH_PORT,
  "user": "$NODE_USER",
  "bore": $BORE_ENABLE,
  "enrolled_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
EOF
chmod 600 "$STATE_DIR/node.json"

echo -e "\n${GREEN}==================================================${NC}"
echo -e "${GREEN}          NODE CAKRA SIAGA AKTIF ${NC}"
echo -e "${GREEN}==================================================${NC}"
echo -e "  Panel   : $PANEL"
echo -e "  Node    : $NODE_NAME ($NODE_USER@$NODE_HOST:$SSH_PORT)"
[[ $BORE_ENABLE == 1 ]] && echo -e "  Tunnel  : bore.pub (lihat status di atas)"
echo -e "  Status  : bash $(basename "$0") status"
echo -e "  Cabut   : bash $(basename "$0") uninstall"
echo -e "${GREEN}==================================================${NC}"
