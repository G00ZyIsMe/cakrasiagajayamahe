#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# CAKRA SIAGA — Auto Installer
#   Satu perintah: bash install.sh
#   Menginstal dependensi (Docker + Compose), menyiapkan .env, membangun image,
#   dan menjalankan semua service. Aman dijalankan ulang (idempoten).
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

# ── warna & log ──
G=$'\033[1;33m'; C=$'\033[0;36m'; R=$'\033[0;31m'; N=$'\033[0m'; B=$'\033[1m'
say()  { printf "%s[Garuda]%s %s\n" "$G" "$N" "$*"; }
ok()   { printf "%s  ✓%s %s\n" "$C" "$N" "$*"; }
err()  { printf "%s  ✗%s %s\n" "$R" "$N" "$*" >&2; }
die()  { err "$*"; exit 1; }
hr()   { printf "%s────────────────────────────────────────────%s\n" "$G" "$N"; }

banner() {
  printf "%s" "$G"
  cat <<'EOF'
   ____                      _       ___
  / ___| __ _ _ __ _   _  __| | __ _/ _ \ _ __  ___  ___  ___
 | |  _ / _` | '__| | | |/ _` |/ _` | | | | '_ \/ __|/ _ \/ __|
 | |_| | (_| | |  | |_| | (_| | (_| | |_| | |_) \__ \  __/ (__
  \____|\__,_|_|   \__,_|\__,_|\__,_|\___/| .__/|___/\___|\___|
  Defensive Ops Console — bawa payung sebelum hujan  |_|
EOF
  printf "%s\n" "$N"
}

# ── direktori install = tempat script ini berada ──
INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$INSTALL_DIR"

ENV_FILE="$INSTALL_DIR/.env"
ENV_EXAMPLE="$INSTALL_DIR/.env.example"

# ── util: generate secret acak ──
rand_secret() { (command -v openssl >/dev/null && openssl rand -hex 24) || head -c 48 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c 48; }

# ── 1. pastikan OS linux & root/sudo ──
need_sudo() {
  if [ "$(id -u)" -ne 0 ]; then
    command -v sudo >/dev/null 2>&1 || die "Butuh root atau sudo. Jalankan: sudo bash install.sh"
    echo "sudo"
  else
    echo ""
  fi
}

# ── 2. install Docker Engine bila belum ada ──
install_docker() {
  local SUDO="$1"
  if command -v docker >/dev/null 2>&1; then
    ok "Docker sudah terpasang ($(docker --version | head -c 40))"
    return
  fi
  say "Docker belum ada — menginstal Docker Engine…"
  # pakai skrip resmi get.docker.com (mendukung Ubuntu/Debian/CentOS/dsb)
  curl -fsSL https://get.docker.com | $SUDO sh
  $SUDO systemctl enable --now docker 2>/dev/null || true
  ok "Docker terpasang"
}

# ── 3. pastikan docker compose (plugin v2). Hasil disimpan di var global COMPOSE ──
COMPOSE=""
compose_cmd() {
  if docker compose version >/dev/null 2>&1; then COMPOSE="docker compose"; return 0; fi
  if command -v docker-compose >/dev/null 2>&1; then COMPOSE="docker-compose"; return 0; fi
  COMPOSE=""; return 1
}
install_compose() {
  local SUDO="$1"
  if compose_cmd; then ok "Docker Compose tersedia ($COMPOSE)"; return; fi
  say "Docker Compose belum ada — menginstal plugin compose…"
  if command -v apt-get >/dev/null 2>&1; then
    $SUDO apt-get update -y && $SUDO apt-get install -y docker-compose-plugin || true
  fi
  compose_cmd || die "Gagal memasang docker compose. Pasang manual: https://docs.docker.com/compose/install/"
  ok "Docker Compose terpasang"
}

# ── 4. siapkan .env (wizard interaktif bila belum ada) ──
setup_env() {
  if [ -f "$ENV_FILE" ]; then
    ok ".env sudah ada — dipakai (lewati wizard). Hapus untuk konfigurasi ulang."
    return
  fi
  say "Menyiapkan .env…"
  local pass vault
  # default acak bila non-interaktif (piped) — bisa diganti nanti
  if [ -t 0 ]; then
    read -rsp "  Password panel admin [default: acak]: " pass; echo
    pass="${pass:-$(rand_secret)}"
    read -rsp "  Passphrase vault fleet [default: acak]: " vault; echo
    vault="${vault:-$(rand_secret)}"
  else
    pass="$(rand_secret)"; vault="$(rand_secret)"
  fi
  # mulai dari template example bila ada, else tulis minimal
  if [ -f "$ENV_EXAMPLE" ]; then cp "$ENV_EXAMPLE" "$ENV_FILE"; else : > "$ENV_FILE"; fi
  # set nilai wajib; pertahankan API key yang sudah ada di example bila ada
  set_kv GARUDA_ADMIN_PASSWORD "$pass"
  set_kv GARUDA_VAULT_PASSPHRASE "$vault"
  set_kv GARUDA_TOKEN_TTL "28800"
  set_kv PORT_DASH "18000"
  set_kv PORT_LAB "8080"
  chmod 600 "$ENV_FILE"
  ok ".env dibuat (password & passphrase tersimpan, chmod 600)"
  hr
  say "${B}Kredensial panel Anda:${N}"
  say "  ${C}GARUDA_ADMIN_PASSWORD${N} = ${B}${pass}${N}"
  say "  (simpan baik-baik — tidak ditampilkan lagi)"
  hr
}

# tulis/timpa KEY=VALUE di .env
set_kv() {
  local k="$1" v="$2"
  if grep -q "^${k}=" "$ENV_FILE" 2>/dev/null; then
    sed -i "s|^${k}=.*|${k}=${v}|" "$ENV_FILE"
  else
    printf "%s=%s\n" "$k" "$v" >> "$ENV_FILE"
  fi
}

# ── 5. direktori data runtime ──
prepare_dirs() {
  mkdir -p data reports
  ok "direktori data/ & reports/ siap"
}

# ── 6. build & up ──
build_up() {
  local CC="$1"
  say "Membangun image (pertama kali bisa beberapa menit)…"
  $CC build --pull
  say "Menjalankan semua service…"
  $CC up -d --force-recreate
  ok "service berjalan"
}

# ── 7. healthcheck & ringkasan ──
verify() {
  local CC="$1"
  say "Menunggu orchestrator sehat…"
  local i
  for i in $(seq 1 40); do
    if curl -sf -m 3 http://localhost:18000/ >/dev/null 2>&1; then break; fi
    sleep 2
  done
  hr
  $CC ps --format "table {{.Name}}\t{{.Status}}\t{{.Ports}}" 2>/dev/null || $CC ps
  hr
  if curl -sf -m 3 http://localhost:18000/ >/dev/null 2>&1; then
    ok "Dashboard hidup!"
    printf "\n%s  Buka:%s  %shttp://<IP-VM>:18000/%s\n\n" "$B" "$N" "$C" "$N"
    say "Login pakai GARUDA_ADMIN_PASSWORD dari .env"
  else
    err "orchestrator belum merespons — cek: $CC logs orchestrator"
  fi
}

main() {
  banner
  [ -f docker-compose.yml ] || die "docker-compose.yml tidak ditemukan di $INSTALL_DIR — jalankan dari folder project."
  local SUDO; SUDO="$(need_sudo)"
  say "Direktori install: $INSTALL_DIR"
  install_docker "$SUDO"
  install_compose "$SUDO"   # mengisi var global COMPOSE
  # pastikan user biasa bisa docker tanpa sudo (opsional, abaikan gagal)
  [ -n "$SUDO" ] && $SUDO usermod -aG docker "${SUDO_USER:-$USER}" 2>/dev/null || true
  setup_env
  prepare_dirs
  build_up "$COMPOSE"
  verify "$COMPOSE"
  say "${B}Selesai.${N} Perintah berguna:"
  printf "    %slogs%s   : %s logs -f orchestrator\n" "$C" "$N" "$COMPOSE"
  printf "    %sstop%s   : %s down\n" "$C" "$N" "$COMPOSE"
  printf "    %supdate%s : bash update.sh\n" "$C" "$N"
}
main "$@"
