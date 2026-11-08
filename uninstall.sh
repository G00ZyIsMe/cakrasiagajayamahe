#!/usr/bin/env bash
# CAKRA SIAGA — uninstall: hentikan service & hapus image. Data/.env TIDAK dihapus
# kecuali --purge diberikan.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
CC="$(docker compose version >/dev/null 2>&1 && echo 'docker compose' || echo 'docker-compose')"
echo "[Garuda] menghentikan & menghapus container + image…"
$CC down --rmi local --remove-orphans
if [ "${1:-}" = "--purge" ]; then
  read -rp "Hapus JUGA data/, reports/, dan .env? [y/N] " a
  if [ "$a" = "y" ] || [ "$a" = "Y" ]; then
    rm -rf data reports .env
    echo "[Garuda] data & .env dihapus."
  fi
fi
echo "[Garuda] uninstall selesai."
