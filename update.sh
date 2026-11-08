#!/usr/bin/env bash
# CAKRA SIAGA — update cepat: rebuild image & restart (data & .env dipertahankan)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
CC="$(docker compose version >/dev/null 2>&1 && echo 'docker compose' || echo 'docker-compose')"
echo "[Garuda] rebuild & restart…"
$CC up -d --build --force-recreate
echo "[Garuda] selesai. Status:"
$CC ps
