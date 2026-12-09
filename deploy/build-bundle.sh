#!/usr/bin/env bash
# Build a deployable CAKRA SIAGA bundle without local runtime state.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-/tmp/opencode/cakra-siaga-live.tar.gz}"
mkdir -p "$(dirname "$OUT")"

tar \
  --exclude='./.git' \
  --exclude='./.git/*' \
  --exclude='./.venv' \
  --exclude='./.venv/*' \
  --exclude='./data' \
  --exclude='./data/*' \
  --exclude='./reports' \
  --exclude='./reports/*' \
  --exclude='./.env' \
  --exclude='./.env.bak-*' \
  --exclude='./.omop' \
  --exclude='./.omop/*' \
  --exclude='./*.log' \
  --exclude='*.db' \
  --exclude='*.db-*' \
  --exclude='*.log' \
  --exclude='*.pid' \
  --exclude='*/__pycache__' \
  --exclude='*/__pycache__/*' \
  --exclude='*.pyc' \
  --exclude='./CAKRA-SIAGA.md' \
  --exclude='./e2e-report.json' \
  --exclude='./feature-audit.json' \
  --exclude='./fp-report.json' \
  --exclude='./ui-audit.json' \
  -czf "$OUT" -C "$ROOT" .

echo "$OUT"
sha256sum "$OUT"
if tar -tzf "$OUT" | grep -qE '(^|/)(data|reports|\.env|\.git)(/|$)'; then
  echo "FATAL: bundle contains forbidden runtime path" >&2
  exit 1
fi
