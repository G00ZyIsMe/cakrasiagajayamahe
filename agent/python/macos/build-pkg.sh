#!/bin/bash
# =============================================================================
#  build-pkg.sh - buat .pkg + .dmg agent DLP Cakra untuk macOS (CAKRA-86)
#
#  Dijalankan di Mac (butuh pkgbuild, productbuild, hdiutil; tanpa sudo), dari
#  folder hasil ekstrak cakra-dlp-macos-<versi>.tar.gz:
#    bash macos/build-pkg.sh --out ~/Desktop
#  Hasil: cakra-dlp-macos-<versi>.pkg dan cakra-dlp-macos-<versi>.dmg (+ .sha256).
#  TIDAK ditandatangani (belum ada akun Apple Developer): macOS menahan .dmg/.pkg
#  yang diunduh (Gatekeeper). Lihat BACA-DULU.txt di dalam .dmg.
# =============================================================================
set -euo pipefail

OUT="$PWD"
while [ $# -gt 0 ]; do
    case "$1" in
        --out) OUT="${2%/}"; shift 2 ;;
        -h|--help) sed -n '2,12p' "$0" | sed 's/^#  \{0,1\}//'; exit 0 ;;
        *) echo "Opsi tidak dikenal: $1" >&2; exit 1 ;;
    esac
done
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
for t in pkgbuild productbuild hdiutil shasum; do
    command -v "$t" >/dev/null 2>&1 || { echo "$t tidak ada (jalankan di Mac)" >&2; exit 1; }
done
[ -f "$SRC/install-macos.sh" ] && [ -f "$SRC/macos/postinstall" ] \
    || { echo "jalankan dari folder hasil ekstrak cakra-dlp-macos-<versi>" >&2; exit 1; }
VER="$(/usr/bin/python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["agent_version"])' \
       "$SRC/dlp_config.json")"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/cakra-pkg.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

SETUP="$WORK/root/Library/Application Support/CakraDlpSetup"
mkdir -p "$SETUP" "$WORK/scripts" "$WORK/dmg"
(cd "$SRC" && tar -cf - --exclude './macos/build-pkg.sh' .) | (cd "$SETUP" && tar -xf -)
chmod -R u+rwX,go+rX,go-w "$WORK/root"
chmod 0755 "$SETUP/install-macos.sh"
cp "$SRC/macos/postinstall" "$WORK/scripts/postinstall"
chmod 0755 "$WORK/scripts/postinstall"

pkgbuild --root "$WORK/root" --scripts "$WORK/scripts" --identifier com.cakra.dlp.agent \
    --version "$VER" --install-location / --ownership recommended \
    "$WORK/component.pkg" >/dev/null
PKG="$OUT/cakra-dlp-macos-$VER.pkg"
productbuild --identifier com.cakra.dlp.agent --version "$VER" \
    --package "$WORK/component.pkg" "$PKG" >/dev/null

cp "$PKG" "$WORK/dmg/"
cp "$SRC/macos/BACA-DULU.txt" "$WORK/dmg/BACA-DULU.txt"
DMG="$OUT/cakra-dlp-macos-$VER.dmg"
rm -f "$DMG"
hdiutil create -quiet -volname "Cakra DLP $VER" -srcfolder "$WORK/dmg" -fs HFS+ \
    -format UDZO -ov "$DMG"

for f in "$PKG" "$DMG"; do
    (cd "$OUT" && shasum -a 256 "$(basename "$f")" > "$(basename "$f").sha256")
    echo "$f $(cut -d' ' -f1 < "$f.sha256")"
done
