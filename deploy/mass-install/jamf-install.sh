#!/bin/bash
# jamf-install.sh - Cakra DLP agent on macOS through Jamf Pro (or any MDM that runs
# a root script) (CAKRA-91)
#
# Jamf Pro > Settings > Scripts > New, paste this file, then in a policy set:
#   Parameter 4: panel URL (https://...)
#   Parameter 5: enrollment code (Pengaturan > Koneksi > Kode pendaftaran)
#   Parameter 6: policy key pin, 64 hex (Pengaturan > Kebijakan) - recommended
#   Parameter 7: agent version (default 2.15.0)
# Other MDMs: run as root with CAKRA_PANEL_URL, CAKRA_ENROLL_CODE,
# CAKRA_POLICY_KEY_PIN (and optionally CAKRA_VERSION) in the environment.
#
# Needs Python 3 from python.org (or Command Line Tools) on the Mac. After the
# install, grant Full Disk Access to the agent's Python with a PPPC profile
# (the path is printed at the end of the install log). A Mac that already has the
# agent is skipped. Revoke the code in the panel when the rollout is finished.
set -euo pipefail

PANEL_URL="${4:-${CAKRA_PANEL_URL:-}}"
ENROLL_CODE="${5:-${CAKRA_ENROLL_CODE:-}}"
POLICY_PIN="${6:-${CAKRA_POLICY_KEY_PIN:-}}"
VERSION="${7:-${CAKRA_VERSION:-2.15.0}}"

log() { printf '[cakra-dlp jamf] %s\n' "$*"; }

[ "$(id -u)" -eq 0 ] || { log "run as root"; exit 1; }
case "$PANEL_URL" in https://*) ;; *) log "parameter 4 must be the https:// panel URL"; exit 1 ;; esac
[ -n "$ENROLL_CODE" ] || { log "parameter 5 (enrollment code) is empty"; exit 1; }
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { log "bad version: $VERSION"; exit 1; }

if [ -f /etc/cakra-dlp/dlp_config.json ]; then
    log "agent already installed; nothing to do"
    exit 0
fi

WORK="$(mktemp -d /private/tmp/cakra-dlp-setup.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
NAME="cakra-dlp-macos-$VERSION"
cd "$WORK"
curl -fsSLO "$PANEL_URL/static/downloads/$NAME.tar.gz"
curl -fsSLO "$PANEL_URL/static/downloads/$NAME.tar.gz.sha256"
shasum -a 256 -c "$NAME.tar.gz.sha256"
tar xzf "$NAME.tar.gz"

args=(--panel-url "$PANEL_URL")
[ -n "$POLICY_PIN" ] && args+=(--policy-key-pin "$POLICY_PIN")
rc=0
CAKRA_ENROLL_CODE="$ENROLL_CODE" /bin/bash "$WORK/$NAME/install-macos.sh" "${args[@]}" || rc=$?
ENROLL_CODE=""
# install-macos.sh exit 2 = installed, but the agent has not reported yet
# (usually Full Disk Access is still to be granted)
if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then
    log "install-macos.sh failed (exit $rc)"
    exit "$rc"
fi
log "installed"
exit 0
