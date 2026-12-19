#!/usr/bin/env bash
# =============================================================================
#  install-linux.sh - pasang agent DLP Cakra di Ubuntu 22.04 / 24.04 (CAKRA-65)
#
#  Jalankan sebagai root dari folder hasil ekstrak cakra-dlp-linux-<versi>.tar.gz:
#    sudo ./install-linux.sh --panel-url https://panel.contoh.id --token cakra_dlp_... \
#         --policy-key-pin <64 hex>
#
#  Token boleh lewat env supaya tidak terlihat di daftar proses / history:
#    sudo CAKRA_DLP_TOKEN=cakra_dlp_... ./install-linux.sh --panel-url https://...
#
#  Opsi (sama dengan Install-PythonAgent.ps1 di Windows):
#    --panel-url URL        alamat panel, wajib https:// (http hanya dengan --allow-insecure)
#    --token TOKEN          token PC dari panel (Pengaturan > Koneksi), atau env CAKRA_DLP_TOKEN
#    --enroll-code KODE     CAKRA-91, banyak PC: kode pendaftaran dari panel (Pengaturan >
#                           Koneksi > Kode pendaftaran) sebagai pengganti --token, atau env
#                           CAKRA_ENROLL_CODE. PC mendaftar sendiri dan menerima tokennya
#                           (plus token remote bila kode mengizinkan). Gagal = PC tidak diubah.
#    --policy-key-pin HEX   SHA-256 kunci tanda tangan panel (Pengaturan > Kebijakan).
#                           Tanpa pin agent mempercayai kunci pertama dari panel (TOFU).
#    --tls-pin HEX          SHA-256 sertifikat panel (panel dengan sertifikat self-signed)
#    --watch-path DIR       folder yang dipantau (boleh diulang). Bawaan: Documents/Dokumen,
#                           Desktop, Downloads/Unduhan setiap pengguna di /home
#    --interval DETIK       jeda antar scan (bawaan 60)
#    --config-refresh DETIK jeda tarik kebijakan panel (bawaan 300)
#    --enable-prevent       izinkan tindakan blokir lokal (sesuai mode panel)
#    --python PATH          python3 yang dipakai (bawaan: python3 di PATH)
#    --no-venv              pakai python3 sistem + paket apt, tanpa venv di /opt
#    --skip-deps            jangan pip install (paket sudah ada)
#    --skip-panel-check     lewati cek koneksi ke panel (PC belum punya jaringan)
#    --allow-insecure       izinkan panel http:// (uji lokal saja)
#    --prefix DIR           pasang di bawah DIR (uji; tanpa root, tanpa systemctl; semua
#                           path di config dan unit ikut DIR)
#    --dry-run              tampilkan langkah tanpa mengubah apa pun
#    --uninstall            hapus agent; wajib --uninstall-code (atau env CAKRA_UNINSTALL_CODE)
#    --uninstall-code KODE  kode sekali pakai dari panel (Pengaturan > Koneksi > token PC)
#    --remote-token TOKEN   token Remote Assist PC ini (panel: Remote Assist > Agent), atau
#                           env CAKRA_REMOTE_TOKEN. Tanpa ini unit remote tidak dipasang.
#    --no-session           jangan pasang unit sesi pengguna (clipboard, aplikasi chat,
#                           watermark, Remote Assist); hanya service root
#    --install-optional     apt-get install paket desktop opsional (python3-tk,
#                           libnotify-bin, xclip, wl-clipboard). Tanpa opsi ini installer
#                           hanya menyebut paket yang belum ada.
#    --upgrade              (CAKRA-90) ganti program agent yang sudah terpasang dengan isi
#                           folder ini: config, token, kunci, state dan unit tetap; tidak
#                           pernah mencopot agent. Dipakai tugas update otomatis
#                           (cakra-dlp-update.service); boleh juga dijalankan manual.
#
#  Hasil: /opt/cakra-dlp (program), /etc/cakra-dlp/dlp_config.json (0600, berisi token),
#  /var/lib/cakra-dlp (state, log, karantina), service systemd cakra-dlp.service (root).
#  CAKRA-87: unit systemd --user untuk setiap pengguna desktop (cakra-dlp-clipboard,
#  cakra-dlp-watermark, cakra-dlp-remote) dengan config /etc/cakra-dlp/user-config.json
#  (0644, tanpa rahasia lain selain token PC). Lihat README.md bagian Linux.
# =============================================================================
set -euo pipefail

SERVICE=cakra-dlp
PANEL_URL=""
TOKEN="${CAKRA_DLP_TOKEN:-}"
POLICY_PIN=""
TLS_PIN=""
WATCH_PATHS=()
INTERVAL=60
REFRESH=300
PREVENT=0
PYTHON=""
USE_VENV=1
SKIP_DEPS=0
SKIP_CHECK=0
ALLOW_INSECURE=0
PREFIX=""
DRY=0
UNINSTALL=0
UNINSTALL_CODE="${CAKRA_UNINSTALL_CODE:-}"
REMOTE_TOKEN="${CAKRA_REMOTE_TOKEN:-}"
ENROLL_CODE="${CAKRA_ENROLL_CODE:-}"   # CAKRA-91
SESSION=1
INSTALL_OPTIONAL=0
UPGRADE=0

say()  { printf '[*] %s\n' "$*"; }
ok()   { printf '[+] %s\n' "$*"; }
warn() { printf '[~] %s\n' "$*" >&2; }
die()  { printf '[!] %s\n' "$1" >&2; exit "${2:-1}"; }

usage() { sed -n '2,54p' "$0" | sed 's/^#  \{0,1\}//'; exit "${1:-0}"; }

need_arg() { [ $# -ge 2 ] && [ -n "$2" ] || die "Opsi $1 butuh nilai."; }

# CAKRA-93: mesin YARA opsional. yara-python dulu; tanpa wheel untuk Python ini (3.14)
# YARA-X (yara-x, satu wheel untuk Python 3.9+). Gagal keduanya = aturan YARA mati saja.
install_yara() {
    if run "$1" -I -m pip install --disable-pip-version-check -q --no-cache-dir \
            --only-binary=:all: "yara-python>=4.3,<5" 2>/dev/null; then
        return 0
    fi
    if run "$1" -I -m pip install --disable-pip-version-check -q --no-cache-dir \
            --only-binary=:all: "yara-x>=1.0,<2" 2>/dev/null; then
        ok "yara-x terpasang (aturan YARA aktif lewat YARA-X)"
        return 0
    fi
    warn "yara-python / yara-x tidak terpasang; aturan YARA mati, deteksi lain jalan."
}

# CAKRA-93: upgrade dari agen tanpa mesin YARA (mis. Python 3.14) memasang YARA-X.
has_yara() { "$1" -I -c 'import yara' 2>/dev/null || "$1" -I -c 'import yara_x' 2>/dev/null; }

while [ $# -gt 0 ]; do
    case "$1" in
        --panel-url) need_arg "$@"; PANEL_URL="$2"; shift 2 ;;
        --token) need_arg "$@"; TOKEN="$2"; shift 2 ;;
        --policy-key-pin) need_arg "$@"; POLICY_PIN="$2"; shift 2 ;;
        --tls-pin) need_arg "$@"; TLS_PIN="$2"; shift 2 ;;
        --watch-path) need_arg "$@"; WATCH_PATHS+=("$2"); shift 2 ;;
        --interval) need_arg "$@"; INTERVAL="$2"; shift 2 ;;
        --config-refresh) need_arg "$@"; REFRESH="$2"; shift 2 ;;
        --enable-prevent) PREVENT=1; shift ;;
        --python) need_arg "$@"; PYTHON="$2"; shift 2 ;;
        --no-venv) USE_VENV=0; shift ;;
        --skip-deps) SKIP_DEPS=1; shift ;;
        --skip-panel-check) SKIP_CHECK=1; shift ;;
        --allow-insecure) ALLOW_INSECURE=1; shift ;;
        --prefix) need_arg "$@"; PREFIX="${2%/}"; shift 2 ;;
        --dry-run) DRY=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        --uninstall-code) need_arg "$@"; UNINSTALL_CODE="$2"; shift 2 ;;
        --remote-token) need_arg "$@"; REMOTE_TOKEN="$2"; shift 2 ;;
        --enroll-code) need_arg "$@"; ENROLL_CODE="$2"; shift 2 ;;  # CAKRA-91
        --no-session) SESSION=0; shift ;;
        --install-optional) INSTALL_OPTIONAL=1; shift ;;
        --upgrade) UPGRADE=1; shift ;;
        -h|--help) usage 0 ;;
        *) die "Opsi tidak dikenal: $1 (lihat --help)" ;;
    esac
done

APP_DIR="$PREFIX/opt/cakra-dlp"
ETC_DIR="$PREFIX/etc/cakra-dlp"
VAR_DIR="$PREFIX/var/lib/cakra-dlp"
CFG="$ETC_DIR/dlp_config.json"
UNIT="$PREFIX/etc/systemd/system/$SERVICE.service"
UDEV_RULE="$PREFIX/etc/udev/rules.d/99-cakra-dlp-usb-readonly.rules"
# CAKRA-87: unit sesi pengguna (systemd --user, berlaku untuk semua pengguna desktop)
USER_CFG="$ETC_DIR/user-config.json"
USER_UNIT_DIR="$PREFIX/etc/systemd/user"
AUTOSTART="$PREFIX/etc/xdg/autostart/cakra-dlp-session.desktop"
USER_UNITS=(cakra-dlp-clipboard.service cakra-dlp-watermark.service cakra-dlp-remote.service)
# CAKRA-90: tugas update otomatis (di luar sandbox service; dijalankan agent dan saat boot)
UPDATE_UNIT="$PREFIX/etc/systemd/system/cakra-dlp-update.service"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Dengan --prefix (uji) tidak ada systemctl, udevadm atau cek root.
LIVE=1
[ -n "$PREFIX" ] && LIVE=0

run() {
    if [ "$DRY" -eq 1 ]; then
        printf '    (dry-run) %s\n' "$*"
        return 0
    fi
    "$@"
}

is_hex64() { [[ "$1" =~ ^[0-9a-fA-F]{64}$ ]]; }

find_python() {
    local p="${PYTHON:-}"
    if [ -z "$p" ]; then
        p="$(command -v python3 || true)"
    fi
    [ -n "$p" ] && [ -x "$p" ] || die "python3 tidak ditemukan. Pasang: sudo apt install python3 python3-venv"
    "$p" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' \
        || die "Butuh Python 3.8 atau lebih baru ($p)."
    printf '%s' "$p"
}

agent_python() {
    if [ "$USE_VENV" -eq 1 ]; then
        printf '%s' "$APP_DIR/venv/bin/python"
    else
        printf '%s' "$SYS_PY"
    fi
}

# CAKRA-87: perintah systemctl --user untuk setiap pengguna yang sedang login (uid >= 1000).
# Best effort: pengguna yang belum login mendapat unit saat login berikutnya.
for_logged_users() {
    command -v loginctl >/dev/null 2>&1 || return 0
    local uid name
    while read -r uid name _rest; do
        [[ "$uid" =~ ^[0-9]+$ ]] && [ "$uid" -ge 1000 ] && [ "$uid" -ne 65534 ] || continue
        run systemctl --user -M "$name@" "$@" 2>/dev/null || true
    done < <(loginctl list-users --no-legend 2>/dev/null)
}

stop_service() {
    if [ "$LIVE" -eq 1 ] && command -v systemctl >/dev/null 2>&1; then
        run systemctl stop "$SERVICE.service" 2>/dev/null || true
    fi
}

# -----------------------------------------------------------------------------
# Cek awal
# -----------------------------------------------------------------------------
if [ "$LIVE" -eq 1 ] && [ "$DRY" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    die "Jalankan sebagai root: sudo $0 ..."
fi
if [ "$LIVE" -eq 1 ] && [ "$(uname -s)" != "Linux" ]; then
    die "Installer ini untuk Linux. Windows: Install-PythonAgent.ps1."
fi
SYS_PY="$(find_python)"

# -----------------------------------------------------------------------------
# CAKRA-90: unit tugas update. Type=simple supaya boot tidak menunggu masa cek sehat
# (maks 10 menit). Tidak memakai sandbox service: tugas ini mengganti /opt/cakra-dlp.
# -----------------------------------------------------------------------------
write_update_unit() {   # python
    [ "$DRY" -eq 1 ] && { printf '    (dry-run) unit %s\n' "$UPDATE_UNIT"; return 0; }
    mkdir -p "$(dirname "$UPDATE_UNIT")"
    cat > "$UPDATE_UNIT" <<UPDEOF
# Cakra DLP (CAKRA-90): update agen otomatis. Dipasang oleh install-linux.sh.
# Hanya memasang paket yang cocok dengan entri bertanda tangan panel; tidak pernah mencopot agen.
[Unit]
Description=Cakra Siaga DLP: update agen
After=network-online.target

[Service]
Type=simple
User=root
ExecStart=$1 -u -E -s -B $APP_DIR/cakra_updater.py --config $CFG --run
TimeoutStopSec=60
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UPDEOF
    chmod 0644 "$UPDATE_UNIT"
}

# =============================================================================
# CAKRA-90: MODE UPGRADE (update agen otomatis). Blok terpisah dari pemasangan baru.
#   - butuh agent yang sudah terpasang (dlp_config.json ada); config, token, pin,
#     state, folder pantau dan unit sesi TIDAK disentuh (hanya agent_version)
#   - hanya mengganti file program, lalu menjalankan ulang service
#   - tidak pernah menghapus agent, config atau state: tidak ada jalan pintas di
#     sekitar kode uninstall (CAKRA-66)
# Exit bukan 0 = tugas update memulihkan versi lama.
# =============================================================================
if [ "$UPGRADE" -eq 1 ]; then
    [ "$UNINSTALL" -eq 0 ] || die "--upgrade tidak bisa digabung dengan --uninstall."
    [ -f "$CFG" ] && [ -d "$APP_DIR" ] || die "--upgrade butuh agent yang sudah terpasang ($CFG)." 4
    for f in dlp_agent.py uninstall_guard.py cakra_updater.py cakra_integrity.py dlp_config.json requirements.txt install-linux.sh; do
        [ -f "$SRC_DIR/$f" ] && [ ! -L "$SRC_DIR/$f" ] || die "Paket upgrade tidak lengkap: $f" 4
    done
    NEWVER="$("$SYS_PY" -I -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8-sig"))["agent_version"])' "$SRC_DIR/dlp_config.json")" \
        || die "Versi paket tidak terbaca." 4
    [[ "$NEWVER" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Versi paket tidak valid: $NEWVER" 4
    if [ -x "$APP_DIR/venv/bin/python" ]; then USE_VENV=1; else USE_VENV=0; fi
    PY="$(agent_python)"
    say "Upgrade agent DLP Cakra ke $NEWVER ($APP_DIR)"
    OLD_REQ="$(sha256sum "$APP_DIR/requirements.txt" 2>/dev/null | cut -d' ' -f1 || true)"
    NEW_REQ="$(sha256sum "$SRC_DIR/requirements.txt" | cut -d' ' -f1)"
    stop_service
    for old in "$APP_DIR"/*; do
        [ -e "$old" ] || continue
        [ "$(basename "$old")" = "venv" ] && continue
        run rm -rf "$old"
    done
    (cd "$SRC_DIR" && find . -type f \( -name '*.py' -o -name '*.json' -o -name '*.js' -o -name '*.txt' \
         -o -name '*.md' -o -name '*.sh' -o -name '*.yar' \) -not -path './tests*' -not -path './state/*' \
         -not -path './venv/*' -not -name 'integrity.json' -print0) |
    while IFS= read -r -d '' rel; do
        rel="${rel#./}"
        run install -D -m 0644 "$SRC_DIR/$rel" "$APP_DIR/$rel"
    done
    run chmod 0755 "$APP_DIR/install-linux.sh" 2>/dev/null || true
    if [ "$DRY" -eq 0 ] && [ "$(id -u)" -eq 0 ]; then
        chown -R root:root "$APP_DIR"
    fi
    if [ "$USE_VENV" -eq 1 ] && [ "$SKIP_DEPS" -eq 0 ] && [ "$OLD_REQ" != "$NEW_REQ" ]; then
        say "requirements.txt berubah: pip install"
        run "$PY" -I -m pip install --disable-pip-version-check -q --no-cache-dir --prefer-binary \
            -r "$APP_DIR/requirements.txt" || die "pip install gagal saat upgrade." 5
    fi
    if [ "$SKIP_DEPS" -eq 0 ] && [ "$DRY" -eq 0 ] && ! has_yara "$PY"; then
        install_yara "$PY"
    fi
    [ "$DRY" -eq 1 ] || "$PY" -I -B "$APP_DIR/cakra_updater.py" --config "$CFG" --set-version "$NEWVER" \
        || die "agent_version di config tidak bisa diganti." 5
    if [ "$DRY" -eq 0 ]; then
        (cd "$APP_DIR" && "$SYS_PY" -I -B -c \
            'import sys; sys.path.insert(0, sys.argv[1]); import cakra_integrity as c; c.write_manifest("integrity.json", c.build_manifest("."))' \
            "$APP_DIR")
        chmod 0644 "$APP_DIR/integrity.json"
    fi
    write_update_unit "$PY"
    if [ "$LIVE" -eq 1 ] && command -v systemctl >/dev/null 2>&1; then
        run systemctl daemon-reload
        run systemctl enable cakra-dlp-update.service >/dev/null 2>&1 || warn "unit update tidak bisa di-enable"
        run systemctl restart "$SERVICE.service" || die "service $SERVICE tidak mau jalan setelah upgrade." 6
        active_user=()
        for u in "${USER_UNITS[@]}"; do [ -f "$USER_UNIT_DIR/$u" ] && active_user+=("$u"); done
        [ "${#active_user[@]}" -gt 0 ] && for_logged_users restart "${active_user[@]}"
    fi
    ok "Upgrade ke $NEWVER selesai; config dan state tidak diubah."
    exit 0
fi

# -----------------------------------------------------------------------------
# UNINSTALL (CAKRA-66: hanya dengan kode dari panel)
# -----------------------------------------------------------------------------
if [ "$UNINSTALL" -eq 1 ]; then
    say "Uninstall agent DLP Cakra"
    if [ ! -d "$APP_DIR" ] && [ ! -f "$CFG" ]; then
        ok "Agent tidak terpasang di $APP_DIR. Tidak ada yang dihapus."
        exit 0
    fi
    if [ -z "$UNINSTALL_CODE" ]; then
        warn "Uninstall butuh kode dari panel: Pengaturan > Koneksi > token PC ini > Kode uninstall."
        die "Lalu: sudo $0 --uninstall --uninstall-code XXXX-XXXX-XXXX-XXXX"
    fi
    GUARD="$APP_DIR/uninstall_guard.py"
    [ -f "$GUARD" ] || GUARD="$SRC_DIR/uninstall_guard.py"
    PY="$(agent_python)"
    [ -x "$PY" ] || PY="$SYS_PY"
    [ -f "$GUARD" ] || die "uninstall_guard.py tidak ada; kode tidak bisa diperiksa. Tidak ada yang dihapus."
    say "Memeriksa kode uninstall"
    rc=0
    # Kode lewat env, bukan argumen (tidak terlihat di ps / audit exec).
    CAKRA_UNINSTALL_CODE="$UNINSTALL_CODE" \
        "$PY" -E -s -B "$GUARD" --config "$CFG" --user "${SUDO_USER:-$(id -un)}" || rc=$?
    if [ "$rc" -eq 3 ]; then
        die "Kode uninstall DITOLAK. Agent tetap terpasang; percobaan ini dilaporkan ke panel." 3
    elif [ "$rc" -ne 0 ]; then
        die "Kode uninstall tidak bisa diperiksa (kode $rc). Agent tetap terpasang." "$rc"
    fi
    ok "Kode uninstall diterima"
    if [ "$LIVE" -eq 1 ] && command -v systemctl >/dev/null 2>&1; then
        run systemctl disable --now "$SERVICE.service" 2>/dev/null || true
    fi
    run rm -f "$UNIT"
    # CAKRA-90: tugas update
    if [ "$LIVE" -eq 1 ] && command -v systemctl >/dev/null 2>&1; then
        run systemctl disable --now cakra-dlp-update.service 2>/dev/null || true
    fi
    run rm -f "$UPDATE_UNIT"
    # CAKRA-87: unit sesi pengguna
    if [ "$LIVE" -eq 1 ] && command -v systemctl >/dev/null 2>&1; then
        for_logged_users stop "${USER_UNITS[@]}"
        run systemctl --global disable "${USER_UNITS[@]}" 2>/dev/null || true
    fi
    for u in "${USER_UNITS[@]}"; do
        run rm -f "$USER_UNIT_DIR/$u"
    done
    run rm -f "$AUTOSTART"
    # Blokir USB milik agent dicabut, supaya USB tidak terkunci tanpa ada yang mengelola.
    if [ -f "$UDEV_RULE" ] && grep -q "Cakra DLP (CAKRA-65)" "$UDEV_RULE"; then
        run rm -f "$UDEV_RULE"
        if [ "$LIVE" -eq 1 ]; then
            run udevadm control --reload-rules || true
            for ro in /sys/block/sd*/ro; do
                [ -e "$ro" ] || continue
                d="$(basename "$(dirname "$ro")")"
                case "$(readlink -f "/sys/block/$d")" in
                    */usb*) run blockdev --setrw "/dev/$d" || true ;;
                esac
            done
        fi
        ok "Blokir USB dari agent dicabut"
    fi
    run rm -rf "$APP_DIR" "$ETC_DIR" "$VAR_DIR"
    [ "$LIVE" -eq 1 ] && command -v systemctl >/dev/null 2>&1 && run systemctl daemon-reload
    ok "Agent DLP Cakra dihapus."
    say "Data per pengguna (~/.local/state/cakra-dlp, ~/.config/cakra-dlp) tidak disentuh."
    exit 0
fi

# -----------------------------------------------------------------------------
# Validasi parameter (sebelum PC diubah)
# -----------------------------------------------------------------------------
[ -n "$PANEL_URL" ] || die "--panel-url wajib diisi (mis. https://panel.contoh.id)."
PANEL_URL="${PANEL_URL%/}"
case "$PANEL_URL" in
    https://*) ;;
    http://*) [ "$ALLOW_INSECURE" -eq 1 ] || die "Panel harus https://. Untuk uji lokal saja: --allow-insecure." ;;
    *) die "Alamat panel harus diawali https:// ($PANEL_URL)." ;;
esac
# ===== BEGIN CAKRA-91: enrollment code (mass install) =====
if [ -n "$ENROLL_CODE" ]; then
    [ -z "$TOKEN" ] || die "Pilih salah satu: --token atau --enroll-code."
    [[ "$ENROLL_CODE" =~ ^[A-Za-z0-9\ -]{1,64}$ ]] || die "--enroll-code tidak valid."
    [ "$SKIP_CHECK" -eq 0 ] || die "--enroll-code butuh koneksi ke panel; tidak bisa dengan --skip-panel-check."
fi
# ===== END CAKRA-91 =====
[ -n "$TOKEN" ] || [ -n "$ENROLL_CODE" ] || die "--token (atau env CAKRA_DLP_TOKEN) wajib: token PC dari panel, Pengaturan > Koneksi. Banyak PC: --enroll-code."
if [ -n "$POLICY_PIN" ]; then
    is_hex64 "$POLICY_PIN" || die "--policy-key-pin harus 64 digit hex."
else
    warn "Tanpa --policy-key-pin agent mempercayai kunci pertama dari panel (TOFU). Untuk produksi: isi pin."
fi
if [ -n "$TLS_PIN" ]; then
    is_hex64 "$TLS_PIN" || die "--tls-pin harus 64 digit hex."
fi
if [ -n "$REMOTE_TOKEN" ]; then
    [[ "$REMOTE_TOKEN" =~ ^[A-Za-z0-9._~+/=-]{16,512}$ ]] || die "--remote-token tidak valid."
    [ "$SESSION" -eq 1 ] || die "--remote-token butuh unit sesi pengguna (tanpa --no-session)."
fi
[[ "$INTERVAL" =~ ^[0-9]+$ ]] && [ "$INTERVAL" -ge 10 ] || die "--interval minimal 10 detik."
[[ "$REFRESH" =~ ^[0-9]+$ ]] && [ "$REFRESH" -ge 60 ] || die "--config-refresh minimal 60 detik."
for f in dlp_agent.py cakra_platform.py linux_desktop.py panel_check.py uninstall_guard.py cakra_updater.py dlp_config.json requirements.txt; do
    [ -f "$SRC_DIR/$f" ] || die "File agent tidak ditemukan: $f (jalankan dari folder hasil ekstrak)."
done
for d in malware native; do
    [ -d "$SRC_DIR/$d" ] || die "Folder agent tidak ditemukan: $d (jalankan dari folder hasil ekstrak)."
done

# ===== BEGIN CAKRA-91: enrollment code (mass install) =====
# Kode pendaftaran -> token PC ini (panel_check.py --enroll: TLS, pin, proxy sama
# dengan agent). Kode lewat env, token ke file 0600 sementara, tidak ke layar. Kunci
# instalasi acak di $ETC_DIR/enroll.key: installer yang diulang di PC ini tidak
# ditolak sebagai PC kedua (hilang saat uninstall).
if [ -n "$ENROLL_CODE" ]; then
    if [ "$DRY" -eq 1 ]; then
        say "(dry-run) PC akan didaftarkan ke panel dengan kode pendaftaran; cek panel dilewati."
        TOKEN="cakra_dlp_dry_run"
        SKIP_CHECK=1
    else
        say "Mendaftarkan PC ini ke panel dengan kode pendaftaran"
        ENROLL_OUT="$(mktemp "${TMPDIR:-/tmp}/cakra-enroll.XXXXXX")"
        trap 'rm -f "$ENROLL_OUT"' EXIT
        enroll_args=(-E -s -B "$SRC_DIR/panel_check.py" --enroll --panel-url "$PANEL_URL"
                     --template "$SRC_DIR/dlp_config.json" --key-file "$ETC_DIR/enroll.key"
                     --out "$ENROLL_OUT")
        [ -n "$TLS_PIN" ] && enroll_args+=(--tls-pin "$TLS_PIN")
        rc=0
        (cd "$SRC_DIR" && CAKRA_ENROLL_CODE="$ENROLL_CODE" "$SYS_PY" "${enroll_args[@]}") || rc=$?
        [ "$rc" -eq 0 ] || die "Pendaftaran PC gagal (kode $rc). PC tidak diubah. Cek kode di panel: Pengaturan > Koneksi > Kode pendaftaran." "$rc"
        enroll_field() {
            "$SYS_PY" -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]] or "")' \
                "$ENROLL_OUT" "$1"
        }
        TOKEN="$(enroll_field dlp_token)"
        case "$TOKEN" in cakra_dlp_*) ;; *) die "Panel tidak mengirim token PC. PC tidak diubah." ;; esac
        ENROLL_REMOTE="$(enroll_field remote_token)"
        if [ -n "$ENROLL_REMOTE" ] && [ -z "$REMOTE_TOKEN" ]; then
            if [ "$SESSION" -eq 1 ]; then
                REMOTE_TOKEN="$ENROLL_REMOTE"
            else
                warn "Token Remote Assist diterima, tetapi --no-session: unit remote tidak dipasang."
            fi
        fi
        rm -f "$ENROLL_OUT"
    fi
fi
# ===== END CAKRA-91 =====

# -----------------------------------------------------------------------------
# Cek koneksi panel (CAKRA-75) dengan kode agent sendiri, sebelum apa pun diubah
# -----------------------------------------------------------------------------
if [ "$SKIP_CHECK" -eq 1 ]; then
    warn "Cek koneksi panel dilewati (--skip-panel-check)."
else
    say "Cek koneksi ke panel $PANEL_URL"
    check_args=(-E -s -B "$SRC_DIR/panel_check.py" --panel-url "$PANEL_URL"
                --template "$SRC_DIR/dlp_config.json")
    [ -n "$TLS_PIN" ] && check_args+=(--tls-pin "$TLS_PIN")
    [ -n "$POLICY_PIN" ] && check_args+=(--policy-key-pin "$POLICY_PIN")
    rc=0
    (cd "$SRC_DIR" && CAKRA_DLP_TOKEN="$TOKEN" "$SYS_PY" "${check_args[@]}") || rc=$?
    if [ "$rc" -ne 0 ]; then
        die "Panel belum bisa dipakai (kode $rc). PC tidak diubah. Perbaiki lalu ulangi, atau --skip-panel-check." "$rc"
    fi
fi

# -----------------------------------------------------------------------------
# Salin program
# -----------------------------------------------------------------------------
say "Memasang agent ke $APP_DIR"
stop_service
run mkdir -p "$APP_DIR" "$ETC_DIR" "$VAR_DIR/state" "$VAR_DIR/data"
run chmod 0755 "$APP_DIR"
run chmod 0700 "$ETC_DIR" "$VAR_DIR"
# file lama dihapus dulu (kecuali venv), supaya modul yang sudah tidak ada ikut hilang
if [ -d "$APP_DIR" ]; then
    for old in "$APP_DIR"/*; do
        [ -e "$old" ] || continue
        [ "$(basename "$old")" = "venv" ] && continue
        run rm -rf "$old"
    done
fi
(cd "$SRC_DIR" && find . -type f \( -name '*.py' -o -name '*.json' -o -name '*.js' -o -name '*.txt' \
     -o -name '*.md' -o -name '*.sh' -o -name '*.yar' \) -not -path './tests*' -not -path './state/*' \
     -not -path './venv/*' -not -name 'integrity.json' -print0) |
while IFS= read -r -d '' rel; do
    rel="${rel#./}"
    run install -D -m 0644 "$SRC_DIR/$rel" "$APP_DIR/$rel"
done
run chmod 0755 "$APP_DIR/install-linux.sh" 2>/dev/null || true
if [ "$DRY" -eq 0 ] && [ "$(id -u)" -eq 0 ]; then
    chown -R root:root "$APP_DIR" "$ETC_DIR" "$VAR_DIR"
fi
ok "Program: $APP_DIR"

# -----------------------------------------------------------------------------
# Python + paket
# -----------------------------------------------------------------------------
if [ "$USE_VENV" -eq 1 ]; then
    if [ ! -x "$APP_DIR/venv/bin/python" ]; then
        say "Membuat venv $APP_DIR/venv"
        run "$SYS_PY" -I -m venv "$APP_DIR/venv" \
            || die "venv gagal dibuat. Pasang: sudo apt install python3-venv, lalu ulangi."
    fi
    if [ "$SKIP_DEPS" -eq 0 ]; then
        say "Memasang paket Python (pip)"
        # CAKRA-85: -I (tanpa folder kerja / PYTHONPATH), tanpa cache milik pengguna lain,
        # wheel lebih dulu (paket sumber menjalankan setup.py sebagai root)
        run "$APP_DIR/venv/bin/python" -I -m pip install --disable-pip-version-check -q \
            --no-cache-dir --prefer-binary \
            -r "$APP_DIR/requirements.txt" || die "pip install gagal (cek jaringan / proxy)."
        # CAKRA-83/93: mesin YARA opsional; gagal = aturan YARA mati saja
        install_yara "$APP_DIR/venv/bin/python"
    fi
elif [ "$SKIP_DEPS" -eq 0 ]; then
    warn "--no-venv: pastikan paket tersedia, mis.: sudo apt install python3-cryptography \\"
    warn "  python3-docx python3-openpyxl python3-pdfplumber python3-psutil python3-watchdog"
fi
PY="$(agent_python)"

# -----------------------------------------------------------------------------
# CAKRA-87: paket desktop opsional (clipboard, popup, watermark, Remote Assist).
# Tidak dipasang dari internet kecuali dengan --install-optional.
# -----------------------------------------------------------------------------
OPTIONAL_APT=(python3-tk libnotify-bin xclip wl-clipboard)
[ "$USE_VENV" -eq 0 ] && OPTIONAL_APT+=(python3-xlib)
if [ "$SESSION" -eq 1 ] && [ "$INSTALL_OPTIONAL" -eq 1 ]; then
    if [ "$LIVE" -eq 1 ] && command -v apt-get >/dev/null 2>&1; then
        say "Memasang paket desktop opsional: ${OPTIONAL_APT[*]}"
        run apt-get install -y --no-install-recommends "${OPTIONAL_APT[@]}" \
            || warn "Sebagian paket opsional gagal dipasang; agent tetap jalan dengan fitur yang ada."
    else
        warn "--install-optional dilewati (bukan apt / mode --prefix)."
    fi
fi
if [ "$SESSION" -eq 1 ]; then
    missing=()
    if [ "$DRY" -eq 0 ] && [ -x "$PY" ]; then
        "$PY" -I -c 'import tkinter' 2>/dev/null \
            || missing+=("python3-tk (dialog persetujuan + bar merah Remote Assist)")
        "$PY" -I -c 'import Xlib' 2>/dev/null \
            || missing+=("python3-xlib atau pip python-xlib (clipboard, aplikasi chat, watermark X11)")
    fi
    command -v notify-send >/dev/null 2>&1 || missing+=("libnotify-bin (popup ke pengguna)")
    command -v xclip >/dev/null 2>&1 || command -v xsel >/dev/null 2>&1 \
        || missing+=("xclip (cadangan clipboard X11)")
    command -v wl-paste >/dev/null 2>&1 || missing+=("wl-clipboard (clipboard Wayland KDE/sway)")
    if [ "${#missing[@]}" -gt 0 ]; then
        warn "Paket desktop opsional belum ada (fitur terkait mati atau terbatas):"
        for m in "${missing[@]}"; do warn "  - $m"; done
        warn "Pasang: sudo apt install ${OPTIONAL_APT[*]}   (atau ulangi installer dengan --install-optional)"
    fi
fi

# -----------------------------------------------------------------------------
# Config (berisi token: 0600 root, ditulis lewat file sementara yang sudah 0600)
# -----------------------------------------------------------------------------
say "Menulis config $CFG"
if [ "${#WATCH_PATHS[@]}" -eq 0 ]; then
    for home in "$PREFIX"/home/*; do
        [ -d "$home" ] || continue
        for sub in Documents Dokumen Desktop Downloads Unduhan; do
            [ -d "$home/$sub" ] && WATCH_PATHS+=("$home/$sub")
        done
    done
fi
WATCH_JSON="$(printf '%s\n' "${WATCH_PATHS[@]+"${WATCH_PATHS[@]}"}" | "$SYS_PY" -I -c \
    'import json,sys; print(json.dumps([l for l in sys.stdin.read().splitlines() if l]))')"
if [ "$DRY" -eq 1 ]; then
    printf '    (dry-run) config: panel_url=%s watch_paths=%s\n' "$PANEL_URL" "$WATCH_JSON"
else
    umask 077
    CAKRA_DLP_TOKEN="$TOKEN" CAKRA_PANEL_URL="$PANEL_URL" CAKRA_TLS_PIN="$TLS_PIN" \
    CAKRA_POLICY_PIN="$POLICY_PIN" CAKRA_WATCH="$WATCH_JSON" CAKRA_VAR="$VAR_DIR" \
    CAKRA_REMOTE_TOKEN="$REMOTE_TOKEN" \
    "$SYS_PY" -I - "$SRC_DIR/dlp_config.json" "$CFG" <<'PYCFG'
import json, os, sys
src, dst = sys.argv[1], sys.argv[2]
with open(src, encoding="utf-8-sig") as f:
    cfg = json.load(f)
var = os.environ["CAKRA_VAR"]
cfg.update(panel_url=os.environ["CAKRA_PANEL_URL"], dlp_token=os.environ["CAKRA_DLP_TOKEN"],
           mode="detect", verify_tls=True, insecure_tls=False,
           tls_pin_sha256=os.environ["CAKRA_TLS_PIN"].lower(),
           policy_key_sha256=os.environ["CAKRA_POLICY_PIN"].lower(),
           agent_state_dir=var + "/state")
watch = json.loads(os.environ["CAKRA_WATCH"]) or [var + "/data"]
cfg["watch_paths"] = watch
acts = cfg.setdefault("actions_config", {})
acts.update(log_db_path=var + "/dlp_activity.db", quarantine_dir=var + "/quarantine",
            encrypted_dir=var + "/encrypted", report_dir=var + "/reports")
# Service root: tanpa print, clipboard dan aplikasi chat. Clipboard dan aplikasi chat
# berjalan di unit sesi pengguna (CAKRA-87), yang memakai user-config.json di bawah.
cfg["daemon_vectors"] = ["local", "document", "removable", "cloud", "network"]
vis = cfg.setdefault("visibility", {})
vis.update(enabled=False)
exts = list(cfg.get("file_extensions_to_scan") or [])
for e in (".docx", ".docm", ".doc", ".xlsx", ".xlsm", ".xls", ".pptx", ".pptm", ".ppt", ".pdf",
          ".odt", ".ods", ".odp", ".rtf", ".zip", ".eml", ".env", ".pem", ".key"):
    if e not in exts:
        exts.append(e)
cfg["file_extensions_to_scan"] = exts
tmp = dst + ".tmp"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
os.chmod(tmp, 0o600)
os.replace(tmp, dst)
# CAKRA-87: config untuk unit sesi pengguna. Harus bisa dibaca pengguna (0644), jadi
# berisi token PC ini (sama dengan config-user.json di Windows). Folder state per
# pengguna diisi linux_desktop.py --prepare-config saat unit mulai.
user = dict(cfg)
user["agent_state_dir"] = "state"
user["actions_config"] = dict(cfg.get("actions_config") or {})
for k in ("log_db_path", "quarantine_dir", "encrypted_dir", "report_dir"):
    user["actions_config"].pop(k, None)
if os.environ.get("CAKRA_REMOTE_TOKEN"):
    user.update(remote_token=os.environ["CAKRA_REMOTE_TOKEN"], remote_heartbeat=25,
                remote_quality=60)
udst = os.path.join(os.path.dirname(dst), "user-config.json")
utmp = udst + ".tmp"
fd = os.open(utmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    json.dump(user, f, indent=2, ensure_ascii=False)
os.chmod(utmp, 0o644)
os.replace(utmp, udst)
PYCFG
    umask 022
fi
ok "Config: $CFG (0600)"
# CAKRA-87: folder config harus bisa dilalui pengguna untuk membaca user-config.json;
# dlp_config.json sendiri tetap 0600 root.
if [ "$SESSION" -eq 1 ] && [ "$DRY" -eq 0 ]; then
    chmod 0755 "$ETC_DIR"
    ok "Config sesi pengguna: $USER_CFG (0644)"
elif [ "$DRY" -eq 0 ]; then
    rm -f "$USER_CFG"
fi

# Baseline integritas (dlp_agent.py --verify-integrity; start ditolak bila berubah)
if [ "$DRY" -eq 0 ]; then
    (cd "$APP_DIR" && "$SYS_PY" -I -B -c \
        'import sys; sys.path.insert(0, sys.argv[1]); import cakra_integrity as c; c.write_manifest("integrity.json", c.build_manifest("."))' \
        "$APP_DIR")
    chmod 0644 "$APP_DIR/integrity.json"
fi

# -----------------------------------------------------------------------------
# systemd
# -----------------------------------------------------------------------------
EXTRA=""
[ "$PREVENT" -eq 1 ] && EXTRA=" --prevent"
# CAKRA-85 (CAKRA-82 N12): sandbox systemd. Sistem hanya-baca kecuali folder data agent,
# aturan udev (blokir USB), folder pengguna dan USB (karantina / enkripsi memindah file
# di sana) dan folder yang dipantau. "-" = boleh tidak ada.
RW_PATHS="$VAR_DIR -/etc/udev/rules.d -/run/mount -/home -/media -/run/media -/mnt"
for wp in "${WATCH_PATHS[@]+"${WATCH_PATHS[@]}"}"; do
    case "$wp" in
        *[[:space:]]*|*\"*|*\\*) warn "Folder pantau dengan spasi/kutip tidak masuk ReadWritePaths: $wp" ;;
        /home/*|/media/*|/run/media/*|/mnt/*|"$VAR_DIR"/*) ;;
        /*) RW_PATHS="$RW_PATHS -$wp" ;;
    esac
done
say "Menulis unit systemd $UNIT"
if [ "$DRY" -eq 0 ]; then
    mkdir -p "$(dirname "$UNIT")"
    cat > "$UNIT" <<UNITEOF
# Cakra DLP agent (CAKRA-65). Dipasang oleh install-linux.sh; uninstall butuh kode dari panel.
[Unit]
Description=Cakra Siaga DLP agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=$APP_DIR
ExecStart=$PY -u -E -s -B $APP_DIR/dlp_agent.py --config $CFG --daemon --interval $INTERVAL --config-refresh $REFRESH$EXTRA
Restart=always
RestartSec=10
Nice=10
IOSchedulingClass=idle
UMask=0077
# CAKRA-85: sandbox. ProtectSystem=strict = seluruh sistem hanya-baca kecuali
# ReadWritePaths; bug path apa pun tidak bisa lagi menulis /etc, /usr, /boot.
# Tidak memakai ProtectHome / PrivateDevices / PrivateMounts: agent memindai folder
# pengguna dan USB, blockdev --setro butuh /dev/sdX, dan remount ro USB harus
# berlaku di luar service. CAP_SYS_ADMIN tetap ada (blockdev, mount), jadi ini
# pengaman lapis kedua untuk salah path, bukan batas untuk kode jahat di agent.
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=$RW_PATHS
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_CHOWN CAP_SYS_ADMIN CAP_SETUID CAP_SETGID CAP_AUDIT_WRITE CAP_KILL

[Install]
WantedBy=multi-user.target
UNITEOF
    chmod 0644 "$UNIT"
fi
write_update_unit "$PY"   # CAKRA-90

# -----------------------------------------------------------------------------
# CAKRA-87: unit sesi pengguna (systemd --user). Jalan di sesi grafis setiap pengguna
# (uid >= 1000), bukan root; service root di atas tidak berubah.
# -----------------------------------------------------------------------------
write_user_unit() {   # nama, deskripsi, ExecStart, RestartSec
    local f="$USER_UNIT_DIR/$1"
    cat > "$f" <<USEREOF
# Cakra DLP (CAKRA-87): $2. Dipasang oleh install-linux.sh.
[Unit]
Description=Cakra Siaga DLP: $2
PartOf=graphical-session.target
After=graphical-session.target
ConditionUser=!@system

[Service]
Type=simple
ExecStartPre=$PY -E -s -B $APP_DIR/linux_desktop.py --prepare-config $USER_CFG
ExecStart=$3
Restart=always
RestartSec=$4
NoNewPrivileges=yes
UMask=0077

[Install]
WantedBy=graphical-session.target
USEREOF
    chmod 0644 "$f"
}
UCFG="%h/.config/cakra-dlp/config-user.json"
ACTIVE_UNITS=()
if [ "$SESSION" -eq 1 ]; then
    say "Menulis unit sesi pengguna di $USER_UNIT_DIR"
    ACTIVE_UNITS=(cakra-dlp-clipboard.service cakra-dlp-watermark.service)
    [ -n "$REMOTE_TOKEN" ] && ACTIVE_UNITS+=(cakra-dlp-remote.service)
    if [ "$DRY" -eq 0 ]; then
        mkdir -p "$USER_UNIT_DIR" "$(dirname "$AUTOSTART")"
        write_user_unit cakra-dlp-clipboard.service "clipboard dan aplikasi chat" \
            "$PY -u -E -s -B $APP_DIR/dlp_agent.py --config $UCFG --clipboard-watch --endpoint-interval 2 --config-refresh $REFRESH$EXTRA" 15
        write_user_unit cakra-dlp-watermark.service "watermark layar" \
            "$PY -u -E -s -B $APP_DIR/cakra_watermark.py --config $UCFG" 30
        if [ -n "$REMOTE_TOKEN" ]; then
            write_user_unit cakra-dlp-remote.service "Remote Assist" \
                "$PY -u -E -s -B $APP_DIR/remote_agent.py --config $UCFG" 15
        else
            rm -f "$USER_UNIT_DIR/cakra-dlp-remote.service"
        fi
        # Cadangan untuk desktop tanpa graphical-session.target: unit dinyalakan saat login.
        cat > "$AUTOSTART" <<AUTOEOF
[Desktop Entry]
Type=Application
Name=Cakra Siaga DLP
Comment=Cakra Siaga: clipboard, watermark, Remote Assist (CAKRA-87)
Exec=sh -c 'systemctl --user import-environment DISPLAY WAYLAND_DISPLAY XAUTHORITY XDG_SESSION_TYPE XDG_CURRENT_DESKTOP; systemctl --user start ${ACTIVE_UNITS[*]}'
NoDisplay=true
X-GNOME-Autostart-enabled=true
X-GNOME-Autostart-Phase=Applications
AUTOEOF
        chmod 0644 "$AUTOSTART"
    fi
    ok "Unit sesi: ${ACTIVE_UNITS[*]}"
else
    for u in "${USER_UNITS[@]}"; do run rm -f "$USER_UNIT_DIR/$u"; done
    run rm -f "$AUTOSTART"
fi

if [ "$LIVE" -eq 0 ]; then
    ok "Uji di $PREFIX selesai (tanpa systemctl). Jalankan manual:"
    echo "    $PY -E -s -B $APP_DIR/dlp_agent.py --config $CFG --check-panel"
    exit 0
fi

run rm -f "$VAR_DIR/state/panel_status.json"
run systemctl daemon-reload
run systemctl enable --now "$SERVICE.service"
run systemctl enable cakra-dlp-update.service >/dev/null 2>&1 || warn "unit update (CAKRA-90) tidak bisa di-enable"
if [ "$SESSION" -eq 1 ]; then
    # semua pengguna: unit jalan saat login berikutnya; yang sedang login langsung dicoba
    run systemctl --global disable "${USER_UNITS[@]}" 2>/dev/null || true
    run systemctl --global enable "${ACTIVE_UNITS[@]}" || warn "systemctl --global enable gagal"
    for_logged_users daemon-reload
    for_logged_users restart "${ACTIVE_UNITS[@]}"
    say "Unit sesi pengguna aktif saat login berikutnya (pengguna yang sedang login: dicoba sekarang)."
    say "Cek di sesi pengguna: systemctl --user status ${ACTIVE_UNITS[*]}"
fi

# -----------------------------------------------------------------------------
# Verifikasi: agent berjalan dan sudah menarik kebijakan panel (maks 60 detik)
# -----------------------------------------------------------------------------
if [ "$DRY" -eq 1 ]; then
    ok "Dry-run selesai; tidak ada yang diubah."
    exit 0
fi
say "Menunggu agent terhubung ke panel (maks 60 detik)"
STATUS="$VAR_DIR/state/panel_status.json"
for _ in $(seq 1 30); do
    [ -f "$STATUS" ] && break
    sleep 2
done
echo ""
echo "  Panel   : $PANEL_URL"
echo "  Program : $APP_DIR"
echo "  Config  : $CFG"
echo "  Service : systemctl status $SERVICE   (log: journalctl -u $SERVICE)"
if [ -f "$STATUS" ] && "$SYS_PY" -I -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("ok") else 1)' "$STATUS"; then
    ok "Agent berjalan dan terhubung ke panel."
    exit 0
fi
if [ -f "$STATUS" ]; then
    warn "Agent berjalan tetapi panel menolak / tidak terjangkau:"
    "$SYS_PY" -I -c 'import json,sys; print("    " + json.load(open(sys.argv[1])).get("message", ""))' "$STATUS" >&2
else
    warn "Agent belum melapor setelah 60 detik. Log terakhir:"
    journalctl -u "$SERVICE" -n 20 --no-pager >&2 || true
fi
warn "Cek ulang: sudo $PY $APP_DIR/dlp_agent.py --config $CFG --check-panel"
exit 2
