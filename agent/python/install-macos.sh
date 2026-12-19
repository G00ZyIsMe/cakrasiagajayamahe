#!/bin/bash
# =============================================================================
#  install-macos.sh - pasang agent DLP Cakra di macOS 13 atau lebih baru (CAKRA-86)
#  Intel dan Apple Silicon. Bash 3.2 (bawaan macOS) cukup.
#
#  Jalankan sebagai root dari folder hasil ekstrak cakra-dlp-macos-<versi>.tar.gz:
#    sudo CAKRA_DLP_TOKEN=cakra_dlp_... ./install-macos.sh --panel-url https://panel.contoh.id \
#         --policy-key-pin <64 hex>
#
#  Token lewat env supaya tidak terlihat di daftar proses / history. Paket .pkg
#  (di dalam .dmg) menjalankan skrip ini juga, dari postinstall.
#
#  Opsi (sama dengan install-linux.sh / Install-PythonAgent.ps1):
#    --panel-url URL        alamat panel, wajib https:// (http hanya dengan --allow-insecure)
#    --token TOKEN          token PC dari panel (Pengaturan > Koneksi), atau env CAKRA_DLP_TOKEN
#    --enroll-code KODE     CAKRA-91, banyak Mac: kode pendaftaran dari panel (Pengaturan >
#                           Koneksi > Kode pendaftaran) sebagai pengganti --token, atau env
#                           CAKRA_ENROLL_CODE. Mac mendaftar sendiri dan menerima token
#                           PC-nya. Gagal mendaftar = Mac tidak diubah.
#    --policy-key-pin HEX   SHA-256 kunci tanda tangan panel (Pengaturan > Kebijakan).
#                           Tanpa pin agent mempercayai kunci pertama dari panel (TOFU).
#    --tls-pin HEX          SHA-256 sertifikat panel (panel dengan sertifikat self-signed)
#    --watch-path DIR       folder yang dipantau (boleh diulang). Bawaan: Documents, Desktop,
#                           Downloads setiap pengguna di /Users
#    --interval DETIK       jeda antar scan (bawaan 60)
#    --config-refresh DETIK jeda tarik kebijakan panel (bawaan 300)
#    --enable-prevent       izinkan tindakan blokir lokal (sesuai mode panel)
#    --python PATH          python3 yang dipakai (bawaan: python.org, lalu /usr/bin/python3
#                           dari Command Line Tools)
#    --allow-user-python    izinkan python3 milik pengguna (mis. Homebrew). TIDAK disarankan:
#                           pemilik python itu bisa menjalankan kode sebagai root
#    --skip-deps            jangan pip install (paket sudah ada)
#    --skip-panel-check     lewati cek koneksi ke panel (Mac belum punya jaringan)
#    --allow-insecure       izinkan panel http:// (uji lokal saja)
#    --prefix DIR           pasang di bawah DIR (uji; tanpa root, tanpa launchctl; semua
#                           path di config dan plist ikut DIR)
#    --dry-run              tampilkan langkah tanpa mengubah apa pun
#    --uninstall            hapus agent; wajib --uninstall-code (atau env CAKRA_UNINSTALL_CODE)
#    --uninstall-code KODE  kode sekali pakai dari panel (Pengaturan > Koneksi > token PC)
#    --upgrade              (CAKRA-90) ganti program agent yang sudah terpasang dengan isi
#                           folder ini: config, token, kunci, state dan venv tetap; tidak
#                           pernah mencopot agent. Dipakai tugas update otomatis
#                           (LaunchDaemon com.cakra.dlp.update).
#
#  Hasil: /Library/Application Support/CakraDlp (program + venv), /etc/cakra-dlp/dlp_config.json
#  (0600 root, berisi token), /var/db/cakra-dlp (state, karantina), log /Library/Logs/CakraDlp,
#  LaunchDaemon /Library/LaunchDaemons/com.cakra.dlp.agent.plist (root, KeepAlive).
#  Setelah pasang: beri Full Disk Access ke python agent (installer menampilkan path-nya),
#  tanpa itu macOS menolak akses ke Documents, Desktop, Downloads dan USB.
# =============================================================================
set -euo pipefail

LABEL=com.cakra.dlp.agent
PANEL_URL=""
TOKEN="${CAKRA_DLP_TOKEN:-}"
POLICY_PIN=""
TLS_PIN=""
WATCH_PATHS=()
INTERVAL=60
REFRESH=300
PREVENT=0
PYTHON=""
ALLOW_USER_PY=0
SKIP_DEPS=0
SKIP_CHECK=0
ALLOW_INSECURE=0
PREFIX=""
DRY=0
UNINSTALL=0
UNINSTALL_CODE="${CAKRA_UNINSTALL_CODE:-}"
UPGRADE=0
UPDATE_LABEL=com.cakra.dlp.update   # CAKRA-90
ENROLL_CODE="${CAKRA_ENROLL_CODE:-}"   # CAKRA-91

say()  { printf '[*] %s\n' "$*"; }
ok()   { printf '[+] %s\n' "$*"; }
warn() { printf '[~] %s\n' "$*" >&2; }
die()  { printf '[!] %s\n' "$1" >&2; exit "${2:-1}"; }

usage() { sed -n '2,50p' "$0" | sed 's/^#  \{0,1\}//'; exit "${1:-0}"; }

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
        --allow-user-python) ALLOW_USER_PY=1; shift ;;
        --skip-deps) SKIP_DEPS=1; shift ;;
        --skip-panel-check) SKIP_CHECK=1; shift ;;
        --allow-insecure) ALLOW_INSECURE=1; shift ;;
        --prefix) need_arg "$@"; PREFIX="${2%/}"; shift 2 ;;
        --dry-run) DRY=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        --uninstall-code) need_arg "$@"; UNINSTALL_CODE="$2"; shift 2 ;;
        --upgrade) UPGRADE=1; shift ;;
        --enroll-code) need_arg "$@"; ENROLL_CODE="$2"; shift 2 ;;  # CAKRA-91
        -h|--help) usage 0 ;;
        *) die "Opsi tidak dikenal: $1 (lihat --help)" ;;
    esac
done

APP_DIR="$PREFIX/Library/Application Support/CakraDlp"
ETC_DIR="$PREFIX/etc/cakra-dlp"
VAR_DIR="$PREFIX/var/db/cakra-dlp"
LOG_DIR="$PREFIX/Library/Logs/CakraDlp"
CFG="$ETC_DIR/dlp_config.json"
PLIST="$PREFIX/Library/LaunchDaemons/$LABEL.plist"
NEWSYSLOG="$PREFIX/etc/newsyslog.d/$LABEL.conf"
UPDATE_PLIST="$PREFIX/Library/LaunchDaemons/$UPDATE_LABEL.plist"   # CAKRA-90
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Dengan --prefix (uji) tidak ada launchctl, pkgutil atau cek root.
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

# uid / gid / mode pemilik file (BSD stat di macOS, GNU stat di Linux untuk tes)
if [ "$(uname -s)" = "Darwin" ]; then
    owner_uid() { stat -f '%u' "$1"; }
    group_gid() { stat -f '%g' "$1"; }
    mode_of() { stat -f '%Lp' "$1"; }
else
    owner_uid() { stat -c '%u' "$1"; }
    group_gid() { stat -c '%g' "$1"; }
    mode_of() { stat -c '%a' "$1"; }
fi

# Path dari pengguna lain tidak boleh bisa diubah: pemilik root, tidak bisa ditulis
# "other", dan bisa ditulis grup hanya bila grupnya wheel (0) atau admin (80): admin
# memang sudah bisa sudo. python.org (root:admin 775) dan Command Line Tools lolos;
# Homebrew (milik pengguna) tidak.
root_safe_path() {
    local m g
    [ "$(owner_uid "$1")" = "0" ] || return 1
    m="$(mode_of "$1")"
    case "$m" in *[2367]) return 1 ;; esac                    # other bisa menulis
    case "$m" in
        *[2367][0-7]) g="$(group_gid "$1")"; [ "$g" = "0" ] || [ "$g" = "80" ] || return 1 ;;
    esac
    return 0
}

# Diperiksa TANPA menjalankan python itu (menjalankan python milik pengguna sebagai
# root sekali saja sudah cukup untuk diambil alih).
python_is_root_owned() {
    local exe d i
    exe="$(readlink -f "$1" 2>/dev/null || true)"
    [ -n "$exe" ] && [ -f "$exe" ] || return 1
    root_safe_path "$1" || [ -L "$1" ] || return 1
    d="$exe"
    for i in 1 2 3 4; do       # file, bin, Versions/x.y, Versions
        root_safe_path "$d" || return 1
        d="$(dirname "$d")"
        [ "$d" = "/" ] && break
        : "$i"
    done
    return 0
}

clt_ok() { /usr/bin/xcode-select -p >/dev/null 2>&1; }

python_candidates() {
    local v
    # python.org dulu (milik root), versi terbaru dulu, lalu Command Line Tools.
    # /usr/bin/python3 tanpa Command Line Tools hanya membuka dialog pemasangan.
    for v in 3.14 3.13 3.12 3.11 3.10 3.9; do
        printf '%s\n' "/Library/Frameworks/Python.framework/Versions/$v/bin/python3"
    done
    if [ -x /usr/bin/python3 ] && clt_ok; then
        printf '%s\n' /usr/bin/python3
    fi
    printf '%s\n' /usr/local/bin/python3 /opt/homebrew/bin/python3
    command -v python3 2>/dev/null || true
}

find_python() {
    local p="${PYTHON:-}" c first=""
    if [ -z "$p" ]; then
        while IFS= read -r c; do
            [ -n "$c" ] && [ -x "$c" ] || continue
            [ -n "$first" ] || first="$c"
            # uji --prefix (tanpa root): python apa pun boleh
            if [ "$LIVE" -eq 0 ] || python_is_root_owned "$c"; then
                p="$c"
                break
            fi
        done <<EOF2
$(python_candidates)
EOF2
        [ -n "$p" ] || p="$first"
    fi
    [ -n "$p" ] && [ -x "$p" ] || die "python3 tidak ditemukan. Pasang Python dari python.org (Installer macOS), atau: xcode-select --install"
    if [ "$LIVE" -eq 1 ] && ! python_is_root_owned "$p"; then
        if [ "$ALLOW_USER_PY" -eq 1 ]; then
            warn "$p bukan milik root (mis. Homebrew). Pemiliknya bisa menjalankan kode sebagai root."
        else
            die "$p bukan milik root (mis. Homebrew): agent root tidak boleh memakainya. Pasang Python dari python.org, atau --python /usr/bin/python3 (Command Line Tools). Paksa: --allow-user-python."
        fi
    fi
    "$p" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' \
        || die "Butuh Python 3.8 atau lebih baru ($p)."
    printf '%s' "$p"
}

stop_daemon() {
    if [ "$LIVE" -eq 1 ]; then
        run /bin/launchctl bootout "system/$LABEL" 2>/dev/null || true
    fi
}

# -----------------------------------------------------------------------------
# Cek awal
# -----------------------------------------------------------------------------
if [ "$LIVE" -eq 1 ] && [ "$DRY" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    die "Jalankan sebagai root: sudo $0 ..."
fi
if [ "$LIVE" -eq 1 ] && [ "$(uname -s)" != "Darwin" ]; then
    die "Installer ini untuk macOS. Linux: install-linux.sh, Windows: Install-PythonAgent.ps1."
fi
if [ "$LIVE" -eq 1 ]; then
    major="$(sw_vers -productVersion | cut -d. -f1)"
    [ "${major:-0}" -ge 13 ] || die "Butuh macOS 13 (Ventura) atau lebih baru."
fi
SYS_PY="$(find_python)"
PY="$APP_DIR/venv/bin/python3"

# -----------------------------------------------------------------------------
# CAKRA-90: LaunchDaemon tugas update (jalan saat boot + dijalankan agent dengan
# launchctl kickstart). Bukan KeepAlive: selesai lalu berhenti.
# -----------------------------------------------------------------------------
write_update_plist() {
    [ "$DRY" -eq 1 ] && { printf '    (dry-run) plist %s\n' "$UPDATE_PLIST"; return 0; }
    mkdir -p "$(dirname "$UPDATE_PLIST")"
    CAKRA_LABEL="$UPDATE_LABEL" CAKRA_PY="$PY" CAKRA_APP="$APP_DIR" CAKRA_CFG="$CFG" \
    CAKRA_LOG="$LOG_DIR/update.log" \
    "$SYS_PY" -I - "$UPDATE_PLIST" <<'PYUPD'
import os, plistlib, sys
e = os.environ
plist = {
    # Cakra DLP (CAKRA-90): update agen otomatis. Tidak pernah mencopot agen.
    "Label": e["CAKRA_LABEL"],
    "ProgramArguments": [e["CAKRA_PY"], "-u", "-E", "-s", "-B",
                         e["CAKRA_APP"] + "/cakra_updater.py", "--config", e["CAKRA_CFG"], "--run"],
    "WorkingDirectory": e["CAKRA_APP"],
    "UserName": "root",
    "RunAtLoad": True,
    "KeepAlive": False,
    "Umask": 0o077,
    "StandardOutPath": e["CAKRA_LOG"],
    "StandardErrorPath": e["CAKRA_LOG"],
    "EnvironmentVariables": {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "en_US.UTF-8"},
}
tmp = sys.argv[1] + ".tmp"
with open(tmp, "wb") as f:
    plistlib.dump(plist, f, sort_keys=True)
os.chmod(tmp, 0o644)
os.replace(tmp, sys.argv[1])
PYUPD
    if [ "$LIVE" -eq 1 ]; then
        chown root:wheel "$UPDATE_PLIST"
        /bin/launchctl bootout "system/$UPDATE_LABEL" 2>/dev/null || true
        /bin/launchctl bootstrap system "$UPDATE_PLIST" 2>/dev/null \
            || warn "LaunchDaemon update (CAKRA-90) tidak bisa dimuat."
    fi
}

# =============================================================================
# CAKRA-90: MODE UPGRADE (update agen otomatis). Blok terpisah dari pemasangan baru.
#   - butuh agent yang sudah terpasang; config, token, pin, state, venv dan Full Disk
#     Access tetap (hanya agent_version di config yang diganti)
#   - hanya mengganti file program lalu menjalankan ulang LaunchDaemon agent
#   - tidak pernah menghapus agent, config atau state (CAKRA-66 tetap berlaku)
# Exit bukan 0 = tugas update memulihkan versi lama.
# =============================================================================
if [ "$UPGRADE" -eq 1 ]; then
    [ "$UNINSTALL" -eq 0 ] || die "--upgrade tidak bisa digabung dengan --uninstall."
    [ -f "$CFG" ] && [ -d "$APP_DIR" ] || die "--upgrade butuh agent yang sudah terpasang ($CFG)." 4
    for f in dlp_agent.py uninstall_guard.py cakra_updater.py cakra_integrity.py dlp_config.json requirements.txt install-macos.sh; do
        [ -f "$SRC_DIR/$f" ] && [ ! -L "$SRC_DIR/$f" ] || die "Paket upgrade tidak lengkap: $f" 4
    done
    NEWVER="$("$SYS_PY" -I -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8-sig"))["agent_version"])' "$SRC_DIR/dlp_config.json")" \
        || die "Versi paket tidak terbaca." 4
    [[ "$NEWVER" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Versi paket tidak valid: $NEWVER" 4
    [ -x "$PY" ] || PY="$SYS_PY"
    say "Upgrade agent DLP Cakra ke $NEWVER ($APP_DIR)"
    OLD_REQ="$(shasum -a 256 "$APP_DIR/requirements.txt" 2>/dev/null | cut -d' ' -f1 || true)"
    NEW_REQ="$(shasum -a 256 "$SRC_DIR/requirements.txt" 2>/dev/null | cut -d' ' -f1 || true)"
    for old in "$APP_DIR"/*; do
        [ -e "$old" ] || continue
        [ "$(basename "$old")" = "venv" ] && continue
        run rm -rf "$old"
    done
    (cd "$SRC_DIR" && find . -type f \( -name '*.py' -o -name '*.json' -o -name '*.js' -o -name '*.txt' \
         -o -name '*.md' -o -name '*.sh' -o -name '*.yar' \) -not -path './tests*' -not -path './state/*' \
         -not -path './venv/*' -not -path './macos/*' -not -name 'integrity.json' -print0) |
    while IFS= read -r -d '' rel; do
        rel="${rel#./}"
        run mkdir -p "$(dirname "$APP_DIR/$rel")"
        run install -m 0644 "$SRC_DIR/$rel" "$APP_DIR/$rel"
    done
    run chmod 0755 "$APP_DIR/install-macos.sh" 2>/dev/null || true
    if [ "$DRY" -eq 0 ] && [ "$(id -u)" -eq 0 ]; then
        chown -R root:wheel "$APP_DIR"
    fi
    if [ -x "$APP_DIR/venv/bin/python3" ] && [ "$SKIP_DEPS" -eq 0 ] && [ "$OLD_REQ" != "$NEW_REQ" ]; then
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
    write_update_plist
    if [ "$LIVE" -eq 1 ]; then
        /bin/launchctl kickstart -k "system/$LABEL" || die "agent tidak mau jalan setelah upgrade." 6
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
        die "Lalu: sudo CAKRA_UNINSTALL_CODE=XXXX-XXXX-XXXX-XXXX $0 --uninstall"
    fi
    GUARD="$APP_DIR/uninstall_guard.py"
    [ -f "$GUARD" ] || GUARD="$SRC_DIR/uninstall_guard.py"
    [ -x "$PY" ] || PY="$SYS_PY"
    [ -f "$GUARD" ] || die "uninstall_guard.py tidak ada; kode tidak bisa diperiksa. Tidak ada yang dihapus."
    say "Memeriksa kode uninstall"
    rc=0
    # Kode lewat env, bukan argumen (tidak terlihat di ps).
    CAKRA_UNINSTALL_CODE="$UNINSTALL_CODE" \
        "$PY" -E -s -B "$GUARD" --config "$CFG" --user "${SUDO_USER:-$(id -un)}" || rc=$?
    if [ "$rc" -eq 3 ]; then
        die "Kode uninstall DITOLAK. Agent tetap terpasang; percobaan ini dilaporkan ke panel." 3
    elif [ "$rc" -ne 0 ]; then
        die "Kode uninstall tidak bisa diperiksa (kode $rc). Agent tetap terpasang." "$rc"
    fi
    ok "Kode uninstall diterima"
    stop_daemon
    [ "$LIVE" -eq 1 ] && run /bin/launchctl bootout "system/$UPDATE_LABEL" 2>/dev/null || true
    run rm -f "$PLIST" "$NEWSYSLOG" "$UPDATE_PLIST"
    # Volume USB yang dibuat read-only oleh agent dikembalikan, supaya USB tidak
    # terkunci tanpa ada yang mengelola.
    if [ -f "$VAR_DIR/state/usb_macos.json" ] && [ -f "$APP_DIR/usb_policy.py" ]; then
        run "$PY" -I -B -c 'import sys; sys.path.insert(0, sys.argv[1]); import usb_policy as u
b = u.MacBackend(start_thread=False); b.bind_state(sys.argv[2]); print("    " + b.global_set(False)["detail"])' \
            "$APP_DIR" "$VAR_DIR/state" || warn "Blokir USB tidak bisa dicabut otomatis; cabut-colok USB."
    fi
    run rm -rf "$APP_DIR" "$ETC_DIR" "$VAR_DIR" "$LOG_DIR"
    if [ "$LIVE" -eq 1 ]; then
        run /usr/sbin/pkgutil --forget "$LABEL" >/dev/null 2>&1 || true
    fi
    ok "Agent DLP Cakra dihapus. Hapus juga python agent dari Full Disk Access (Pengaturan Sistem)."
    exit 0
fi

# -----------------------------------------------------------------------------
# Validasi parameter (sebelum Mac diubah)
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
[ -n "$TOKEN" ] || [ -n "$ENROLL_CODE" ] || die "--token (atau env CAKRA_DLP_TOKEN) wajib: token PC dari panel, Pengaturan > Koneksi. Banyak Mac: --enroll-code."
if [ -n "$POLICY_PIN" ]; then
    is_hex64 "$POLICY_PIN" || die "--policy-key-pin harus 64 digit hex."
else
    warn "Tanpa --policy-key-pin agent mempercayai kunci pertama dari panel (TOFU). Untuk produksi: isi pin."
fi
if [ -n "$TLS_PIN" ]; then
    is_hex64 "$TLS_PIN" || die "--tls-pin harus 64 digit hex."
fi
[[ "$INTERVAL" =~ ^[0-9]+$ ]] && [ "$INTERVAL" -ge 10 ] || die "--interval minimal 10 detik."
[[ "$REFRESH" =~ ^[0-9]+$ ]] && [ "$REFRESH" -ge 60 ] || die "--config-refresh minimal 60 detik."
for f in dlp_agent.py cakra_platform.py panel_check.py uninstall_guard.py cakra_updater.py dlp_config.json requirements.txt; do
    [ -f "$SRC_DIR/$f" ] || die "File agent tidak ditemukan: $f (jalankan dari folder hasil ekstrak)."
done
for d in malware native; do
    [ -d "$SRC_DIR/$d" ] || die "Folder agent tidak ditemukan: $d (jalankan dari folder hasil ekstrak)."
done
# ===== BEGIN CAKRA-91: enrollment code (mass install) =====
# Kode pendaftaran -> token Mac ini (panel_check.py --enroll: TLS, pin, proxy sama
# dengan agent). Kode lewat env, token ke file 0600 sementara, tidak ke layar. Kunci
# instalasi acak di $ETC_DIR/enroll.key: installer yang diulang di Mac ini tidak
# ditolak sebagai PC kedua (hilang saat uninstall).
if [ -n "$ENROLL_CODE" ]; then
    if [ "$DRY" -eq 1 ]; then
        say "(dry-run) Mac akan didaftarkan ke panel dengan kode pendaftaran; cek panel dilewati."
        TOKEN="cakra_dlp_dry_run"
        SKIP_CHECK=1
    else
        say "Mendaftarkan Mac ini ke panel dengan kode pendaftaran"
        ENROLL_OUT="$(mktemp "${TMPDIR:-/tmp}/cakra-enroll.XXXXXX")"
        trap 'rm -f "$ENROLL_OUT"' EXIT
        enroll_args=(-E -s -B "$SRC_DIR/panel_check.py" --enroll --panel-url "$PANEL_URL"
                     --template "$SRC_DIR/dlp_config.json" --key-file "$ETC_DIR/enroll.key"
                     --out "$ENROLL_OUT")
        [ -n "$TLS_PIN" ] && enroll_args+=(--tls-pin "$TLS_PIN")
        rc=0
        (cd "$SRC_DIR" && CAKRA_ENROLL_CODE="$ENROLL_CODE" "$SYS_PY" "${enroll_args[@]}") || rc=$?
        [ "$rc" -eq 0 ] || die "Pendaftaran Mac gagal (kode $rc). Mac tidak diubah. Cek kode di panel: Pengaturan > Koneksi > Kode pendaftaran." "$rc"
        TOKEN="$("$SYS_PY" -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["dlp_token"] or "")' "$ENROLL_OUT")"
        case "$TOKEN" in cakra_dlp_*) ;; *) die "Panel tidak mengirim token PC. Mac tidak diubah." ;; esac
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
        die "Panel belum bisa dipakai (kode $rc). Mac tidak diubah. Perbaiki lalu ulangi, atau --skip-panel-check." "$rc"
    fi
fi

# -----------------------------------------------------------------------------
# Salin program
# -----------------------------------------------------------------------------
say "Memasang agent ke $APP_DIR"
stop_daemon
run mkdir -p "$APP_DIR" "$ETC_DIR" "$VAR_DIR/state" "$VAR_DIR/data" "$LOG_DIR"
run chmod 0755 "$APP_DIR"
run chmod 0700 "$ETC_DIR" "$VAR_DIR"
run chmod 0750 "$LOG_DIR"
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
     -not -path './venv/*' -not -path './macos/*' -not -name 'integrity.json' -print0) |
while IFS= read -r -d '' rel; do
    rel="${rel#./}"
    # macOS install(1) tidak punya -D
    run mkdir -p "$(dirname "$APP_DIR/$rel")"
    run install -m 0644 "$SRC_DIR/$rel" "$APP_DIR/$rel"
done
run chmod 0755 "$APP_DIR/install-macos.sh" 2>/dev/null || true
if [ "$DRY" -eq 0 ] && [ "$(id -u)" -eq 0 ]; then
    chown -R root:wheel "$APP_DIR" "$ETC_DIR" "$VAR_DIR" "$LOG_DIR"
fi
ok "Program: $APP_DIR"

# -----------------------------------------------------------------------------
# Python + paket. Build framework macOS (python.org, Command Line Tools) menolak
# venv --copies, jadi venv memakai symlink; Full Disk Access diberikan ke python asli.
# -----------------------------------------------------------------------------
if [ ! -x "$PY" ]; then
    say "Membuat venv $APP_DIR/venv"
    run "$SYS_PY" -I -m venv "$APP_DIR/venv" \
        || die "venv gagal dibuat dengan $SYS_PY."
fi
if [ "$SKIP_DEPS" -eq 0 ]; then
    say "Memasang paket Python (pip)"
    # CAKRA-85: -I, tanpa cache milik pengguna lain, wheel lebih dulu
    run "$PY" -I -m pip install --disable-pip-version-check -q --no-cache-dir --prefer-binary \
        -r "$APP_DIR/requirements.txt" || die "pip install gagal (cek jaringan / proxy)."
    # CAKRA-83/93: mesin YARA opsional; gagal = aturan YARA mati saja
    install_yara "$PY"
fi

# -----------------------------------------------------------------------------
# Config (berisi token: 0600 root, ditulis lewat file sementara yang sudah 0600)
# -----------------------------------------------------------------------------
say "Menulis config $CFG"
if [ "${#WATCH_PATHS[@]}" -eq 0 ]; then
    for home in "$PREFIX"/Users/*; do
        [ -d "$home" ] || continue
        case "$(basename "$home")" in Shared|Guest|.*) continue ;; esac
        for sub in Documents Desktop Downloads; do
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
# macOS (CAKRA-86), seperti Linux fase 1: tanpa print, clipboard dan aplikasi chat
cfg["daemon_vectors"] = ["local", "document", "removable", "cloud", "network"]
vis = cfg.setdefault("visibility", {})
vis.update(enabled=False)
exts = list(cfg.get("file_extensions_to_scan") or [])
for e in (".docx", ".docm", ".doc", ".xlsx", ".xlsm", ".xls", ".pptx", ".pptm", ".ppt", ".pdf",
          ".odt", ".ods", ".odp", ".rtf", ".zip", ".eml", ".env", ".pem", ".key",
          ".pages", ".numbers"):
    if e not in exts:
        exts.append(e)
cfg["file_extensions_to_scan"] = exts
tmp = dst + ".tmp"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
os.chmod(tmp, 0o600)
os.replace(tmp, dst)
PYCFG
    umask 022
fi
ok "Config: $CFG (0600)"

# Baseline integritas (dlp_agent.py --verify-integrity; start ditolak bila berubah)
if [ "$DRY" -eq 0 ]; then
    (cd "$APP_DIR" && "$SYS_PY" -I -B -c \
        'import sys; sys.path.insert(0, sys.argv[1]); import cakra_integrity as c; c.write_manifest("integrity.json", c.build_manifest("."))' \
        "$APP_DIR")
    chmod 0644 "$APP_DIR/integrity.json"
fi

# -----------------------------------------------------------------------------
# LaunchDaemon (ditulis dengan plistlib: path dengan spasi / & tetap valid)
# -----------------------------------------------------------------------------
say "Menulis LaunchDaemon $PLIST"
if [ "$DRY" -eq 0 ]; then
    mkdir -p "$(dirname "$PLIST")" "$(dirname "$NEWSYSLOG")"
    CAKRA_LABEL="$LABEL" CAKRA_PY="$PY" CAKRA_APP="$APP_DIR" CAKRA_CFG="$CFG" \
    CAKRA_INTERVAL="$INTERVAL" CAKRA_REFRESH="$REFRESH" CAKRA_PREVENT="$PREVENT" \
    CAKRA_LOG="$LOG_DIR/agent.log" \
    "$SYS_PY" -I - "$PLIST" <<'PYPLIST'
import os, plistlib, sys
e = os.environ
args = [e["CAKRA_PY"], "-u", "-E", "-s", "-B", e["CAKRA_APP"] + "/dlp_agent.py",
        "--config", e["CAKRA_CFG"], "--daemon", "--interval", e["CAKRA_INTERVAL"],
        "--config-refresh", e["CAKRA_REFRESH"]]
if e["CAKRA_PREVENT"] == "1":
    args.append("--prevent")
plist = {
    # Cakra DLP agent (CAKRA-86). Dipasang install-macos.sh; uninstall butuh kode dari panel.
    "Label": e["CAKRA_LABEL"],
    "ProgramArguments": args,
    "WorkingDirectory": e["CAKRA_APP"],
    "UserName": "root",
    "RunAtLoad": True,
    "KeepAlive": True,
    "ThrottleInterval": 10,
    "Umask": 0o077,
    "Nice": 10,
    "LowPriorityIO": True,
    "StandardOutPath": e["CAKRA_LOG"],
    "StandardErrorPath": e["CAKRA_LOG"],
    # LaunchDaemon memakai PATH minimal; ClamAV Homebrew dicari agent sendiri
    "EnvironmentVariables": {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                             "LANG": "en_US.UTF-8"},
}
tmp = sys.argv[1] + ".tmp"
with open(tmp, "wb") as f:
    plistlib.dump(plist, f, sort_keys=True)
os.chmod(tmp, 0o644)
os.replace(tmp, sys.argv[1])
PYPLIST
    # rotasi log: 5 file x 5 MB (newsyslog bawaan macOS)
    printf '# Cakra DLP agent (CAKRA-86)\n# logfilename\t\t\t\tmode\tcount\tsize\twhen\tflags\n%s\t640\t5\t5120\t*\tNJ\n' \
        "$LOG_DIR/agent.log" > "$NEWSYSLOG"
    chmod 0644 "$NEWSYSLOG"
    if command -v plutil >/dev/null 2>&1; then
        plutil -lint "$PLIST" >/dev/null || die "plist tidak valid: $PLIST"
    fi
fi
write_update_plist   # CAKRA-90 (dimuat setelah agent di-bootstrap di bawah)

# Python yang perlu Full Disk Access: file asli di balik symlink venv, plus Python.app
# milik build framework (proses yang benar-benar berjalan di macOS)
FDA_PY="$PY"
FDA_APP=""
if [ "$DRY" -eq 0 ] && [ -x "$PY" ]; then
    FDA_PY="$("$PY" -I -c 'import os,sys; print(os.path.realpath(sys.executable))' 2>/dev/null || echo "$PY")"
    FDA_APP="$("$PY" -I -c 'import os,sys; p=os.path.join(sys.base_prefix,"Resources","Python.app"); print(p if os.path.isdir(p) else "")' 2>/dev/null || true)"
fi

if [ "$LIVE" -eq 0 ]; then
    ok "Full Disk Access nanti untuk: $FDA_PY${FDA_APP:+ dan $FDA_APP}"
    ok "Uji di $PREFIX selesai (tanpa launchctl). Jalankan manual:"
    echo "    \"$PY\" -E -s -B \"$APP_DIR/dlp_agent.py\" --config \"$CFG\" --check-panel"
    exit 0
fi

if [ "$DRY" -eq 1 ]; then
    ok "Dry-run selesai; tidak ada yang diubah."
    exit 0
fi
chown root:wheel "$PLIST" "$NEWSYSLOG"
rm -f "$VAR_DIR/state/panel_status.json"
/bin/launchctl bootstrap system "$PLIST" || die "launchctl bootstrap gagal (lihat: sudo launchctl print system/$LABEL)."
/bin/launchctl enable "system/$LABEL" || true
/bin/launchctl kickstart -k "system/$LABEL" || true

# -----------------------------------------------------------------------------
# Verifikasi: agent berjalan dan sudah menarik kebijakan panel (maks 60 detik)
# -----------------------------------------------------------------------------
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
echo "  Service : sudo launchctl print system/$LABEL   (log: $LOG_DIR/agent.log)"
echo ""
echo "  WAJIB: beri Full Disk Access ke python agent, supaya Documents, Desktop, Downloads"
echo "  dan USB bisa dipindai: Pengaturan Sistem > Privasi & Keamanan > Akses Disk Penuh >"
echo "  tombol + > tekan Cmd+Shift+G > tempel path ini:"
echo "      $FDA_PY"
[ -n "$FDA_APP" ] && echo "  dan juga:" && echo "      $FDA_APP"
echo "  (dlp_agent.py --doctor menulis 'full-disk-access' PASS bila sudah benar)"
echo "  lalu: sudo launchctl kickstart -k system/$LABEL"
echo ""
if [ -f "$STATUS" ] && "$SYS_PY" -I -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("ok") else 1)' "$STATUS"; then
    ok "Agent berjalan dan terhubung ke panel."
    exit 0
fi
if [ -f "$STATUS" ]; then
    warn "Agent berjalan tetapi panel menolak / tidak terjangkau:"
    "$SYS_PY" -I -c 'import json,sys; print("    " + json.load(open(sys.argv[1])).get("message", ""))' "$STATUS" >&2
else
    warn "Agent belum melapor setelah 60 detik. Log terakhir:"
    tail -n 20 "$LOG_DIR/agent.log" >&2 || true
fi
warn "Cek ulang: sudo \"$PY\" \"$APP_DIR/dlp_agent.py\" --config \"$CFG\" --check-panel"
exit 2
