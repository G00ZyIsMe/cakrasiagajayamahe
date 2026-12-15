# Test-DlpPrecision.ps1
# =============================================================================
# Quality gate untuk validator DLP. Jalankan di endpoint setelah deploy:
#   .\Test-DlpPrecision.ps1
#
# Menguji pasangan positif/negatif yang paling sering menghasilkan false positive:
# NIK, NPWP, kartu, JWT, private key, password, email/banner.
# Exit code 1 bila ada ekspektasi yang gagal.
# =============================================================================
[CmdletBinding()]
param(
    [string]$PythonExe = "",
    [string]$TargetDir = "C:\Program Files\CakraDlpAgent",
    [string]$ConfigPath = "C:\Program Files\CakraDlpAgent\dlp_config.json"
)

$ErrorActionPreference = "Stop"
function Write-Step($m) { Write-Host "[*] $m" -ForegroundColor Cyan }
function Write-Ok($m)   { Write-Host "[+] $m" -ForegroundColor Green }
function Write-Err($m)  { Write-Host "[!] $m" -ForegroundColor Red }

if (-not $PythonExe) {
    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($cmd) { $PythonExe = $cmd.Source }
}
if (-not $PythonExe -or -not (Test-Path $PythonExe)) { Write-Err "python.exe tidak ditemukan"; exit 1 }
if (-not (Test-Path (Join-Path $TargetDir "dlp_agent.py"))) { Write-Err "Agent tidak ditemukan di $TargetDir"; exit 1 }
if (-not (Test-Path $ConfigPath)) { Write-Err "Config tidak ditemukan: $ConfigPath"; exit 1 }

$code = @'
import base64, json, sys
sys.path.insert(0, sys.argv[1])
from dlp_agent import ContentInspector, load_config

cfg = load_config(sys.argv[2])
# Paksa profil presisi untuk pengujian, tanpa mengubah file.
cfg["nik_require_context"] = True
cfg["npwp_require_context"] = True
cfg["card_require_context"] = True
insp = ContentInspector(cfg)

def check(name, text, expected, source=""):
    r = insp.inspect_rich(text, source=source)
    got = set(r["validators"])
    ok = got == set(expected)
    print(("PASS" if ok else "FAIL"), name, "got=", sorted(got), "expected=", sorted(expected), "conf=", r["confidence"])
    return ok

ok = True
ok &= check("nik_context", "KTP NIK 3273010101900002", ["nik"])
ok &= check("nik_no_context", "3273010101900002", [])
ok &= check("nik_card_collision", "3201010101900001", [])
ok &= check("npwp_context", "NPWP 09.123.456.7-901.000", ["npwp"])
ok &= check("npwp_no_context", "09.123.456.7-901.000", [])
ok &= check("card_context", "kartu kredit 4532015112830366", ["kartu_kredit"])
ok &= check("card_no_context", "4532015112830366", [])
ok &= check("card_checkout_source", "4532015112830366", ["kartu_kredit"], "Laporan_Checkout.xlsx")
ok &= check("test_card", "kartu kredit 4111111111111111", [])
ok &= check("email_only", "email user@example.com", [])
ok &= check("banner_only", "RAHASIA", [])

h = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').rstrip(b"=").decode()
p = base64.urlsafe_b64encode(b'{"sub":"123","exp":1999999999}').rstrip(b"=").decode()
ok &= check("jwt_valid", "Bearer " + h + "." + p + ".sig", ["jwt"])
ok &= check("jwt_random", "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJmb28iOiJiYXIifQ" + ".sig", [])
ok &= check("private_key_header_only", "-----BEGIN PRIVATE KEY-----", [])
ok &= check("private_key_full", "-----BEGIN PRIVATE KEY-----\n" + "A"*64 + "\n-----END PRIVATE KEY-----", ["private_key"])
ok &= check("password_placeholder", "password = changeme", [])
ok &= check("password_strong", "password = Str0ng!Passw0rd", ["password"])

print("PRECISION_OK" if ok else "PRECISION_FAIL")
sys.exit(0 if ok else 1)
'@

$tmp = Join-Path $env:TEMP ("cakra_precision_" + [guid]::NewGuid().ToString("N") + ".py")
[System.IO.File]::WriteAllText($tmp, $code, (New-Object System.Text.UTF8Encoding($false)))
Write-Step "Menjalankan quality gate"
& $PythonExe $tmp $TargetDir $ConfigPath
$rc = $LASTEXITCODE
Remove-Item $tmp -Force -ErrorAction SilentlyContinue
if ($rc -eq 0) { Write-Ok "Validator presisi: SEMUA PASS" } else { Write-Err "Ada validator yang gagal" }
exit $rc
