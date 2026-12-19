# Test-DlpEncryptCopyPrint.ps1  (CAKRA-81)
# =============================================================================
# Uji di PC Windows sungguhan: enkripsi file ke USB, salin teks sensitif
# (clipboard), dan cetak dokumen sensitif.
#
# Syarat:
#   - Agent 2.9.x terpasang dengan -EnablePrevent, PC tersambung ke panel.
#   - Panel > Pengaturan > Kebijakan:
#       USB / media lepas = Enkripsi, label Rahasia dicentang
#       Clipboard = Blokir, Printer = Blokir
#       lalu Simpan kebijakan, dan kotak "Blokir aktif" hidup.
#     (PC masuk mode audit = tidak ada yang diblokir; keluarkan dulu dari daftar.)
#   - Tunggu sekitar 5 menit supaya PC menarik kebijakan, atau restart task:
#       Restart-Service DLPAgentService   (atau Start-ScheduledTask CakraDlpAgentSystem)
#
# Jalankan sebagai pengguna biasa (bukan Administrator), di PowerShell biasa:
#   .\Test-DlpEncryptCopyPrint.ps1 -Test Clipboard
#   .\Test-DlpEncryptCopyPrint.ps1 -Test Usb -UsbDrive E:
#   .\Test-DlpEncryptCopyPrint.ps1 -Test Print
#   .\Test-DlpEncryptCopyPrint.ps1 -Test All -UsbDrive E:
# Hasil dibaca dari activity.db agent; panel: Event DLP + Dashboard.
# =============================================================================
[CmdletBinding()]
param(
    [ValidateSet("All", "Usb", "Clipboard", "Print")]
    [string]$Test = "All",
    [string]$UsbDrive = "",
    [string]$Printer = "",
    [int]$WaitSeconds = 90,
    [string]$PythonExe = "",
    [string]$DbPath = "$env:LOCALAPPDATA\CakraDlp\activity.db"
)

$ErrorActionPreference = "Stop"
function Write-Step($m) { Write-Host "[*] $m" -ForegroundColor Cyan }
function Write-Ok($m)   { Write-Host "[+] $m" -ForegroundColor Green }
function Write-Err($m)  { Write-Host "[!] $m" -ForegroundColor Red }
$script:Fail = 0
function Check($ok, $okMsg, $failMsg) {
    if ($ok) { Write-Ok $okMsg } else { Write-Err $failMsg; $script:Fail++ }
}

if (-not $PythonExe) {
    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($cmd) { $PythonExe = $cmd.Source }
}
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$nik = "3201011505900001"
$text = "Data pelanggan: NIK $nik atas nama Budi Santoso"

# Baca baris activity.db terbaru untuk satu pola (tanpa modul sqlite PowerShell).
function Get-ActivityRows($like, $since) {
    if (-not (Test-Path $DbPath)) { return @() }
    if (-not $PythonExe) { Write-Err "python.exe tidak ditemukan; set -PythonExe"; return @() }
    $code = @'
import sqlite3, sys, json
db, like, since = sys.argv[1], sys.argv[2], sys.argv[3]
c = sqlite3.connect("file:%s?mode=ro" % db, uri=True)
rows = c.execute("SELECT action_taken, detail, file_path FROM activity_log WHERE file_path LIKE ? "
                 "AND timestamp >= ? ORDER BY id DESC LIMIT 5", (like, since)).fetchall()
print(json.dumps(rows))
'@
    $tmp = Join-Path $env:TEMP "cakra-81-read.py"
    Set-Content -LiteralPath $tmp -Value $code -Encoding UTF8
    $out = & $PythonExe $tmp $DbPath $like $since 2>$null
    if (-not $out) { return @() }
    return @($out | ConvertFrom-Json)
}
function Wait-Row($like, $since, $want) {
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    while ((Get-Date) -lt $deadline) {
        $rows = Get-ActivityRows $like $since
        $hit = $rows | Where-Object { $_[0] -eq $want } | Select-Object -First 1
        if ($hit) { return $hit }
        Start-Sleep -Seconds 3
    }
    return $null
}
$since = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")

# ---------------------------------------------------------------- Clipboard
if ($Test -in "All", "Clipboard") {
    Write-Step "Clipboard: menyalin teks berisi NIK. Muncul popup 'Salinan diblokir' dalam beberapa detik."
    Set-Clipboard -Value $text
    $gone = $false
    for ($i = 0; $i -lt 20 -and -not $gone; $i++) {
        Start-Sleep -Seconds 1
        $now = Get-Clipboard -Raw -ErrorAction SilentlyContinue
        if (-not $now -or $now -notmatch $nik) { $gone = $true }
    }
    Check $gone "Clipboard dikosongkan oleh agent." "Clipboard MASIH berisi NIK setelah 20 detik (cek task CakraDlpAgentClipboardWatch dan kebijakan Blokir clipboard)."
    $row = Wait-Row "clipboard://%" $since "block"
    Check ($null -ne $row) "Event block clipboard tercatat." "Tidak ada baris block clipboard di activity.db."
    Write-Host "    Lihat juga: popup tampil? (tulis di laporan uji)" -ForegroundColor Yellow
}

# ---------------------------------------------------------------------- USB
if ($Test -in "All", "Usb") {
    if (-not $UsbDrive) { Write-Err "Isi -UsbDrive (mis. E:) untuk uji USB."; $script:Fail++ }
    else {
        $drive = $UsbDrive.TrimEnd("\") + "\"
        if (-not (Test-Path $drive)) { Write-Err "Drive $drive tidak ada."; exit 1 }
        $src = Join-Path $env:TEMP "gaji-rahasia-$stamp.txt"
        Set-Content -LiteralPath $src -Value "DAFTAR GAJI RAHASIA`r`nNIK $nik Budi Santoso`r`nNIK 3273010101900002 Siti" -Encoding UTF8
        $dest = Join-Path $drive (Split-Path $src -Leaf)
        Write-Step "USB: menyalin $src ke $dest. Agent mengganti dengan .cakra."
        try { Copy-Item -LiteralPath $src -Destination $dest -ErrorAction Stop }
        catch { Write-Err "Salin ke USB gagal: $($_.Exception.Message) (USB diblokir tulis oleh kebijakan Kontrol USB? Uji enkripsi butuh USB yang boleh ditulis)."; $script:Fail++ }
        $enc = "$dest.cakra"
        $deadline = (Get-Date).AddSeconds($WaitSeconds)
        while ((Get-Date) -lt $deadline -and -not (Test-Path -LiteralPath $enc)) { Start-Sleep -Seconds 3 }
        Check (Test-Path -LiteralPath $enc) "File .cakra ada di USB: $enc" "File .cakra TIDAK muncul dalam $WaitSeconds detik."
        Check (-not (Test-Path -LiteralPath $dest)) "Salinan biasa di USB sudah dihapus." "Salinan biasa MASIH ada di USB."
        if (Test-Path -LiteralPath $enc) {
            $bytes = [System.IO.File]::ReadAllBytes($enc)
            $asText = [System.Text.Encoding]::ASCII.GetString($bytes)
            Check ($asText -notmatch $nik) "Isi .cakra tidak memuat NIK (terenkripsi)." "NIK terlihat polos di dalam .cakra."
            Check ($asText.StartsWith("CAKRAENC")) "Header .cakra benar." "Header .cakra salah."
        }
        $row = Wait-Row "%gaji-rahasia-$stamp%" $since "encrypt"
        Check ($null -ne $row) "Event encrypt tercatat di activity.db." "Tidak ada baris encrypt di activity.db."
        Write-Host "    Buka file .cakra itu di panel (Pengaturan > Kebijakan > File terenkripsi); isi harus sama dengan aslinya." -ForegroundColor Yellow
        Remove-Item -LiteralPath $src -Force -ErrorAction SilentlyContinue
    }
}

# -------------------------------------------------------------------- Print
if ($Test -in "All", "Print") {
    $doc = Join-Path $env:TEMP "Daftar-gaji-rahasia-$stamp.txt"
    Set-Content -LiteralPath $doc -Value "DAFTAR GAJI RAHASIA`r`nNIK $nik Budi Santoso" -Encoding UTF8
    if (-not $Printer) {
        $def = Get-CimInstance Win32_Printer | Where-Object { $_.Default } | Select-Object -First 1
        if ($def) { $Printer = $def.Name }
    }
    if (-not $Printer) { Write-Err "Tidak ada printer. Isi -Printer (printer PDF/XPS pun boleh)."; $script:Fail++ }
    else {
        Write-Step "Print: mencetak ke '$Printer'. Pekerjaan cetak harus dibatalkan dan muncul popup 'Cetak dibatalkan'."
        Start-Process -FilePath "notepad.exe" -ArgumentList "/p", "`"$doc`"" -WindowStyle Hidden
        # Notepad /p memakai printer default; untuk printer lain pakai default sementara.
        $cancelled = $false
        $sawJob = $false
        $deadline = (Get-Date).AddSeconds([Math]::Min($WaitSeconds, 40))
        while ((Get-Date) -lt $deadline -and -not $cancelled) {
            Start-Sleep -Seconds 1
            $jobs = @(Get-PrintJob -PrinterName $Printer -ErrorAction SilentlyContinue)
            if ($jobs.Count -gt 0) { $sawJob = $true }
            elseif ($sawJob) { $cancelled = $true }
        }
        $row = Wait-Row "%printjob%" $since "block"
        if (-not $row) { $row = Wait-Row "%.SPL" $since "block" }
        Check ($null -ne $row) "Event block print tercatat." "Tidak ada baris block print di activity.db."
        if ($row) { Check ($row[1] -match "dibatalkan") "Pekerjaan cetak dibatalkan agent." "Detail tidak menyebut 'dibatalkan': $($row[1])" }
        Write-Host "    Cek: tidak ada kertas/PDF yang keluar, dan popup tampil." -ForegroundColor Yellow
    }
    Remove-Item -LiteralPath $doc -Force -ErrorAction SilentlyContinue
}

Write-Host ""
if ($script:Fail -eq 0) { Write-Ok "Semua pemeriksaan otomatis lulus. Isi laporan dengan hasil pemeriksaan visual (popup, kertas)."; exit 0 }
Write-Err "$($script:Fail) pemeriksaan gagal. Kirim keluaran ini dan isi $env:LOCALAPPDATA\CakraDlp\state\logs ke tim."
exit 1
