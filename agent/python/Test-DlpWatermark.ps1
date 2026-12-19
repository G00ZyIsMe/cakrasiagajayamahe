# Test-DlpWatermark.ps1  (CAKRA-68)
# =============================================================================
# Uji watermark layar di PC Windows sungguhan.
#
# Syarat:
#   - Agent dengan cakra_watermark.py terpasang (Install-PythonAgent.ps1 membuat
#     task CakraDlpWatermark), PC tersambung ke panel.
#   - Panel > Pengaturan > Kebijakan > Watermark layar: Aktif, berlaku untuk
#     PC ini (Semua PC, departemennya, atau nama PC ini), lalu Simpan watermark.
#   - Tunggu sampai 2 menit supaya task menarik kebijakan.
#
# Jalankan sebagai pengguna biasa di PowerShell biasa (bukan Administrator):
#   .\Test-DlpWatermark.ps1
#   .\Test-DlpWatermark.ps1 -SkipKill          (tanpa uji proses dimatikan)
#   .\Test-DlpWatermark.ps1 -ExpectOff         (setelah watermark dimatikan di panel)
# Hasil: daftar [+] lulus / [!] gagal, dan screenshot di Desktop untuk dicek mata.
# =============================================================================
[CmdletBinding()]
param(
    [string]$TargetDir = "C:\Program Files\CakraDlpAgent",
    [string]$UserCfg = "$env:LOCALAPPDATA\CakraDlp\config-user.json",
    [string]$PythonExe = "",
    [switch]$SkipKill,
    [switch]$ExpectOff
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
$script = Join-Path $TargetDir "cakra_watermark.py"
$stateDir = Join-Path (Split-Path -Parent $UserCfg) "state\watermark"

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class CakraWm {
    delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc cb, IntPtr l);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr h, int i);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    public static List<int> ExStyles() {
        var found = new List<int>();
        EnumWindows((h, l) => {
            var sb = new StringBuilder(64);
            GetClassName(h, sb, 64);
            if (sb.ToString() == "CakraDlpWatermark" && IsWindowVisible(h)) found.Add(GetWindowLong(h, -20));
            return true;
        }, IntPtr.Zero);
        return found;
    }
}
"@

function Get-WmProcess {
    Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" |
        Where-Object { $_.CommandLine -match "cakra_watermark\.py" -and $_.CommandLine -notmatch "--status" }
}

# 1. Task
Write-Step "Task CakraDlpWatermark"
$task = Get-ScheduledTask -TaskName "CakraDlpWatermark" -ErrorAction SilentlyContinue
Check ($null -ne $task) "Task CakraDlpWatermark terdaftar." "Task CakraDlpWatermark TIDAK ada; pasang ulang agent dengan Install-PythonAgent.ps1."
if ($task -and $task.State -ne "Running") {
    Start-ScheduledTask -TaskName "CakraDlpWatermark"
    Start-Sleep -Seconds 5
}

# 2. Kebijakan yang diterima PC ini
Write-Step "Kebijakan watermark dari panel"
if ($PythonExe -and (Test-Path $script)) {
    $raw = & $PythonExe $script --config $UserCfg --status 2>$null | Select-Object -Last 1
    try { $st = $raw | ConvertFrom-Json } catch { $st = $null }
    if ($st) {
        Write-Host ("    kebijakan versi {0} ({1}); tampil={2}; {3}{4}" -f $st.policy_version, $st.policy_state, $st.show, $st.text, $st.reason)
        if ($ExpectOff) {
            Check (-not $st.show) "Watermark mati sesuai panel." "Watermark masih aktif di kebijakan PC ini."
        } else {
            Check ($st.show) "Watermark aktif untuk PC ini: $($st.text)" "Watermark tidak aktif untuk PC ini: $($st.reason)"
        }
    } else {
        Write-Err "Status tidak terbaca: $raw"; $script:Fail++
    }
} else {
    Write-Err "python.exe atau $script tidak ditemukan (set -PythonExe / -TargetDir)."; $script:Fail++
}

# 3. Proses dan jendela
Write-Step "Proses dan jendela watermark"
$deadline = (Get-Date).AddSeconds(30)
do { $proc = @(Get-WmProcess); if ($proc.Count) { break }; Start-Sleep -Seconds 2 } while ((Get-Date) -lt $deadline)
Check ($proc.Count -ge 1) "Proses watermark berjalan (PID $($proc[0].ProcessId))." "Proses watermark tidak berjalan."
$screens = [System.Windows.Forms.Screen]::AllScreens.Count
Start-Sleep -Seconds 3
$styles = [CakraWm]::ExStyles()
if ($ExpectOff) {
    Check ($styles.Count -eq 0) "Tidak ada jendela watermark (mati)." "Masih ada $($styles.Count) jendela watermark."
} else {
    Check ($styles.Count -eq $screens) "$($styles.Count) jendela watermark untuk $screens monitor." "Jendela watermark $($styles.Count), monitor $screens."
    $need = 0x80000 -bor 0x20 -bor 0x8 -bor 0x80 -bor 0x8000000   # LAYERED TRANSPARENT TOPMOST TOOLWINDOW NOACTIVATE
    $okStyle = @($styles | Where-Object { ($_ -band $need) -eq $need }).Count -eq $styles.Count -and $styles.Count -gt 0
    Check $okStyle "Jendela tembus klik, selalu di atas, tidak di taskbar." "Gaya jendela tidak lengkap: $($styles | ForEach-Object { '0x{0:X}' -f $_ })"
}

# 4. Status yang dilaporkan ke panel
$stFile = Join-Path $stateDir "watermark_status.json"
if (Test-Path $stFile) {
    $s = Get-Content $stFile -Raw | ConvertFrom-Json
    Write-Host "    status lokal: $($s.state) $($s.detail)"
    if (-not $ExpectOff) { Check ($s.state -eq "on") "Status 'on' (dikirim ke panel)." "Status lokal '$($s.state)': $($s.detail)" }
} else {
    Write-Err "Belum ada $stFile"; $script:Fail++
}

# 5. Proses dimatikan -> jalan lagi (task berulang tiap menit)
if (-not $SkipKill -and -not $ExpectOff -and $proc.Count) {
    Write-Step "Matikan proses watermark, tunggu jalan lagi (maks 90 detik)"
    $old = $proc | ForEach-Object { $_.ProcessId }
    $old | ForEach-Object { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue }
    $deadline = (Get-Date).AddSeconds(90)
    do {
        Start-Sleep -Seconds 5
        $new = @(Get-WmProcess | Where-Object { $old -notcontains $_.ProcessId })
    } while (-not $new.Count -and (Get-Date) -lt $deadline)
    Check ($new.Count -ge 1) "Watermark jalan lagi (PID $($new[0].ProcessId))." "Watermark TIDAK jalan lagi dalam 90 detik."
    Start-Sleep -Seconds 4
}

# 6. Screenshot untuk dicek mata
$shot = Join-Path ([Environment]::GetFolderPath("Desktop")) ("watermark-{0}.png" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
$b = [System.Windows.Forms.SystemInformation]::VirtualScreen
$bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($b.Left, $b.Top, 0, 0, $bmp.Size, [System.Drawing.CopyPixelOperation]::SourceCopy -bor [System.Drawing.CopyPixelOperation]::CaptureBlt)
$bmp.Save($shot, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()
Write-Host "    screenshot: $shot (watermark harus terlihat samar di seluruh layar)"

Write-Host ""
if ($script:Fail -eq 0) { Write-Ok "SEMUA LULUS" } else { Write-Err "$($script:Fail) GAGAL" }
exit $script:Fail
