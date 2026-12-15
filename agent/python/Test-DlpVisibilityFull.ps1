#requires -Version 5.1
<#
End-to-end functional test for Cakra endpoint visibility.

Run as Administrator in the interactive user session. The script creates
short-lived test activity, then queries visibility.db and reports PASS/FAIL.
It does not modify the DLP config, server, or production data.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = "C:\Program Files\CakraDlpAgent\dlp_config.json",
    [string]$PythonExe = "",
    [int]$TimeoutSeconds = 25,
    [switch]$TestUsb,
    [switch]$TestLock,
    [switch]$SkipIdle,
    [int]$UsbWaitSeconds = 45
)

$ErrorActionPreference = "Stop"
$script:Results = @()
$script:StartEpoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

function Write-Step([string]$Message) {
    Write-Host ("[*] " + $Message) -ForegroundColor Cyan
}

function Write-Result([string]$Name, [string]$Status, [string]$Detail = "") {
    $script:Results += [pscustomobject]@{ Test = $Name; Status = $Status; Detail = $Detail }
    $color = switch ($Status) { "PASS" { "Green" } "FAIL" { "Red" } default { "Yellow" } }
    Write-Host ("[{0}] {1} {2}" -f $Status, $Name, $Detail) -ForegroundColor $color
}

function Resolve-Python([string]$Hint) {
    if ($Hint -and (Test-Path -LiteralPath $Hint)) { return (Resolve-Path -LiteralPath $Hint).Path }
    foreach ($candidate in @(
        "$env:LOCALAPPDATA\Python\pythoncore-3.14-64\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe",
        "C:\Python312\python.exe"
    )) {
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    $cmd = Get-Command py -ErrorAction SilentlyContinue
    if ($cmd) {
        $real = & py -3 -c "import sys;print(sys.executable)" 2>$null
        if ($real -and (Test-Path -LiteralPath $real)) { return $real }
    }
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

if (-not (Test-Path -LiteralPath $ConfigPath)) {
    Write-Host ("[!] Config tidak ada: " + $ConfigPath) -ForegroundColor Red
    exit 1
}

$script:Python = Resolve-Python $PythonExe
if (-not $script:Python) {
    Write-Host "[!] Python tidak ditemukan; isi -PythonExe." -ForegroundColor Red
    exit 1
}
$script:VisScript = Join-Path (Split-Path -Parent $ConfigPath) "visibility_agent.py"
if (-not (Test-Path -LiteralPath $script:VisScript)) {
    # Support running from the package while testing against the installed config.
    $script:VisScript = Join-Path $PSScriptRoot "visibility_agent.py"
}
if (-not (Test-Path -LiteralPath $script:VisScript)) {
    Write-Host "[!] visibility_agent.py tidak ditemukan." -ForegroundColor Red
    exit 1
}

function Invoke-VisJson {
    param([string[]]$CliArgs)
    $raw = & $script:Python $script:VisScript --config $ConfigPath @CliArgs 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw (($raw | Out-String).Trim())
    }
    $text = ($raw | Out-String).Trim()
    if (-not $text) { return @() }
    return @($text | ConvertFrom-Json)
}

function Get-LatestVisId {
    param([string]$Type)
    try {
        $rows = Invoke-VisJson @("--query", $Type, "--limit", "1", "--json")
        foreach ($row in @($rows)) { return [int]$row.id }
    } catch { }
    return 0
}

function Wait-VisEvent {
    param(
        [string]$Type,
        [scriptblock]$Match,
        [int]$Timeout = 0
    )
    if ($Timeout -le 0) { $Timeout = $TimeoutSeconds }
    $deadline = (Get-Date).AddSeconds($Timeout)
    do {
        try {
            $rows = Invoke-VisJson @("--query", $Type, "--since-hours", "0.2", "--limit", "500", "--json")
            foreach ($row in @($rows)) {
                if (& $Match $row) { return $row }
            }
        } catch {
            # Keep polling; a transient DB lock should not fail the whole probe.
        }
        Start-Sleep -Milliseconds 900
    } while ((Get-Date) -lt $deadline)
    return $null
}

Write-Step ("Python  : " + $script:Python)
Write-Step ("Config  : " + $ConfigPath)
Write-Step ("Agent   : " + $script:VisScript)

$cfgObj = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
$watch = @($cfgObj.visibility.watch_paths | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
$testRoot = if ($watch.Count -gt 0) { $watch[0] } else { Join-Path $env:USERPROFILE "Documents" }
$testDir = Join-Path $testRoot ("DLP-Vis-Test-" + (Get-Date -Format "yyyyMMdd-HHmmss"))
New-Item -ItemType Directory -Path $testDir -Force | Out-Null

# --- file ------------------------------------------------------------------
try {
    $file = Join-Path $testDir "visibility-test.txt"
    $filePath = [IO.Path]::GetFullPath($file)
    Set-Content -LiteralPath $file -Value ("CAKRA-VIS-" + [guid]::NewGuid().ToString("N"))
    $row = Wait-VisEvent "file.create" { param($r) $r.path -and ($r.path -ieq $filePath) } 30
    if ($row) { Write-Result "file.create" "PASS" $filePath }
    else { Write-Result "file.create" "FAIL" "event tidak muncul" }

    Start-Sleep -Seconds 2
    Add-Content -LiteralPath $file -Value "`nmodify"
    $row = Wait-VisEvent "file.modify" { param($r) $r.path -and ($r.path -ieq $filePath) } 30
    if ($row) { Write-Result "file.modify" "PASS" $filePath }
    else { Write-Result "file.modify" "FAIL" "event tidak muncul" }

    Start-Sleep -Seconds 2
    Remove-Item -LiteralPath $file -Force
    $row = Wait-VisEvent "file.delete" { param($r) $r.path -and ($r.path -ieq $filePath) } 30
    if ($row) { Write-Result "file.delete" "PASS" $filePath }
    else { Write-Result "file.delete" "FAIL" "event tidak muncul" }
} catch {
    Write-Result "file" "FAIL" $_.Exception.Message
}

# --- clipboard --------------------------------------------------------------
try {
    $clip = "CAKRA-VIS-CLIP-" + [guid]::NewGuid().ToString("N")
    $sha = [BitConverter]::ToString(
        [System.Security.Cryptography.SHA256]::Create().ComputeHash(
            [Text.Encoding]::UTF8.GetBytes($clip))).Replace("-", "").ToLowerInvariant()
    Set-Clipboard -Value $clip
    $row = Wait-VisEvent "clipboard.change" { param($r) $r.sha256 -and ($r.sha256 -ieq $sha) } 20
    if ($row) { Write-Result "clipboard.change" "PASS" ("sha256=" + $row.sha256.Substring(0, 12)) }
    else { Write-Result "clipboard.change" "FAIL" "event tidak muncul" }
} catch {
    Write-Result "clipboard.change" "FAIL" $_.Exception.Message
}

# --- process ----------------------------------------------------------------
$proc = $null
try {
    $proc = Start-Process -FilePath "notepad.exe" -PassThru
    $row = Wait-VisEvent "process.start" { param($r) [int]$r.pid -eq $proc.Id } 20
    if ($row) { Write-Result "process.start" "PASS" ("pid=" + $proc.Id) }
    else { Write-Result "process.start" "FAIL" "event tidak muncul" }

    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    $row = Wait-VisEvent "process.stop" { param($r) [int]$r.pid -eq $proc.Id } 20
    if ($row) { Write-Result "process.stop" "PASS" ("pid=" + $proc.Id) }
    else { Write-Result "process.stop" "FAIL" "event tidak muncul" }
} catch {
    Write-Result "process" "FAIL" $_.Exception.Message
} finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
}

# --- foreground activity -----------------------------------------------------
$activityProc = $null
try {
    $activityProc = Start-Process -FilePath "notepad.exe" -PassThru
    Start-Sleep -Milliseconds 700
    try {
        $wshell = New-Object -ComObject WScript.Shell
        $wshell.AppActivate($activityProc.Id) | Out-Null
    } catch { }
    $row = Wait-VisEvent "user.activity" { param($r) $r.process_name -like "notepad*" } 20
    if ($row) {
        $title = ""
        try { $title = [string]($row.detail | ConvertFrom-Json).title } catch { }
        Write-Result "user.activity" "PASS" $title
    } else { Write-Result "user.activity" "FAIL" "event notepad tidak muncul" }
} catch {
    Write-Result "user.activity" "FAIL" $_.Exception.Message
} finally {
    if ($activityProc -and -not $activityProc.HasExited) { Stop-Process -Id $activityProc.Id -Force -ErrorAction SilentlyContinue }
}

# --- idle -------------------------------------------------------------------
if ($SkipIdle) {
    Write-Result "user.idle" "SKIP" "dimatikan oleh -SkipIdle"
} else {
    Write-Step "Idle test: jangan sentuh keyboard/mouse selama 65 detik..."
    $row = Wait-VisEvent "user.idle" { param($r) $true } 75
    if ($row) { Write-Result "user.idle" "PASS" "idle event terdeteksi" }
    else { Write-Result "user.idle" "FAIL" "tidak ada idle event dalam 75 detik" }
}

# --- USB (manual) ------------------------------------------------------------
if ($TestUsb) {
    $usbBase = Get-LatestVisId "usb.connect"
    $usbAttached = @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceType -eq "USB" })
    if ($usbAttached.Count -gt 0) {
        Write-Step ("USB sudah terpasang: " + (($usbAttached | ForEach-Object { $_.Model }) -join "; "))
        Write-Step "Cabut flashdisk dulu, tunggu 5 detik, lalu colok lagi saat diminta."
        Start-Sleep -Seconds 5
    } else {
        Write-Step "Tidak ada USB terpasang; siapkan flashdisk."
    }
    Write-Step ("USB test: colok flashdisk sekarang; menunggu {0} detik..." -f $UsbWaitSeconds)
    $row = Wait-VisEvent "usb.connect" {
        param($r) (([int]$r.id) -gt $usbBase) -and ([double]$r.ts -ge $script:StartEpoch)
    } $UsbWaitSeconds
    if ($row) {
        Write-Result "usb.connect" "PASS" ($row.path)
    } else {
        Write-Result "usb.connect" "FAIL" ("tidak ada usb.connect baru (baseline id={0})" -f $usbBase)
        Write-Step "USB terlihat oleh Windows:"
        try {
            Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue |
                Where-Object { $_.InterfaceType -eq "USB" } |
                Select-Object Model, MediaType, Size, SerialNumber |
                Format-Table -AutoSize | Out-Host
            Get-CimInstance Win32_LogicalDisk -ErrorAction SilentlyContinue |
                Select-Object DeviceID, DriveType, VolumeName, Size |
                Format-Table -AutoSize | Out-Host
        } catch { }
        try {
            $recent = Invoke-VisJson @("--query", "usb.connect", "--since-hours", "2", "--limit", "5", "--json")
            if (@($recent).Count -gt 0) {
                Write-Step "usb.connect terakhir:"
                $recent | Select-Object id, ts_local, path, detail | Format-Table -AutoSize | Out-Host
            } else {
                Write-Step "Tidak ada usb.connect dalam 2 jam."
            }
        } catch { }
    }
} else {
    Write-Result "usb.connect" "SKIP" "pakai -TestUsb sambil colok flashdisk"
}

# --- lock/unlock (manual) ----------------------------------------------------
if ($TestLock) {
    Write-Step "Lock test: workstation akan dikunci. Login kembali untuk melanjutkan."
    Start-Process -FilePath "rundll32.exe" -ArgumentList "user32.dll,LockWorkStation" -Wait
    $row = Wait-VisEvent "user.unlock" { param($r) [double]$r.ts -ge $script:StartEpoch } 120
    if ($row) { Write-Result "user.unlock" "PASS" "unlock event terdeteksi" }
    else { Write-Result "user.unlock" "FAIL" "tidak ada user.unlock" }
} else {
    Write-Result "user.unlock" "SKIP" "pakai -TestLock untuk lock/unlock"
}

# --- summary ----------------------------------------------------------------
try {
    $sum = Invoke-VisJson @("--summary", "--json")
    Write-Step ("DB      : " + $sum.db)
    Write-Step ("Events  : " + $sum.total_events)
    foreach ($h in @($sum.health)) {
        Write-Host ("Health  : {0,-12} {1,-10} events={2}" -f $h.collector, $h.state, $h.events)
    }
} catch {
    Write-Step ("Summary gagal: " + $_.Exception.Message)
}

# Cleanup only the directory created by this test.
try { Remove-Item -LiteralPath $testDir -Recurse -Force -ErrorAction SilentlyContinue } catch { }

$failed = @($script:Results | Where-Object { $_.Status -eq "FAIL" })
Write-Host ""
if ($failed.Count -eq 0) {
    Write-Host "VISIBILITY_ALL_OK" -ForegroundColor Green
    exit 0
}
Write-Host ("VISIBILITY_FAILED: " + (($failed | ForEach-Object { $_.Test }) -join ", ")) -ForegroundColor Red
exit 2
