#requires -Version 5.1
<#
Targeted deploy/update for Cakra endpoint visibility.
Run as Administrator on the Windows endpoint.

Copies endpoint_visibility.py + visibility_agent.py + activity_shipper.py + the
2.4.0 canary/chain modules, merges the visibility section into the existing config, and recreates
CakraDlpVisibility plus the optional CakraDlpVisibility-Watchdog task. Does not stop or reconfigure the DLP
scanner, clipboard task, or remote task.
#>
[CmdletBinding()]
param(
    [string]$TargetDir = "C:\Program Files\CakraDlpAgent",
    [string]$ConfigPath = "",
    [string]$PythonExe = "",
    [string]$TaskName = "CakraDlpVisibility",
    [switch]$NoWatchdog,
    [switch]$NoShip,
    [switch]$Uninstall
)

$TaskNameWatchdog = "$TaskName-Watchdog"

$ErrorActionPreference = "Stop"
function Write-Step($m) { Write-Host "[*] $m" -ForegroundColor Cyan }
function Write-Ok($m)   { Write-Host "[+] $m" -ForegroundColor Green }
function Write-Err($m)  { Write-Host "[!] $m" -ForegroundColor Red }

function Resolve-Python {
    param([string]$Hint)
    if ($Hint -and (Test-Path -LiteralPath $Hint)) { return $Hint }
    foreach ($candidate in @("py", "python")) {
        $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
        if ($cmd) {
            if ($candidate -eq "py") {
                $real = & py -3 -c "import sys;print(sys.executable)" 2>$null
            } else {
                $real = & $candidate -c "import sys;print(sys.executable)" 2>$null
            }
            if ($real -and (Test-Path -LiteralPath $real)) { return $real }
        }
    }
    return $null
}

function Stop-Visibility {
    # Stop the supervisor first, otherwise it can restart the main task while
    # we are replacing the files.
    $watchdog = Get-ScheduledTask -TaskName $TaskNameWatchdog -ErrorAction SilentlyContinue
    if ($watchdog) {
        try { Stop-ScheduledTask -TaskName $TaskNameWatchdog -ErrorAction SilentlyContinue } catch { }
        Unregister-ScheduledTask -TaskName $TaskNameWatchdog -Confirm:$false -ErrorAction SilentlyContinue
    }
    $procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object {
            $_.CommandLine -and
            $_.CommandLine -match [regex]::Escape($TargetDir) -and
            ($_.CommandLine -match "visibility_agent\.py" -or
             $_.CommandLine -match "VisibilityWatchdog\.ps1")
        }
    foreach ($p in $procs) {
        try { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue } catch { }
    }
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue } catch { }
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    }
}

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Err "Jalankan PowerShell sebagai Administrator."
    exit 1
}
if (-not (Test-Path -LiteralPath $TargetDir)) { Write-Err "TargetDir tidak ada: $TargetDir"; exit 1 }
if (-not $ConfigPath) { $ConfigPath = Join-Path $TargetDir "dlp_config.json" }
if (-not (Test-Path -LiteralPath $ConfigPath)) { Write-Err "Config tidak ada: $ConfigPath"; exit 1 }

if ($Uninstall) {
    Stop-Visibility
    Write-Ok "Task/process visibility dihapus. File dan DB dibiarkan."
    exit 0
}

$py = Resolve-Python $PythonExe
if (-not $py) { Write-Err "Python tidak ditemukan"; exit 1 }
$pythonw = Join-Path (Split-Path -Parent $py) "pythonw.exe"
if (-not (Test-Path -LiteralPath $pythonw)) { $pythonw = $py }

try {
    $cfg = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
} catch {
    Write-Err "Config tidak bisa dibaca/JSON valid: $($_.Exception.Message)"
    exit 1
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$sourceFiles = @("endpoint_visibility.py", "visibility_agent.py", "VisibilityWatchdog.ps1",
                 "cakra_canary.py", "cakra_chain.py", "activity_shipper.py")
foreach ($f in $sourceFiles) {
    $src = Join-Path $scriptDir $f
    if (-not (Test-Path -LiteralPath $src)) { Write-Err "File tidak ditemukan: $src"; exit 1 }
}

Stop-Visibility
Start-Sleep -Seconds 1

foreach ($f in $sourceFiles) {
    Copy-Item -LiteralPath (Join-Path $scriptDir $f) -Destination (Join-Path $TargetDir $f) -Force
}
# Refresh baseline integritas setelah file visibility berubah.
$tracked = @("dlp_agent.py","dlp_document.py","cakra_shipper.py","cakra_crypto.py",
             "cakra_scoring.py","cakra_integrity.py","cakra_canary.py",
             "cakra_chain.py","endpoint_vectors.py",
             "endpoint_visibility.py","visibility_agent.py","activity_shipper.py",
             "dlp_service_windows.py","remote_agent.py")
$integrity = [ordered]@{
    created = (Get-Date).ToString("s")
    root = $TargetDir
    files = [ordered]@{}
}
foreach ($f in $tracked) {
    $p = Join-Path $TargetDir $f
    if (Test-Path -LiteralPath $p) {
        $integrity.files[$f] = [ordered]@{
            sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLower()
            size = (Get-Item -LiteralPath $p).Length
        }
    }
}
$integrityJson = $integrity | ConvertTo-Json -Depth 5
[System.IO.File]::WriteAllText((Join-Path $TargetDir "integrity.json"),
    $integrityJson, (New-Object System.Text.UTF8Encoding($false)))
Write-Ok "File visibility tersalin"

# Merge config without touching DLP fields/tokens.
if (-not $cfg.visibility) {
    $cfg | Add-Member -NotePropertyName visibility -NotePropertyValue ([pscustomobject]@{}) -Force
}
$defaults = [ordered]@{
    enabled = $true
    db_path = "visibility.db"
    collectors = @("file", "usb", "clipboard", "process", "activity", "user")
    file_debounce_seconds = 1.5
    file_scan_interval_seconds = 120
    file_hash_max_mb = 64
    max_files_per_scan = 5000
    max_depth = 8
    usb_poll_seconds = 2
    clipboard_poll_ms = 250
    process_poll_seconds = 1
    process_hash_max_mb = 64
    user_event_poll_seconds = 5
    user_lookback_minutes = 15
    user_enable_audit_policy = $true
    user_activity_poll_seconds = 2
    user_idle_seconds = 60
    user_capture_titles = $true
    retention_days = 30
    max_events = 500000
    health_interval_seconds = 30
    ship_to_server = $true
    watch_paths = @()
}
foreach ($k in $defaults.Keys) {
    $existing = $null
    try { $existing = $cfg.visibility.$k } catch { }
    if ($null -eq $existing) {
        $cfg.visibility | Add-Member -NotePropertyName $k -NotePropertyValue $defaults[$k] -Force
    }
}
$cfg.visibility.enabled = $true
$user = if ($env:USERDOMAIN) { "$env:USERDOMAIN\$env:USERNAME" } else { $env:USERNAME }
$userName = ($user -split '\\')[-1]
$userProfile = $env:USERPROFILE
try {
    $profile = Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalPath -and (Split-Path -Leaf $_.LocalPath) -ieq $userName } |
        Select-Object -First 1
    if ($profile -and (Test-Path -LiteralPath $profile.LocalPath)) {
        $userProfile = $profile.LocalPath
    }
} catch { }
$watchCandidates = @()
foreach ($sub in @("Documents", "Desktop", "Downloads")) {
    $candidate = Join-Path $userProfile $sub
    if (Test-Path -LiteralPath $candidate) { $watchCandidates += (Resolve-Path -LiteralPath $candidate).Path }
}
$oneDrive = Join-Path $userProfile "OneDrive"
if (Test-Path -LiteralPath $oneDrive) { $watchCandidates += (Resolve-Path -LiteralPath $oneDrive).Path }
foreach ($candidate in @($cfg.watch_paths)) {
    $candidateText = [string]$candidate
    $candidateRooted = $candidateText -and [IO.Path]::IsPathRooted($candidateText)
    if ($candidateRooted -and (Test-Path -LiteralPath $candidateText)) {
        $watchCandidates += (Resolve-Path -LiteralPath $candidateText).Path
    }
}
$watchCandidates = @($watchCandidates | Select-Object -Unique)
if ($watchCandidates.Count -eq 0) {
    $watchCandidates = @($cfg.visibility.watch_paths | Where-Object {
        $_ -and (Test-Path -LiteralPath ([string]$_))
    })
}
$cfg.visibility.watch_paths = @($watchCandidates)
# CAKRA-64: aktivitas dikirim ke panel (Pemantauan > Aktivitas Endpoint) kecuali -NoShip
if ($NoShip) { $cfg.visibility.ship_to_server = $false }
$cols = @($cfg.visibility.collectors | Where-Object { $_ })
if ($cols -notcontains "activity") { $cols += "activity" }
$cfg.visibility.collectors = @($cols)
$cfg.visibility.user_event_poll_seconds = 5
$cfg.visibility.user_enable_audit_policy = $true
$cfg.visibility.user_activity_poll_seconds = 2
$cfg.visibility.user_idle_seconds = 60
$cfg.visibility.user_capture_titles = $true
$json = $cfg | ConvertTo-Json -Depth 12
[System.IO.File]::WriteAllText($ConfigPath, $json, (New-Object System.Text.UTF8Encoding($false)))
Write-Ok "Config visibility: $ConfigPath"

$visArgs = "`"$TargetDir\visibility_agent.py`" --config `"$ConfigPath`""
$action = New-ScheduledTaskAction -Execute $pythonw -Argument $visArgs -WorkingDirectory $TargetDir
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
$triggers = @(
    (New-ScheduledTaskTrigger -AtLogOn -User $user),
    (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes 10) `
        -RepetitionDuration (New-TimeSpan -Days 3650))
)
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -MultipleInstances IgnoreNew -RestartCount 5 `
    -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $triggers `
    -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue

if (-not $NoWatchdog) {
    $stateDir = [Environment]::ExpandEnvironmentVariables([string]$cfg.agent_state_dir)
    if (-not $stateDir) { $stateDir = "state" }
    if (-not [IO.Path]::IsPathRooted($stateDir)) { $stateDir = Join-Path $TargetDir $stateDir }
    $heartbeatPath = Join-Path $stateDir "visibility.heartbeat"
    $watchdogLog = Join-Path $env:ProgramData "CakraDlp\logs\visibility-watchdog.log"
    $ps = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
    $watchdogArgs = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$TargetDir\VisibilityWatchdog.ps1`" -TaskName `"$TaskName`" -HeartbeatPath `"$heartbeatPath`" -LogPath `"$watchdogLog`" -TargetDir `"$TargetDir`" -MaxAgeSeconds 180 -GraceSeconds 120"
    $watchdogAction = New-ScheduledTaskAction -Execute $ps -Argument $watchdogArgs -WorkingDirectory $TargetDir
    $watchdogPrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $watchdogTriggers = @(
        (New-ScheduledTaskTrigger -AtStartup),
        (New-ScheduledTaskTrigger -AtLogOn -User $user),
        (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) `
            -RepetitionInterval (New-TimeSpan -Minutes 5) `
            -RepetitionDuration (New-TimeSpan -Days 3650))
    )
    $watchdogSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
    Register-ScheduledTask -TaskName $TaskNameWatchdog -Action $watchdogAction `
        -Trigger $watchdogTriggers -Principal $watchdogPrincipal -Settings $watchdogSettings -Force | Out-Null
    Start-ScheduledTask -TaskName $TaskNameWatchdog -ErrorAction SilentlyContinue
    Write-Ok "Watchdog terdaftar: $TaskNameWatchdog (heartbeat $heartbeatPath)"
}

Start-Sleep -Seconds 3
$running = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and $_.CommandLine -match [regex]::Escape($TargetDir) -and $_.CommandLine -match "visibility_agent\.py" }
if ($running) { Write-Ok "Visibility berjalan (PID $($running.ProcessId -join ', '))"; exit 0 }
Write-Err "Visibility belum terlihat; cek Get-ScheduledTaskInfo -TaskName $TaskName"
exit 1
