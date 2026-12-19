#requires -Version 5.1
<#
Targeted deploy/update for Cakra endpoint visibility.
Run as Administrator on the Windows endpoint.

Copies endpoint_visibility.py + visibility_agent.py + activity_shipper.py + the
2.4.0 canary/chain modules, merges the visibility section into the existing config, and recreates
CakraDlpVisibility plus the optional CakraDlpVisibility-Watchdog task. Does not stop or reconfigure the DLP
scanner, clipboard task, or remote task. -Uninstall needs -UninstallCode from the panel (CAKRA-66).
#>
[CmdletBinding()]
param(
    [string]$TargetDir = "C:\Program Files\CakraDlpAgent",
    [string]$ConfigPath = "",
    [string]$PythonExe = "",
    [string]$TaskName = "CakraDlpVisibility",
    [switch]$NoWatchdog,
    [switch]$NoShip,
    [switch]$Uninstall,
    [string]$UninstallCode = ""   # CAKRA-66: kode uninstall dari panel (wajib untuk -Uninstall)
)

$TaskNameWatchdog = "$TaskName-Watchdog"

$ErrorActionPreference = "Stop"
function Write-Step($m) { Write-Host "[*] $m" -ForegroundColor Cyan }
function Write-Ok($m)   { Write-Host "[+] $m" -ForegroundColor Green }
function Write-Err($m)  { Write-Host "[!] $m" -ForegroundColor Red }

# CAKRA-74: file dari instalasi lama bisa ditolak (ACE deny, pemilik lain, masih dipakai).
# Galat menyebut apa yang harus dijalankan + hak akses file untuk diagnosis.
function Show-AccessHelp {
    param([string]$Path)
    Write-Host "    Hak akses saat ini ($Path):" -ForegroundColor Yellow
    try { & icacls.exe $Path 2>&1 | ForEach-Object { Write-Host "      $_" } } catch { }
    Write-Host "    Perbaikan: jalankan ulang Install-PythonAgent.ps1 2.8.2 atau lebih baru (memperbaiki" -ForegroundColor Yellow
    Write-Host "    pemilik dan hak akses file lama), lalu jalankan skrip ini lagi." -ForegroundColor Yellow
}

function Invoke-FileStep {
    param(
        [Parameter(Mandatory=$true)][string]$What,
        [Parameter(Mandatory=$true)][scriptblock]$Action,
        [string]$Path = "",
        [int]$Tries = 5
    )
    for ($i = 1; $i -le $Tries; $i++) {
        try {
            & $Action
            return
        } catch {
            if ($i -ge $Tries) {
                Write-Err "$What gagal: $($_.Exception.Message)"
                if ($Path) { Show-AccessHelp $Path }
                exit 1
            }
            Start-Sleep -Seconds $i
        }
    }
}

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

# CAKRA-71: sama dengan Install-PythonAgent.ps1 (CAKRA-37). Task elevated hanya boleh
# menjalankan Python dan kode dari folder yang tidak bisa diubah pengguna biasa.
function Get-NonAdminWriters {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return @() }
    $trusted = @("S-1-5-18", "S-1-5-32-544", "S-1-3-0",
                 "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
    $writeMask = [int64]0x500D0056
    $found = @()
    try { $acl = Get-Acl -LiteralPath $Path } catch { return @("(ACL tidak terbaca)") }
    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne "Allow") { continue }
        if (([int64]$ace.FileSystemRights -band $writeMask) -eq 0) { continue }
        try {
            $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        } catch { $sid = [string]$ace.IdentityReference }
        if ($trusted -contains $sid) { continue }
        $found += [string]$ace.IdentityReference
    }
    return @($found | Select-Object -Unique)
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
    # CAKRA-66: mematikan visibility = mencopot sebagian agen; butuh kode dari panel.
    $code = $UninstallCode
    if (-not $code) { $code = [string]$env:CAKRA_UNINSTALL_CODE }
    $guard = Join-Path $TargetDir "uninstall_guard.py"
    $pyU = Resolve-Python $PythonExe
    if (-not $code) {
        Write-Err "Butuh -UninstallCode dari panel (Pengaturan > Koneksi > token PC ini > Kode uninstall)."
        exit 3
    }
    if (-not $pyU -or -not (Test-Path -LiteralPath $guard)) {
        Write-Err "Kode tidak bisa diperiksa (Python atau $guard tidak ada). Task visibility tidak dihapus."
        exit 3
    }
    $env:CAKRA_UNINSTALL_CODE = $code
    try {
        $p = Start-Process -FilePath $pyU -ArgumentList "-E -s `"$guard`" --config `"$ConfigPath`" --user `"$env:USERNAME`"" -NoNewWindow -Wait -PassThru
        $rc = $p.ExitCode
    } finally {
        Remove-Item Env:CAKRA_UNINSTALL_CODE -ErrorAction SilentlyContinue
    }
    if ($rc -ne 0) {
        Write-Err "Kode uninstall ditolak (kode $rc). Task visibility tidak dihapus; percobaan dilaporkan ke panel."
        exit 3
    }
    Stop-Visibility
    Write-Ok "Task/process visibility dihapus. File dan DB dibiarkan."
    exit 0
}

$py = Resolve-Python $PythonExe
if (-not $py) { Write-Err "Python tidak ditemukan"; exit 1 }
$pythonw = Join-Path (Split-Path -Parent $py) "pythonw.exe"
if (-not (Test-Path -LiteralPath $pythonw)) { $pythonw = $py }
$pyDir = Split-Path -Parent $py
$writers = @()
foreach ($p in @($pyDir, (Join-Path $pyDir "Lib"), (Join-Path $pyDir "Lib\site-packages"),
                 (Join-Path $pyDir "DLLs"), $TargetDir, (Split-Path -Parent $ConfigPath), $ConfigPath)) {
    foreach ($w in (Get-NonAdminWriters $p)) { $writers += "$p ($w)" }
}
$runLevel = "Highest"
if ($writers.Count -gt 0) {
    Write-Err "Bisa ditulis pengguna biasa: $($writers -join '; '). Task visibility dijalankan TANPA hak admin."
    $runLevel = "Limited"
}

try {
    $cfg = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop | ConvertFrom-Json
} catch {
    Write-Err "Config tidak bisa dibaca/JSON valid: $($_.Exception.Message)"
    Show-AccessHelp $ConfigPath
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
    $src = Join-Path $scriptDir $f
    $dst = Join-Path $TargetDir $f
    # Hapus dulu: menimpa di tempat mempertahankan DACL/ACE deny file lama.
    Invoke-FileStep -What "Menyalin $f" -Path $dst -Action {
        if (Test-Path -LiteralPath $dst) { Remove-Item -LiteralPath $dst -Force -ErrorAction Stop }
        Copy-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop
    }
}
# CAKRA-71: perbarui baseline integritas hanya untuk file yang baru disalin. Daftar
# file lain dari installer tetap ada, dan file lain tidak di-hash ulang (hash ulang
# akan "mengesahkan" file yang sudah diubah orang).
$integrityPath = Join-Path $TargetDir "integrity.json"
$integrity = $null
try { $integrity = Get-Content -LiteralPath $integrityPath -Raw | ConvertFrom-Json } catch { }
if (-not $integrity -or -not $integrity.files) {
    $integrity = [pscustomobject]@{ created = (Get-Date).ToString("s"); root = $TargetDir; files = [pscustomobject]@{} }
}
foreach ($f in $sourceFiles) {
    if ($f -notlike "*.py") { continue }
    $p = Join-Path $TargetDir $f
    $entry = [pscustomobject]@{
        sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLower()
        size = (Get-Item -LiteralPath $p).Length
    }
    $integrity.files | Add-Member -NotePropertyName $f -NotePropertyValue $entry -Force
}
$integrity | Add-Member -NotePropertyName created -NotePropertyValue (Get-Date).ToString("s") -Force
$integrityJson = $integrity | ConvertTo-Json -Depth 5
Invoke-FileStep -What "Menulis $integrityPath" -Path $integrityPath -Action {
    [System.IO.File]::WriteAllText($integrityPath, $integrityJson, (New-Object System.Text.UTF8Encoding($false)))
}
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
# Ditulis di tempat: file config tetap memakai ACL terkuncinya (berisi token).
Invoke-FileStep -What "Menulis $ConfigPath" -Path $ConfigPath -Action {
    [System.IO.File]::WriteAllText($ConfigPath, $json, (New-Object System.Text.UTF8Encoding($false)))
}
Write-Ok "Config visibility: $ConfigPath"

$visArgs = "`"$TargetDir\visibility_agent.py`" --config `"$ConfigPath`""
if ($runLevel -eq "Highest") { $visArgs = "-E -s " + $visArgs }
$action = New-ScheduledTaskAction -Execute $pythonw -Argument $visArgs -WorkingDirectory $TargetDir
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel $runLevel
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

if (-not $NoWatchdog -and $runLevel -ne "Highest") {
    Write-Err "Watchdog SYSTEM tidak dipasang: skripnya ada di folder yang bisa ditulis pengguna biasa."
} elseif (-not $NoWatchdog) {
    $stateDir = [Environment]::ExpandEnvironmentVariables([string]$cfg.agent_state_dir)
    if (-not $stateDir) { $stateDir = "state" }
    if (-not [IO.Path]::IsPathRooted($stateDir)) { $stateDir = Join-Path $TargetDir $stateDir }
    $heartbeatPath = Join-Path $stateDir "visibility.heartbeat"
    $watchdogLog = Join-Path $TargetDir "data\logs\visibility-watchdog.log"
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
