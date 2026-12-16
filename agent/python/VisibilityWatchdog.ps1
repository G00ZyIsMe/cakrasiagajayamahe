#requires -Version 5.1
<#
External supervisor for CakraDlpVisibility.

Runs as SYSTEM on a five-minute schedule. It restarts the visibility task if
the process is missing while an interactive user session exists, or if the
agent's heartbeat file is stale. This covers hangs that Task Scheduler's
process-exit restart cannot see.
#>
[CmdletBinding()]
param(
    [string]$TaskName = "CakraDlpVisibility",
    [string]$HeartbeatPath = "",
    [string]$LogPath = "C:\Program Files\CakraDlpAgent\data\logs\visibility-watchdog.log",
    [string]$TargetDir = "C:\Program Files\CakraDlpAgent",
    [int]$MaxAgeSeconds = 180,
    [int]$GraceSeconds = 120
)

$ErrorActionPreference = "SilentlyContinue"

function Write-WatchLog([string]$Message) {
    try {
        $dir = Split-Path -Parent $LogPath
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        # CAKRA-71: SYSTEM tidak menulis lewat junction/symlink, dan tidak menulis ke
        # folder yang bukan milik SYSTEM/Administrators (bisa disiapkan pengguna).
        $dirItem = Get-Item -LiteralPath $dir -Force
        if ($dirItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
        $owner = (Get-Acl -LiteralPath $dir).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if (@("S-1-5-18", "S-1-5-32-544") -notcontains $owner) { return }
        if (Test-Path -LiteralPath $LogPath) {
            $logItem = Get-Item -LiteralPath $LogPath -Force
            if ($logItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
        }
        if (Test-Path -LiteralPath $LogPath) {
            $item = Get-Item -LiteralPath $LogPath
            if ($item.Length -gt 5MB) {
                Move-Item -LiteralPath $LogPath -Destination ($LogPath + ".1") -Force
            }
        }
        Add-Content -LiteralPath $LogPath -Value ("[{0}] {1}" -f (Get-Date).ToString("s"), $Message)
    } catch { }
}

function Get-VisibilityProcesses {
    return @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" |
        Where-Object {
            $_.CommandLine -and
            $_.CommandLine -match "visibility_agent\.py" -and
            $_.CommandLine -match [regex]::Escape($TargetDir)
        })
}

if (-not (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)) {
    Write-WatchLog "task '$TaskName' not found; nothing to supervise"
    exit 0
}

$procs = @(Get-VisibilityProcesses)
if ($procs.Count -eq 0) {
    # Do not fight a logged-off machine: an Interactive task cannot run
    # without a user session. explorer.exe is a cheap session indicator.
    if (-not (Get-Process -Name explorer -ErrorAction SilentlyContinue)) {
        Write-WatchLog "no visibility process and no interactive session; skip"
        exit 0
    }
    Write-WatchLog "visibility process missing; starting task"
    Start-ScheduledTask -TaskName $TaskName
    exit 0
}

$heartbeatAge = 999999
if ($HeartbeatPath -and (Test-Path -LiteralPath $HeartbeatPath)) {
    $hb = Get-Item -LiteralPath $HeartbeatPath
    $heartbeatAge = ((Get-Date) - $hb.LastWriteTime).TotalSeconds
}

$processAge = 999999
foreach ($p in $procs) {
    if ($p.CreationDate) {
        $age = ((Get-Date) - $p.CreationDate).TotalSeconds
        if ($age -lt $processAge) { $processAge = $age }
    }
}

if ($heartbeatAge -le $MaxAgeSeconds) {
    exit 0
}
if ($processAge -le $GraceSeconds) {
    Write-WatchLog ("heartbeat missing/stale but process is young ({0:N0}s); grace" -f $processAge)
    exit 0
}

$watchMessage = ("stale heartbeat ({0:N0}s) for pid(s) {1}; restarting" -f $heartbeatAge, (($procs | ForEach-Object { $_.ProcessId }) -join ","))
Write-WatchLog $watchMessage
foreach ($p in $procs) {
    Stop-Process -Id $p.ProcessId -Force
}
Stop-ScheduledTask -TaskName $TaskName
Start-Sleep -Seconds 2
Start-ScheduledTask -TaskName $TaskName
