#requires -Version 5.1
<#
Read-only Cakra DLP endpoint coverage audit collector.
Run as Administrator on the Windows endpoint.

It writes one JSON report to %TEMP% by default. It does not modify config,
tasks, services, or files other than the report.

Usage:
  powershell.exe -ExecutionPolicy Bypass -File .\Get-DlpEndpointState.ps1
  powershell.exe -ExecutionPolicy Bypass -File .\Get-DlpEndpointState.ps1 -OutFile C:\Temp\dlp-audit.json
#>
[CmdletBinding()]
param(
    [string]$OutFile = "",
    [switch]$SkipHeavy
)

$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
function Write-Step($m) { Write-Host "[*] $m" -ForegroundColor Cyan }

function Get-Safe {
    param([scriptblock]$Block, $Default = $null)
    try { return (& $Block) } catch { return $Default }
}

function Get-FileInfo {
    param([string]$Path)
    $item = Get-Safe { Get-Item -LiteralPath $Path -Force -ErrorAction Stop } $null
    if ($null -eq $item) { return $null }
    $hash = ""
    if (-not $item.PSIsContainer) {
        $hash = Get-Safe { (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } ""
    }
    $version = ""
    if (-not $item.PSIsContainer) {
        $version = Get-Safe { $item.VersionInfo.FileVersion } ""
        if (-not $version) {
            try {
                $text = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
                $m = [regex]::Match($text, '\$script:AgentVersion\s*=\s*"([^"]+)"')
                if ($m.Success) { $version = $m.Groups[1].Value }
            } catch { }
        }
    }
    return [pscustomobject]@{
        path = $item.FullName
        exists = $true
        directory = $item.PSIsContainer
        bytes = $(if ($item.PSIsContainer) { $null } else { $item.Length })
        last_write_utc = $item.LastWriteTimeUtc.ToString("o")
        sha256 = $hash
        version = $version
    }
}

# CAKRA-71: sembunyikan nilai rahasia, juga di teks mentah config yang rusak.
function Hide-Secrets {
    param([string]$Text)
    if (-not $Text) { return $Text }
    $Text = $Text -replace '("(?i:[a-z0-9_]*(token|password|passwd|secret|api[_-]?key|private[_-]?key))"\s*:\s*")[^"]*(")', '$1***REDACTED***$3'
    # JWT / token panjang yang tertinggal di luar kunci yang dikenal
    $Text = $Text -replace 'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*', '***REDACTED***'
    return $Text
}

function Read-ConfigFile {
    param([string]$Path)
    $item = Get-Safe { Get-Item -LiteralPath $Path -Force -ErrorAction Stop } $null
    if ($null -eq $item) {
        return [pscustomobject]@{ path = $Path; exists = $false; error = "not found"; config = $null; raw_preview = "" }
    }
    try {
        $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
        $obj = $raw | ConvertFrom-Json -ErrorAction Stop
        $safe = $obj | ConvertTo-Json -Depth 30
        $safe = Hide-Secrets $safe
        return [pscustomobject]@{
            path = $Path
            exists = $true
            last_write_utc = $item.LastWriteTimeUtc.ToString("o")
            bytes = $item.Length
            config = ($safe | ConvertFrom-Json -ErrorAction SilentlyContinue)
            raw_preview = ""
        }
    } catch {
        $raw = Get-Safe { Get-Content -LiteralPath $Path -Raw -ErrorAction Stop } ""
        $raw = Hide-Secrets $raw
        if ($raw.Length -gt 4000) { $raw = $raw.Substring(0, 4000) + "...[truncated]" }
        return [pscustomobject]@{ path = $Path; exists = $true; error = $_.Exception.Message; config = $null; raw_preview = $raw }
    }
}

function Get-TaskState {
    param([string]$Name)
    $task = Get-Safe { Get-ScheduledTask -TaskName $Name -ErrorAction Stop } $null
    if ($null -eq $task) { return [pscustomobject]@{ name = $Name; exists = $false } }
    $info = Get-Safe { Get-ScheduledTaskInfo -TaskName $Name -ErrorAction Stop } $null
    $action = ""
    $principal = ""
    try { $action = ($task.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join " | " } catch { }
    try { $principal = "$($task.Principal.UserId) / $($task.Principal.LogonType) / $($task.Principal.RunLevel)" } catch { }
    $lastRun = $null
    $lastResult = $null
    $nextRun = $null
    $missed = $null
    if ($null -ne $info) {
        if ($null -ne $info.LastRunTime) { $lastRun = ([DateTime]$info.LastRunTime).ToString("o") }
        $lastResult = $info.LastTaskResult
        if ($null -ne $info.NextRunTime) { $nextRun = ([DateTime]$info.NextRunTime).ToString("o") }
        $missed = $info.NumberOfMissedRuns
    }
    return [pscustomobject]@{
        name = $Name
        exists = $true
        state = [string]$task.State
        principal = $principal
        action = $action
        last_run = $lastRun
        last_result = $lastResult
        next_run = $nextRun
        number_of_missed_runs = $missed
    }
}

function Get-Tail {
    param([string]$Path, [int]$Lines = 120)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    return Get-Safe { @(Get-Content -LiteralPath $Path -Tail $Lines -ErrorAction Stop) } @()
}

function Get-FileCount {
    param([string]$Path, [int]$Limit = 5000)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $count = 0
    try {
        foreach ($f in (Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction Stop)) {
            $count++
            if ($count -ge $Limit) { break }
        }
    } catch { }
    return $count
}

function Get-QueueInfo {
    param([string]$Path)
    $item = Get-Safe { Get-Item -LiteralPath $Path -Force -ErrorAction Stop } $null
    if ($null -eq $item) { return [pscustomobject]@{ path = $Path; exists = $false } }
    $lines = 0
    try { $lines = @(Get-Content -LiteralPath $Path -ErrorAction Stop).Count } catch { }
    return [pscustomobject]@{
        path = $Path
        exists = $true
        bytes = $item.Length
        lines = $lines
        last_write_utc = $item.LastWriteTimeUtc.ToString("o")
    }
}

function Get-SqliteVisibility {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $exe = (Get-Command python -ErrorAction SilentlyContinue).Source
    $pyArgs = @()
    if (-not $exe) {
        $exe = (Get-Command py -ErrorAction SilentlyContinue).Source
        if ($exe) { $pyArgs = @("-3") }
    }
    if (-not $exe) { return [pscustomobject]@{ error = "python not found" } }
    $code = @'
import sqlite3,sys,json,pathlib
p=sys.argv[1]
out={}
try:
    c=sqlite3.connect(pathlib.Path(p).absolute().as_uri()+'?mode=ro', uri=True)
    out['total']=c.execute('select count(*) from visibility_events').fetchone()[0]
    out['by_type']=[{'event_type':r[0],'n':r[1]} for r in c.execute('select event_type,count(*) as n from visibility_events group by event_type order by n desc')]
    out['window']=c.execute('select min(ts),max(ts) from visibility_events').fetchone()
    out['health']=[{'collector':r[0],'state':r[1],'events':r[2],'last_event':r[3],'last_error':r[4]} for r in c.execute('select collector,state,events,last_event,last_error from visibility_health order by collector')]
    c.close()
except Exception as e:
    out['error']=str(e)
print(json.dumps(out))
'@
    $raw = Get-Safe { & $exe @pyArgs -c $code $Path 2>$null } $null
    if (-not $raw) { return [pscustomobject]@{ error = "query failed" } }
    try { return ($raw | ConvertFrom-Json -ErrorAction Stop) } catch { return [pscustomobject]@{ error = $_.Exception.Message; raw = $raw } }
}

function Get-UserDirs {
    $root = Join-Path $env:SystemDrive "Users"
    if (-not (Test-Path -LiteralPath $root)) { return @() }
    return @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notin @("Public", "Default", "Default User", "All Users") })
}

function Get-CloudCandidates {
    $result = @()
    foreach ($p in (Get-UserDirs)) {
        foreach ($name in @("OneDrive", "OneDrive - Personal", "Dropbox", "Google Drive", "Google Drive\My Drive", "iCloudDrive")) {
            $candidate = Join-Path $p.FullName $name
            if (Test-Path -LiteralPath $candidate) {
                $result += [pscustomobject]@{
                    path = $candidate
                    profile = $p.Name
                    exists = $true
                    top_level_items = Get-Safe { @(Get-ChildItem -LiteralPath $candidate -Force -ErrorAction Stop).Count } $null
                }
            }
        }
        foreach ($od in @(Get-ChildItem -LiteralPath $p.FullName -Directory -Filter "OneDrive*" -Force -ErrorAction SilentlyContinue)) {
            if (($result | Where-Object { $_.path -ieq $od.FullName })) { continue }
            $result += [pscustomobject]@{
                path = $od.FullName
                profile = $p.Name
                exists = $true
                top_level_items = Get-Safe { @(Get-ChildItem -LiteralPath $od.FullName -Force -ErrorAction Stop).Count } $null
            }
        }
    }
    return $result
}

$isAdmin = $false
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }

$report = [ordered]@{}
$report.audit = [ordered]@{
    generated_utc = [DateTime]::UtcNow.ToString("o")
    computer = $env:COMPUTERNAME
    user = $env:USERNAME
    is_admin = $isAdmin
    powershell = $PSVersionTable.PSVersion.ToString()
    os = Get-Safe {
        $o = Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 10 -ErrorAction Stop
        [pscustomobject]@{
            Caption = [string]$o.Caption
            Version = [string]$o.Version
            BuildNumber = [string]$o.BuildNumber
            LastBootUpTime = [string]$o.LastBootUpTime
        }
    } $null
    system_drive = $env:SystemDrive
    program_data = $env:ProgramData
    user_profile = $env:USERPROFILE
    temp = $env:TEMP
}

$agentRoot = "C:\Program Files\CakraDlpAgent"
$programData = if ($env:ProgramData) { Join-Path $env:ProgramData "CakraDlp" } else { "C:\ProgramData\CakraDlp" }
$agentData = if ($env:ProgramData) { Join-Path $env:ProgramData "CakraDlpAgent" } else { "C:\ProgramData\CakraDlpAgent" }
$report.paths = [ordered]@{
    agent_root = $agentRoot
    program_data = $programData
    agent_data = $agentData
    agent_config = Join-Path $agentData "config.json"
    visibility_db = Join-Path $agentData "visibility.db"
    visibility_log = Join-Path $agentData "logs\visibility.log"
    user_visibility_db = Join-Path $env:LOCALAPPDATA "CakraDlp\system\visibility.db"
    user_visibility_log = Join-Path $env:LOCALAPPDATA "CakraDlp\system\logs\visibility.log"
    agent_script = Join-Path $agentRoot "CakraDlpAgent.ps1"
    install_script = Join-Path $agentRoot "install.ps1"
    machine_config = Join-Path $programData "config.json"
    user_config = Join-Path $programData "config.user.json"
    runtime = Join-Path $programData "runtime.json"
    setup_report = Join-Path $programData "setup-report.json"
    machine_log = Join-Path $programData "logs\agent.log"
    machine_queue = Join-Path $programData "state\queue.jsonl"
    machine_dedup = Join-Path $programData "state\dedup.json"
    python_base_config = "C:\Program Files\CakraDlpAgent\dlp_config.json"
    python_user_config = Join-Path $env:LOCALAPPDATA "CakraDlp\config-user.json"
}

$report.agent_files = @()
foreach ($p in @(
    $report.paths.agent_script,
    $report.paths.install_script,
    (Join-Path $agentRoot "remote_agent.py"),
    (Join-Path $agentRoot "remote_agent.exe"),
    (Join-Path $agentRoot "cakra_crypto.py"),
    (Join-Path $agentRoot "cakra_scoring.py"),
    (Join-Path $agentRoot "cakra_integrity.py"),
    (Join-Path $agentRoot "integrity.json"),
    (Join-Path $agentRoot "cakra-dlp-python-agent.zip"),
    $report.paths.python_base_config
)) {
    $info = Get-FileInfo -Path $p
    if ($null -ne $info) { $report.agent_files += $info }
}

$report.configs = @()
foreach ($p in @($report.paths.machine_config, $report.paths.agent_config, $report.paths.user_config, $report.paths.python_base_config, $report.paths.python_user_config)) {
    $report.configs += Read-ConfigFile -Path $p
}

$report.setup_report = Read-ConfigFile -Path $report.paths.setup_report

Write-Step "tasks"
$report.tasks = @()
foreach ($name in @("CakraDlpAgent", "CakraDlpAgentUser", "CakraDlpAgentRemote", "CakraDlpAgentSystem", "CakraDlpAgentClipboard", "CakraDlpAgentClipboardWatch", "CakraDlpWatermark", "CakraDlpVisibility")) {
    $report.tasks += Get-TaskState -Name $name
}

Write-Step "processes"
$report.processes = @()
try {
    $procs = Get-CimInstance Win32_Process -OperationTimeoutSec 10 -ErrorAction Stop |
        Where-Object { $_.CommandLine -and ($_.CommandLine -match 'CakraDlp|remote_agent|dlp_agent|visibility_agent') }
    foreach ($proc in $procs) {
        $report.processes += [pscustomobject]@{
            pid = $proc.ProcessId
            name = $proc.Name
            command_line = $proc.CommandLine
            creation_date = $(if ($proc.CreationDate) { $proc.CreationDate.ToString("o") } else { $null })
            user = $(if ($SkipHeavy) { $null } else { Get-Safe { ($proc | Invoke-CimMethod -MethodName GetOwner -ErrorAction Stop | ForEach-Object { "$($_.Domain)\$($_.User)" }) } $null })
        }
    }
} catch { }

Write-Step "logs and queues"
$report.logs = [ordered]@{
    machine = Get-Tail -Path $report.paths.machine_log -Lines 150
    users = @()
}
$userLogRoot = Join-Path $programData "logs\user"
if (Test-Path -LiteralPath $userLogRoot) {
    foreach ($d in @(Get-ChildItem -LiteralPath $userLogRoot -Directory -Force -ErrorAction SilentlyContinue)) {
        $report.logs.users += [pscustomobject]@{
            user = $d.Name
            path = Join-Path $d.FullName "agent.log"
            tail = Get-Tail -Path (Join-Path $d.FullName "agent.log") -Lines 150
        }
    }
}

$report.queues = [ordered]@{
    machine = Get-QueueInfo -Path $report.paths.machine_queue
    users = @()
}
$userStateRoot = Join-Path $programData "state\user"
if (Test-Path -LiteralPath $userStateRoot) {
    foreach ($d in @(Get-ChildItem -LiteralPath $userStateRoot -Directory -Force -ErrorAction SilentlyContinue)) {
        $report.queues.users += [pscustomobject]@{
            user = $d.Name
            queue = Get-QueueInfo -Path (Join-Path $d.FullName "queue.jsonl")
            dedup = Get-QueueInfo -Path (Join-Path $d.FullName "dedup.json")
        }
    }
}

Write-Step "visibility"
$report.visibility = [ordered]@{
    db = Get-FileInfo -Path $report.paths.visibility_db
    user_db = Get-FileInfo -Path $report.paths.user_visibility_db
    log = Get-Tail -Path $report.paths.visibility_log -Lines 120
    user_log = Get-Tail -Path $report.paths.user_visibility_log -Lines 120
    summary = Get-SqliteVisibility -Path $report.paths.visibility_db
    user_summary = Get-SqliteVisibility -Path $report.paths.user_visibility_db
}

$report.runtime = [ordered]@{}
foreach ($p in @($report.paths.runtime, $report.paths.machine_dedup)) {
    $info = Get-FileInfo -Path $p
    if ($null -ne $info) { $report.runtime[$p] = $info }
}

$watch = @()
foreach ($cfgEntry in $report.configs) {
    $cfg = $cfgEntry.config
    if ($null -eq $cfg) { continue }
    foreach ($w in @($cfg.watch_paths)) {
        if ($null -eq $w) { continue }
        $path = ""
        $dest = "network"
        if ($w -is [string]) { $path = $w }
        else { $path = [string]$w.path; if ($w.destination_type) { $dest = [string]$w.destination_type } }
        if (-not $path) { continue }
        $watch += [pscustomobject]@{
            source = $cfgEntry.path
            path = $path
            destination_type = $dest
            exists = Test-Path -LiteralPath $path
            top_level_items = $(if (Test-Path -LiteralPath $path) { Get-Safe { @(Get-ChildItem -LiteralPath $path -Force -ErrorAction Stop).Count } $null } else { $null })
            recursive_files_capped = $(if (-not $SkipHeavy -and (Test-Path -LiteralPath $path)) { Get-FileCount -Path $path -Limit 5000 } else { $null })
        }
    }
}
$report.watch_paths = $watch
Write-Step "cloud candidates"
$report.cloud_candidates = $(if ($SkipHeavy) { @() } else { @(Get-CloudCandidates) })

$report.env_cloud = [ordered]@{
    OneDrive = $env:OneDrive
    OneDriveCommercial = $env:OneDriveCommercial
    OneDriveConsumer = $env:OneDriveConsumer
}

$report.network = [ordered]@{
    mapped_drives = @()
    unc_paths = @()
}
try {
    $report.network.mapped_drives = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=4" -OperationTimeoutSec 10 -ErrorAction Stop |
        Select-Object DeviceID, ProviderName, VolumeName, Size, FreeSpace)
} catch { }
try {
    $netKey = "Registry::HKEY_CURRENT_USER\Network"
    if (Test-Path -LiteralPath $netKey) {
        foreach ($entry in @(Get-ChildItem -LiteralPath $netKey -ErrorAction SilentlyContinue)) {
            $remote = Get-Safe { (Get-ItemProperty -LiteralPath $entry.PSPath -Name RemotePath -ErrorAction Stop).RemotePath } ""
            if ($remote) { $report.network.unc_paths += [pscustomobject]@{ drive = $entry.PSChildName; remote_path = $remote } }
        }
    }
} catch { }

$report.drives = @()
try {
    $report.drives = @(Get-CimInstance Win32_LogicalDisk -OperationTimeoutSec 10 -ErrorAction Stop |
        Select-Object DeviceID, DriveType, VolumeName, FileSystem, Size, FreeSpace, ProviderName)
} catch { }

$report.disk_devices = @()
try {
    $report.disk_devices = @(Get-CimInstance Win32_DiskDrive -OperationTimeoutSec 10 -ErrorAction Stop |
        Select-Object Model, InterfaceType, MediaType, Size, SerialNumber)
} catch { }

$report.print = [ordered]@{}
$report.print.log = Get-Safe {
    Get-WinEvent -ListLog "Microsoft-Windows-PrintService/Operational" -ErrorAction Stop |
        Select-Object LogName, IsEnabled, RecordCount, MaximumSizeInBytes, LogMode
} $null
$report.print.last_307 = @()
$report.print.last_307 = Get-Safe {
    @(Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PrintService/Operational"; Id = 307 } -MaxEvents 5 -ErrorAction Stop |
        Select-Object TimeCreated, Id, RecordId, Message)
} @()
$report.print.spool_files = Get-Safe { @(Get-ChildItem -LiteralPath (Join-Path $env:WINDIR "System32\spool\PRINTERS") -File -Force -ErrorAction SilentlyContinue | Select-Object Name, Length, LastWriteTimeUtc) } @()

$report.clipboard_session = [ordered]@{
    explorer = @()
    quser = Get-Safe { @(quser 2>$null) } @()
}
$report.clipboard_session.explorer = @(Get-Process explorer -ErrorAction SilentlyContinue |
    Select-Object Id, SessionId, StartTime, Path)

$report.remote_agent = [ordered]@{
    processes = @($report.processes | Where-Object { $_.name -match 'python|remote' -and $_.command_line -match 'remote_agent' })
}

$report.notes = @(
    "Read-only collector. No config, task, service, or file other than this report was changed.",
    "If a section is empty, the cmdlet may need Administrator or the component may not be installed.",
    "Tokens in config are redacted; do not paste unredacted config into chat."
)

Write-Step "writing report"
if ($SkipHeavy) {
    $report = [ordered]@{
        audit = $report.audit
        paths = $report.paths
        tasks = $report.tasks
        processes = $report.processes
        visibility = $report.visibility
        runtime = $report.runtime
        notes = $report.notes
    }
}
$depth = if ($SkipHeavy) { 12 } else { 20 }
$json = $report | ConvertTo-Json -Depth $depth
if (-not $OutFile) {
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $OutFile = Join-Path $env:TEMP ("cakra-dlp-coverage-audit-{0}.json" -f $stamp)
}
$json | Set-Content -LiteralPath $OutFile -Encoding UTF8
Write-Host ("Wrote {0} ({1} bytes)" -f $OutFile, (Get-Item -LiteralPath $OutFile).Length)
Write-Host "Review before sharing; tokens are redacted but paths and hostnames remain."




