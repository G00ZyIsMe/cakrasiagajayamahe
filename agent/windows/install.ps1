#requires -Version 5.1
<#
Cakra Siaga Endpoint DLP - Windows installer.

Installs CakraDlpAgent.ps1 as a SYSTEM scheduled task that starts at boot and
is re-launched every 5 minutes if it is not running. A global mutex inside the
agent prevents duplicate instances.

Run in an elevated PowerShell:
  .\install.ps1 -Token "cakra_dlp_xxx"
  .\install.ps1 -Token "cakra_dlp_xxx" -RemoteToken "<remote token>" [-ProxyUrl http://proxy:8080]
  .\install.ps1 -Status
  .\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$PanelUrl = "https://157-20-159-35.sslip.io:8443",
    [string]$Token = "",
    [string]$Tenant = "default",
    [ValidateSet("detect", "prevent")]
    [string]$Mode = "detect",
    [string]$ConfigPath = (Join-Path $env:ProgramData "CakraDlp\config.json"),
    [string]$TlsPin = "",
    # Playbook key fingerprint from the panel (DLP > Playbook). Optional: without
    # it the agent trusts the key it sees on first contact.
    [string]$PlaybookKey = "",
    [string]$RemoteToken = "",
    [switch]$VerifyTls,
    # Remote Assist always verifies the panel certificate; -InsecureTls turns
    # that off (lab only, logged loudly by the agent).
    [switch]$InsecureTls,
    # Remote Assist proxy: "" = system proxy (IE/WinHTTP), "direct" = none,
    # or an explicit URL such as http://proxy.corp:8080.
    [string]$ProxyUrl = "",
    [switch]$Force,
    [switch]$SkipTask,
    [switch]$SkipRemoteAssist,
    [switch]$Uninstall,
    [switch]$Status
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$script:TaskName = "CakraDlpAgent"
$script:Root = Split-Path -Parent $ConfigPath
$script:AgentPath = Join-Path $PSScriptRoot "CakraDlpAgent.ps1"
$script:LogDir = Join-Path $script:Root "logs"
$script:StateDir = Join-Path $script:Root "state"

function Assert-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Run this script in an elevated PowerShell (Run as Administrator)."
    }
}

function Write-Step {
    param([string]$Message)
    Write-Host ("[*] " + $Message)
}

function Set-Acl {
    param([string]$Path, [switch]$File, [switch]$UsersRead, [switch]$UsersModify)
    $rights = "(OI)(CI)F"
    if ($File) { $rights = "F" }
    $icaclsArgs = @($Path, "/inheritance:r", "/grant:r",
        "*S-1-5-18:$rights", "*S-1-5-32-544:$rights")
    if ($UsersRead) {
        $ur = "(OI)(CI)R"
        if ($File) { $ur = "R" }
        $icaclsArgs += "*S-1-5-32-545:$ur"
    }
    if ($UsersModify) {
        $um = "(OI)(CI)M"
        if ($File) { $um = "M" }
        $icaclsArgs += "*S-1-5-32-545:$um"
    }
    try {
        & icacls.exe @icaclsArgs | Out-Null
    } catch {
        Write-Warning ("ACL hardening failed: " + $_.Exception.Message)
    }
}

function New-Config {
    $defaults = @{
        panel_url = $PanelUrl
        dlp_token = $Token
        tenant = $Tenant
        mode = $Mode
        verify_tls = [bool]$VerifyTls
        tls_pin_sha256 = $TlsPin
        poll_seconds = 60
        feature_playbooks = $true
        playbook_key_sha256 = $PlaybookKey
        remote_assist_enabled = $true
        remote_token = ""
        insecure_tls = [bool]$InsecureTls
        proxy_url = $ProxyUrl
        clipboard_enabled = $true
        removable_enabled = $true
        print_enabled = $true
        cloud_enabled = $true
        network_enabled = $true
        usb_write_block = $true
        clipboard_block = $true
        print_suspend = $false
        max_file_mb = 8
        queue_max_mb = 20
        dedup_hours = 6
        max_tree_files = 800
        tree_depth = 5
        clipboard_file_max = 50
        cloud_paths = @()
        network_paths = @()
        watch_paths = @()
        allow_paths = @(
            $env:WINDIR,
            $env:ProgramFiles,
            ${env:ProgramFiles(x86)},
            $script:Root
        )
        allow_sha256 = @()
        scan_extensions = @(
            ".txt", ".csv", ".log", ".md", ".json", ".xml", ".html", ".htm",
            ".ps1", ".bat", ".cmd", ".ini", ".cfg", ".conf", ".sql", ".yaml",
            ".yml", ".docx", ".xlsx", ".pptx", ".pdf", ".rtf"
        )
    }
    return $defaults
}

function Install-Agent {
    if (-not (Test-Path -LiteralPath $script:AgentPath)) {
        throw "Agent script not found: $script:AgentPath"
    }
    if (-not $Token) {
        $secure = Read-Host "DLP ingest token (created in Cakra UI: DLP > Token ingest)" -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try {
            $Token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
    if (-not $Token) {
        throw "Token is required. Create one in the Cakra UI with channel endpoint."
    }
    if (-not (Test-Path -LiteralPath $script:Root)) {
        New-Item -ItemType Directory -Path $script:Root -Force | Out-Null
    }
    $userConfigPath = Join-Path $script:Root "config.user.json"
    $userLogDir = Join-Path $script:LogDir "user"
    $userStateDir = Join-Path $script:StateDir "user"
    foreach ($dir in @($script:LogDir, $script:StateDir, $userLogDir, $userStateDir)) {
        if (-not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
    }
    if ((Test-Path -LiteralPath $ConfigPath) -and -not $Force) {
        throw "Config already exists: $ConfigPath. Re-run with -Force to overwrite."
    }
    if ($PlaybookKey -and $PlaybookKey -notmatch "^[0-9A-Fa-f]{64}$") {
        throw "PlaybookKey must be 64 hex characters (panel: DLP > Playbook)."
    }
    # A reinstall starts trust over: the panel or its signing key may be new.
    # Stop the old agent first, or it writes its own key back.
    Stop-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue
    foreach ($name in @("playbook_pin.json", "playbooks.json")) {
        $old = Join-Path $script:StateDir $name
        if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Force }
    }
    $config = New-Config
    $config | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ConfigPath -Encoding UTF8
    $userConfig = New-Config
    $userConfig.dlp_token = ""
    $userConfig.remote_token = $RemoteToken
    if (-not $RemoteToken) {
        $userConfig.remote_assist_enabled = $false
    }
    $userConfig | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $userConfigPath -Encoding UTF8
    Set-Acl -Path $script:Root
    Set-Acl -Path $ConfigPath -File
    Set-Acl -Path $userConfigPath -File -UsersRead
    Set-Acl -Path $userLogDir -UsersModify
    Set-Acl -Path $userStateDir -UsersModify
    Write-Step ("Config written: " + $ConfigPath)
    Write-Step ("User config written (no DLP token; remote token " +
        $(if ($RemoteToken) { "present" } else { "empty" }) + ").")


    if ($SkipTask) {
        Write-Step "Task registration skipped (-SkipTask)."
        return
    }

    $powershell = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
    if (-not (Test-Path -LiteralPath $powershell)) {
        $powershell = "powershell.exe"
    }
    $argPrefix = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "' +
        $script:AgentPath + '" -ConfigPath "'
    $machineAction = New-ScheduledTaskAction -Execute $powershell -Argument ($argPrefix + $ConfigPath + '" -Role machine')
    $userAction = New-ScheduledTaskAction -Execute $powershell -Argument ($argPrefix + $userConfigPath + '" -Role user')
    $triggerStartup = New-ScheduledTaskTrigger -AtStartup
    $triggerRepeat = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes 5) `
        -RepetitionDuration (New-TimeSpan -Days 3650)
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries -StartWhenAvailable `
        -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero)
    $machinePrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    try {
        Register-ScheduledTask -TaskName $script:TaskName -Action $machineAction `
            -Trigger @($triggerStartup, $triggerRepeat) -Settings $settings `
            -Principal $machinePrincipal -Force | Out-Null
    } catch {
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries -StartWhenAvailable `
            -MultipleInstances IgnoreNew
        Register-ScheduledTask -TaskName $script:TaskName -Action $machineAction `
            -Trigger @($triggerStartup, $triggerRepeat) -Settings $settings `
            -Principal $machinePrincipal -Force | Out-Null
    }
    Write-Step ("Machine task registered: " + $script:TaskName)

    $userTaskName = $script:TaskName + "User"
    $userTrigger = New-ScheduledTaskTrigger -AtLogOn
    try {
        $userPrincipal = New-ScheduledTaskPrincipal -GroupId "S-1-5-32-545" -RunLevel Limited
    } catch {
        Write-Warning ("Group principal failed; user task will only run for " +
            $env:USERNAME + ". Clipboard/share monitoring for other users will not work.")
        $userPrincipal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive
    }
    Register-ScheduledTask -TaskName $userTaskName -Action $userAction `
        -Trigger $userTrigger -Settings $settings -Principal $userPrincipal -Force | Out-Null
    Write-Step ("User-session task registered: " + $userTaskName)

    if (-not $SkipRemoteAssist -and -not $RemoteToken) {
        # W31: without a token the remote task could only fail/idle; do not
        # register it. Remove one left over from an earlier install, its
        # config now has remote_assist_enabled=false anyway.
        $remoteTaskName = $script:TaskName + "Remote"
        if (Get-ScheduledTask -TaskName $remoteTaskName -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName $remoteTaskName -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $remoteTaskName -Confirm:$false
            Stop-RemoteAssistProcesses
            Write-Step ("Old remote assist task removed: " + $remoteTaskName)
        }
        Write-Warning ("No -RemoteToken given: Remote Assist task NOT registered. " +
            "Re-run the installer with -RemoteToken <token> (create it in the panel: DLP > Remote Assist) to enable it.")
    } elseif (-not $SkipRemoteAssist) {
        $remotePath = Join-Path $PSScriptRoot "CakraDlpRemoteAssist.ps1"
        if (-not (Test-Path -LiteralPath $remotePath)) {
            Write-Warning "Remote assist script not found; skipping remote task."
        } else {
            $remoteTaskName = $script:TaskName + "Remote"
            $remoteAction = New-ScheduledTaskAction -Execute $powershell -Argument (
                '-NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File "' +
                $remotePath + '" -ConfigPath "' + $userConfigPath + '"')
            # AtLogOn starts the agent; the repeating trigger relaunches it if it died.
            # IgnoreNew (+ a mutex inside the script) prevents duplicate instances.
            $remoteTriggerLogon = New-ScheduledTaskTrigger -AtLogOn
            $remoteTriggerRepeat = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) `
                -RepetitionInterval (New-TimeSpan -Minutes 5) `
                -RepetitionDuration (New-TimeSpan -Days 3650)
            $remoteTrigger = @($remoteTriggerLogon, $remoteTriggerRepeat)
            $remoteSettings = $settings
            try {
                $remoteSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
                    -DontStopIfGoingOnBatteries -StartWhenAvailable `
                    -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) `
                    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
            } catch {
                Write-Warning ("Remote task restart settings unavailable: " + $_.Exception.Message)
            }
            # A copy started by an older install keeps running after the task is
            # replaced (older builds used a per-session Local\ mutex), and two
            # instances with the same token kick each other off the server.
            Stop-RemoteAssistProcesses
            # Run for whoever logs on (BUILTIN\Users, non-elevated), NOT for the
            # admin account running this installer: Remote Assist must capture
            # the desktop of the user actually sitting at the PC.
            $remoteRegistered = $false
            try {
                $remotePrincipal = New-ScheduledTaskPrincipal -GroupId "S-1-5-32-545" -RunLevel Limited
                Register-ScheduledTask -TaskName $remoteTaskName -Action $remoteAction `
                    -Trigger $remoteTrigger -Settings $remoteSettings -Principal $remotePrincipal -Force | Out-Null
                $remoteRegistered = $true
            } catch {
                Write-Warning ("Registering the remote task for BUILTIN\Users failed: " + $_.Exception.Message)
            }
            if (-not $remoteRegistered) {
                # Fallback 1: schtasks.exe with the Users group (run only when
                # a member is logged on, limited rights), then re-apply settings.
                try {
                    $taskCmd = '"' + $powershell + '" ' + $remoteAction.Arguments
                    & schtasks.exe /Create /F /TN $remoteTaskName /TR $taskCmd /SC ONLOGON /RU "BUILTIN\Users" /RL LIMITED 2>&1 | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw ("schtasks.exe exit code " + $LASTEXITCODE) }
                    Set-ScheduledTask -TaskName $remoteTaskName -Trigger $remoteTrigger -Settings $remoteSettings | Out-Null
                    $remoteRegistered = $true
                } catch {
                    Write-Warning ("schtasks.exe fallback for BUILTIN\Users failed: " + $_.Exception.Message)
                }
            }
            if (-not $remoteRegistered) {
                # Fallback 2 (old behaviour): bound to the installing account.
                $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name
                Write-Warning ("REMOTE ASSIST WILL ONLY RUN WHEN '" + $currentUser +
                    "' IS LOGGED ON. Other users of this PC will show offline in the panel. " +
                    "Fix the task principal manually (Run as: Users) or re-run the installer.")
                $remotePrincipal = New-ScheduledTaskPrincipal -UserId $currentUser `
                    -LogonType Interactive -RunLevel Limited
                Register-ScheduledTask -TaskName $remoteTaskName -Action $remoteAction `
                    -Trigger $remoteTrigger -Settings $remoteSettings -Principal $remotePrincipal -Force | Out-Null
            }
            Write-Step ("Remote assist user task registered: " + $remoteTaskName)
            Show-TaskPrincipal -Name $remoteTaskName
            if ($InsecureTls) {
                Write-Warning "-InsecureTls: Remote Assist will NOT verify the panel certificate. Lab use only."
            }
            if ($ProxyUrl) { Write-Step ("Remote assist proxy: " + $ProxyUrl) }
            try {
                Start-ScheduledTask -TaskName $remoteTaskName
                Start-Sleep -Seconds 2
                $remoteTask = Get-ScheduledTask -TaskName $remoteTaskName
                Write-Step ("Remote assist task state: " + $remoteTask.State)
                if ($remoteTask.State -ne "Running") {
                    $remoteInfo = Get-ScheduledTaskInfo -TaskName $remoteTaskName -ErrorAction SilentlyContinue
                    if ($remoteInfo) {
                        Write-Warning ("Remote task not running; last result: " + $remoteInfo.LastTaskResult)
                    }
                }
            } catch {
                Write-Warning ("Remote assist task did not start: " + $_.Exception.Message)
            }
        }
    }

    Start-ScheduledTask -TaskName $script:TaskName
    Start-Sleep -Seconds 3
    $task = Get-ScheduledTask -TaskName $script:TaskName
    Write-Step ("Machine task state: " + $task.State)
    Write-Host ""
    Write-Host "Note: the user-session task (clipboard) starts at the next interactive logon."
    Write-Host "Next:"
    Write-Host "  1. Open Cakra UI > DLP > Token ingest, create a token with channel endpoint."
    Write-Host "  2. Run a classifier check:"
    Write-Host ("     powershell -ExecutionPolicy Bypass -File `"" + $script:AgentPath + "`" -SelfTest")
    Write-Host "  3. Watch the log:"
    Write-Host ("     Get-Content `"" + (Join-Path $script:LogDir 'agent.log') + "`" -Tail 20 -Wait")
}

function Show-TaskPrincipal {
    param([string]$Name)
    try {
        $p = (Get-ScheduledTask -TaskName $Name -ErrorAction Stop).Principal
        $who = $p.UserId
        if ($p.GroupId) { $who = "group " + $p.GroupId }
        Write-Step ("Task {0} runs as: {1}  (GroupId={2} UserId={3} LogonType={4} RunLevel={5})" -f
            $Name, $who, $p.GroupId, $p.UserId, $p.LogonType, $p.RunLevel)
        if ($Name -like "*Remote" -and -not $p.GroupId) {
            Write-Warning ("Task {0} is bound to a single account ({1}), not BUILTIN\Users." -f $Name, $p.UserId)
        }
    } catch {
        Write-Warning ("Cannot read principal of task {0}: {1}" -f $Name, $_.Exception.Message)
    }
}

function Stop-RemoteAssistProcesses {
    try {
        $procs = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction Stop |
            Where-Object { $_.CommandLine -and $_.CommandLine.Contains("CakraDlpRemoteAssist.ps1") })
        foreach ($proc in $procs) {
            Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
        }
        if ($procs.Count -gt 0) {
            Write-Step ("Stopped {0} running remote assist process(es)." -f $procs.Count)
        }
    } catch {
        Write-Warning ("Could not stop running remote assist processes: " + $_.Exception.Message)
    }
}

function Uninstall-Agent {
    foreach ($name in @($script:TaskName, $script:TaskName + "User", $script:TaskName + "Remote")) {
        $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        if ($task) {
            Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $name -Confirm:$false
            Write-Step ("Scheduled task removed: " + $name)
        } else {
            Write-Step ("Scheduled task not found: " + $name)
        }
    }
    try {
        Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction Stop |
            Where-Object { $_.CommandLine -and ($_.CommandLine.Contains("CakraDlpAgent.ps1") -or $_.CommandLine.Contains("CakraDlpRemoteAssist.ps1")) } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        Write-Step "Agent processes stopped."
    } catch {
    }
    Write-Step "Config and logs were kept. Delete $script:Root manually if needed."
}

function Show-Status {
    foreach ($name in @($script:TaskName, $script:TaskName + "User", $script:TaskName + "Remote")) {
        $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        if ($task) {
            $info = Get-ScheduledTaskInfo -TaskName $name -ErrorAction SilentlyContinue
            Write-Host ("Task: {0}  State: {1}" -f $task.TaskName, $task.State)
            $tp = $task.Principal
            Write-Host ("  Runs as: GroupId={0} UserId={1} RunLevel={2}" -f $tp.GroupId, $tp.UserId, $tp.RunLevel)
            if ($info) {
                Write-Host ("Last run: {0}  Last result: {1}" -f $info.LastRunTime, $info.LastTaskResult)
            }
        } else {
            Write-Host ("Task: {0} not installed" -f $name)
        }
    }
    Write-Host ("Config: {0}  exists={1}" -f $ConfigPath, (Test-Path -LiteralPath $ConfigPath))
    $userConfig = Join-Path $script:Root "config.user.json"
    Write-Host ("User config: {0}  exists={1}" -f $userConfig, (Test-Path -LiteralPath $userConfig))
    $queue = Join-Path $script:StateDir "queue.jsonl"
    if (Test-Path -LiteralPath $queue) {
        Write-Host ("Queue: {0} lines" -f (Get-Content -LiteralPath $queue | Measure-Object).Count)
    } else {
        Write-Host "Queue: empty"
    }
    $userRoot = Join-Path $script:StateDir "user"
    if (Test-Path -LiteralPath $userRoot) {
        $userQueues = @(Get-ChildItem -LiteralPath $userRoot -Directory -ErrorAction SilentlyContinue |
            ForEach-Object { Join-Path $_.FullName "queue.jsonl" } |
            Where-Object { Test-Path -LiteralPath $_ })
        Write-Host ("User queues: {0}" -f $userQueues.Count)
    } else {
        Write-Host "User queues: none"
    }
    $log = Join-Path $script:LogDir "agent.log"
    if (Test-Path -LiteralPath $log) {
        Write-Host "Last log:"
        Get-Content -LiteralPath $log -Tail 8 | ForEach-Object { Write-Host ("  " + $_) }
    }
}

try {
    Assert-Admin
    if ($Uninstall) {
        Uninstall-Agent
        exit 0
    }
    if ($Status) {
        Show-Status
        exit 0
    }
    Install-Agent
    exit 0
} catch {
    Write-Host ("ERROR: " + $_.Exception.Message) -ForegroundColor Red
    exit 1
}
