#requires -Version 5.1
<#
Cakra Siaga Endpoint DLP - new Windows endpoint bootstrap.

Run from an elevated PowerShell, from the extracted agent bundle:

  .\Setup-NewEndpoint.ps1 `
    -PanelUrl "https://157-20-159-35.sslip.io:8443" `
    -VerifyTls

The script prompts for the DLP ingest token and the remote-assist token when
they are not supplied. The DLP token belongs to THIS PC only (CAKRA-53): make
one token per PC in Pengaturan > Koneksi > Token kirim data, with the PC name
($env:COMPUTERNAME) or empty (then the first PC that uses it owns it). A token
already used by another PC is refused by the panel (403). It installs the machine, user, and remote-assist tasks,
runs the agent self-test, adds a local smoke-test path, and verifies that a
sensitive test file reaches the panel queue.

This is intentionally a fresh-endpoint installer. If config.json already
exists, pass -Force to reset it. Custom watch paths are not preserved by
-Force.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PanelUrl,

    [string]$Token = "",
    [string]$RemoteToken = "",
    [string]$Tenant = "default",

    [ValidateSet("detect", "prevent")]
    [string]$Mode = "detect",

    [string]$TlsPin = "",
    [switch]$VerifyTls,

    [string]$InstallDir = "C:\Program Files\CakraDlpAgent",
    [string]$TestPath = "C:\DLPTest",

    [switch]$SkipRemoteAssist,
    [switch]$SkipSmokeTest,
    [switch]$Force
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$script:AgentVersion = "1.0.9"
$script:TaskMachine = "CakraDlpAgent"
$script:TaskUser = "CakraDlpAgentUser"
$script:TaskRemote = "CakraDlpAgentRemote"
$script:ConfigRoot = Join-Path $env:ProgramData "CakraDlp"
$script:ConfigPath = Join-Path $script:ConfigRoot "config.json"
$script:UserConfigPath = Join-Path $script:ConfigRoot "config.user.json"
$script:LogPath = Join-Path $script:ConfigRoot "logs\agent.log"
$script:ReportPath = Join-Path $script:ConfigRoot "setup-report.json"

function Write-Step {
    param([string]$Message)
    Write-Host ("[*] " + $Message)
}

function Write-Ok {
    param([string]$Message)
    Write-Host ("[+] " + $Message) -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host ("[!] " + $Message) -ForegroundColor Yellow
}

function Assert-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Run this in an elevated PowerShell (Run as Administrator)."
    }
}

function Read-SecretText {
    param([string]$Prompt)
    $secure = Read-Host $Prompt -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try {
        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

function Normalize-Path {
    param([string]$Path)
    if (-not $Path) { return "" }
    return [IO.Path]::GetFullPath($Path).TrimEnd("\")
}

function Test-PanelHealth {
    param(
        [string]$BaseUrl,
        [string]$PinHex,
        [bool]$Verify
    )

    $base = $BaseUrl.TrimEnd("/") + "/api/health"
    $oldProxy = [Net.WebRequest]::DefaultWebProxy
    $oldCallback = [Net.ServicePointManager]::ServerCertificateValidationCallback
    $response = $null
    try {
        [Net.WebRequest]::DefaultWebProxy = $null
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

        if ($PinHex) {
            $script:ExpectedPin = $PinHex.ToUpperInvariant()
            [Net.ServicePointManager]::ServerCertificateValidationCallback = {
                param($sender, $cert, $chain, $errors)
                if ($null -eq $cert) { return $false }
                $sha = [Security.Cryptography.SHA256]::Create()
                try {
                    $hex = ([BitConverter]::ToString($sha.ComputeHash($cert.GetRawCertData())) -replace "-", "").ToUpperInvariant()
                    return ($hex -eq $script:ExpectedPin)
                } finally {
                    $sha.Dispose()
                }
            }
        } elseif ($Verify) {
            [Net.ServicePointManager]::ServerCertificateValidationCallback = $null
        } else {
            throw "TLS mode is required: use -VerifyTls or -TlsPin."
        }

        $req = [Net.HttpWebRequest]::Create($base)
        $req.Method = "GET"
        $req.Proxy = $null
        $req.Timeout = 10000
        $req.ReadWriteTimeout = 10000
        $req.UserAgent = "CakraDlpBootstrap/$script:AgentVersion"
        $response = $req.GetResponse()
        $code = [int]$response.StatusCode
        $reader = New-Object IO.StreamReader($response.GetResponseStream())
        $body = $reader.ReadToEnd()
        $reader.Close()
        if ($code -ne 200) {
            throw "Panel health returned HTTP $code."
        }
        if ($body -notmatch '"status"\s*:\s*"ok"') {
            throw "Panel health response did not contain status=ok."
        }
    } finally {
        if ($null -ne $response) {
            try { $response.Close() } catch { }
        }
        [Net.WebRequest]::DefaultWebProxy = $oldProxy
        [Net.ServicePointManager]::ServerCertificateValidationCallback = $oldCallback
    }
}

function Copy-AgentFiles {
    param(
        [string]$Source,
        [string]$Target
    )

    $required = @(
        "CakraDlpAgent.ps1",
        "CakraDlpRemoteAssist.ps1",
        "install.ps1",
        "config.example.json",
        "README.md"
    )
    foreach ($name in $required) {
        $src = Join-Path $Source $name
        if (-not (Test-Path -LiteralPath $src)) {
            throw "Bundle file missing: $src"
        }
    }

    if (-not (Test-Path -LiteralPath $Target)) {
        New-Item -ItemType Directory -Path $Target -Force | Out-Null
    }

    $sourceFull = Normalize-Path $Source
    $targetFull = Normalize-Path $Target
    if ($sourceFull -ne $targetFull) {
        Write-Step "Copying agent files to $Target"
        foreach ($name in $required) {
            Copy-Item -LiteralPath (Join-Path $Source $name) -Destination (Join-Path $Target $name) -Force
        }
        $self = Join-Path $Source "Setup-NewEndpoint.ps1"
        if (Test-Path -LiteralPath $self) {
            Copy-Item -LiteralPath $self -Destination (Join-Path $Target "Setup-NewEndpoint.ps1") -Force
        }
    }

    # The user-session task runs as Users. Program Files is readable by default;
    # this also covers a custom InstallDir.
    try {
        & icacls.exe $Target /grant "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
    } catch {
        Write-Warn "Could not grant Users read/execute on $Target."
    }
}

function Stop-AgentTasks {
    foreach ($name in @($script:TaskMachine, $script:TaskUser, $script:TaskRemote)) {
        $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        if ($null -ne $task) {
            Write-Step "Stopping task $name"
            Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        }
    }
    Start-Sleep -Seconds 1
    # Bunuh proses agent yang masih hidup, termasuk yang berjalan dari path
    # legacy (mis. C:\cakra-dlp-windows) supaya tidak memegang WS/config lama.
    try {
        Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction Stop |
            Where-Object { $_.CommandLine -and
                ($_.CommandLine.Contains("CakraDlpAgent.ps1") -or
                 $_.CommandLine.Contains("CakraDlpRemoteAssist.ps1")) } |
            ForEach-Object {
                Write-Step ("Stopping agent process PID " + $_.ProcessId)
                Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
            }
    } catch {
        Write-Warn ("Process sweep skipped: " + $_.Exception.Message)
    }
}

function Find-LegacyInstall {
    # Deteksi install lama di luar InstallDir supaya operator tahu apa yang
    # akan digantikan (dan task lama tidak menunjuk path mati).
    $candidates = @("C:\cakra-dlp-windows", "C:\CakraDlpAgent", "C:\DLP\CakraDlpAgent")
    $found = @()
    foreach ($p in $candidates) {
        if (($p -ne $InstallDir) -and (Test-Path -LiteralPath (Join-Path $p "CakraDlpAgent.ps1"))) {
            $found += $p
        }
    }
    # Koma mencegah PowerShell meng-unwrap array 1-elemen jadi string
    # (StrictMode akan error saat .Count dipanggil pada string).
    return ,$found
}

function Get-TaskState {
    param([string]$Name)
    $task = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    if ($null -eq $task) { return "Missing" }
    return [string]$task.State
}

function Start-And-WaitTask {
    param(
        [string]$Name,
        [int]$Seconds = 5
    )
    $state = Get-TaskState $Name
    if ($state -eq "Missing" -or $state -eq "Running") { return $state }
    try {
        Start-ScheduledTask -TaskName $Name -ErrorAction Stop
        Start-Sleep -Seconds $Seconds
        return (Get-TaskState $Name)
    } catch {
        return $state
    }
}

function Invoke-AgentSelfTest {
    param([string]$AgentPath)
    $ps = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
    $output = & $ps -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $AgentPath -SelfTest 2>&1
    $code = $LASTEXITCODE
    $text = ($output | Out-String)
    Write-Host $text
    if ($code -ne 0 -or $text -match "\bFAIL\b") {
        throw "Agent self-test failed (exit $code)."
    }
    if ($text -notmatch "0 failed") {
        throw "Agent self-test output did not confirm 0 failed."
    }
    return $text
}

function Add-WatchPath {
    param(
        [string]$ConfigPath,
        [string]$Path
    )
    $testFull = Normalize-Path $Path
    $cfg = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json

    $watch = @()
    foreach ($entry in @($cfg.watch_paths)) {
        if ($null -eq $entry) { continue }
        $entryPath = ""
        if ($entry -is [string]) {
            $entryPath = [string]$entry
        } else {
            $entryPath = [string]$entry.path
        }
        if ($entryPath) {
            $watch += $entry
            if ((Normalize-Path $entryPath) -ieq $testFull) {
                return $false
            }
        }
    }

    foreach ($allowed in @($cfg.allow_paths)) {
        if (-not $allowed) { continue }
        $allowedFull = Normalize-Path ([string]$allowed)
        if ($testFull.StartsWith($allowedFull + "\", [StringComparison]::OrdinalIgnoreCase)) {
            throw "TestPath $testFull is inside allow_paths ($allowedFull). Choose a monitored path."
        }
    }

    $watch += [pscustomobject]@{
        path = $Path
        destination_type = "local"
    }
    $cfg.watch_paths = @($watch)
    $cfg | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $ConfigPath -Encoding UTF8
    return $true
}

function Add-AllowPath {
    param(
        [string]$ConfigPath,
        [string]$Path
    )
    $targetFull = Normalize-Path $Path
    $cfg = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
    foreach ($allowed in @($cfg.allow_paths)) {
        if (-not $allowed) { continue }
        $allowedFull = Normalize-Path ([string]$allowed)
        if ($targetFull -ieq $allowedFull -or $targetFull.StartsWith($allowedFull + "\", [StringComparison]::OrdinalIgnoreCase)) {
            return $false
        }
    }
    $allow = @()
    foreach ($entry in @($cfg.allow_paths)) {
        if ($entry) { $allow += [string]$entry }
    }
    $allow += $Path
    $cfg.allow_paths = @($allow)
    $cfg | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $ConfigPath -Encoding UTF8
    return $true
}

function Restart-MachineAgent {
    Stop-ScheduledTask -TaskName $script:TaskMachine -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    Start-ScheduledTask -TaskName $script:TaskMachine
    Start-Sleep -Seconds 3
}

function Invoke-SmokeTest {
    param(
        [string]$ConfigPath,
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }

    $added = Add-WatchPath -ConfigPath $ConfigPath -Path $Path
    if ($added) {
        Write-Step "Added smoke-test path to watch_paths: $Path"
    } else {
        Write-Step "Smoke-test path already present: $Path"
    }

    Restart-MachineAgent
    if (-not (Test-Path -LiteralPath $script:LogPath)) {
        throw "Agent log not found: $script:LogPath"
    }

    $beforeLines = @(Get-Content -LiteralPath $script:LogPath -ErrorAction SilentlyContinue).Count
    $stamp = Get-Date -Format "yyyyMMddHHmmss"
    $testFile = Join-Path $Path ("cakra-dlp-smoke-{0}.txt" -f $stamp)
    @"
RAHASIA
NIK 3201010101900001
NAMA BUDI SANTOSO
NO REK 1234567890
"@ | Set-Content -LiteralPath $testFile -Encoding UTF8

    Write-Step "Smoke file: $testFile"
    Write-Step "Waiting up to 120s for DLP hit and queue flush"

    $hit = $false
    $flushed = $false
    $ingestError = ""
    $deadline = (Get-Date).AddSeconds(120)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 5
        $all = @(Get-Content -LiteralPath $script:LogPath -ErrorAction SilentlyContinue)
        if ($all.Count -le $beforeLines) { continue }
        $newLines = @($all | Select-Object -Skip $beforeLines)
        $text = ($newLines -join "`n")
        if ($text -match "DLP hit") { $hit = $true }
        if ($text -match "Queue flush .*sent=[1-9]") { $flushed = $true }
        if ($text -match "Ingest failed") { $ingestError = $text }
        if ($hit -and $flushed) { break }
    }

    if (-not $hit) {
        throw "Smoke test failed: no DLP hit in agent log for $testFile."
    }
    if (-not $flushed) {
        if ($ingestError) {
            throw "Smoke test hit but ingest failed. See $script:LogPath."
        }
        throw "Smoke test hit but no successful queue flush within 120s."
    }

    Write-Ok "Smoke test passed: DLP hit and queue flushed."
    return $testFile
}

$report = [ordered]@{
    timestamp = (Get-Date).ToString("o")
    host = $env:COMPUTERNAME
    user = $env:USERNAME
    panel_url = ""
    mode = $Mode
    install_dir = $InstallDir
    agent_version = $script:AgentVersion
    tasks = @{}
    self_test = "not run"
    smoke_test = "not run"
    smoke_file = ""
}
$stage = "preflight"

try {
    Assert-Admin
    if ($PSVersionTable.PSVersion.Major -lt 5) {
        throw "PowerShell 5.1 or newer is required."
    }

    if ($TlsPin -and $VerifyTls) {
        throw "Choose one TLS mode: -TlsPin or -VerifyTls."
    }
    if (-not $TlsPin -and -not $VerifyTls) {
        throw "Choose a TLS mode: -TlsPin or -VerifyTls."
    }
    if ($TlsPin) {
        $pinHex = ($TlsPin -replace "[^0-9A-Fa-f]", "").ToUpperInvariant()
        if ($pinHex.Length -ne 64) {
            throw "TlsPin must contain a SHA-256 certificate fingerprint (64 hex characters)."
        }
    }

    if (-not $Token) {
        $Token = Read-SecretText ("DLP token for this PC ({0}) - one token per PC" -f $env:COMPUTERNAME)
    }
    if (-not $Token) {
        throw "DLP ingest token is required."
    }
    if (-not $SkipRemoteAssist -and -not $RemoteToken) {
        $RemoteToken = Read-SecretText "Remote assist token"
    }
    if (-not $SkipRemoteAssist -and -not $RemoteToken) {
        throw "Remote assist token is required unless -SkipRemoteAssist is used."
    }

    $panel = $PanelUrl.TrimEnd("/")
    $report.panel_url = $panel

    Write-Step "Checking panel health: $panel/api/health"
    if ($TlsPin) {
        Test-PanelHealth -BaseUrl $panel -PinHex $pinHex -Verify $false
    } else {
        Test-PanelHealth -BaseUrl $panel -PinHex "" -Verify $true
    }
    Write-Ok "Panel health OK."

    if ((Test-Path -LiteralPath $script:ConfigPath) -and -not $Force) {
        throw "Config already exists: $script:ConfigPath. Re-run with -Force to reset it."
    }
    if ($Force) {
        Write-Warn "-Force will reset config.json and config.user.json."
    }

    $source = $PSScriptRoot

    $legacy = Find-LegacyInstall
    if ($legacy.Count -gt 0) {
        Write-Warn ("Legacy install terdeteksi: " + ($legacy -join ", "))
        Write-Warn "Task akan di-register ulang ke InstallDir baru; folder legacy bisa dihapus setelah task remote Running."
    }

    Copy-AgentFiles -Source $source -Target $InstallDir

    $installer = Join-Path $InstallDir "install.ps1"
    $agent = Join-Path $InstallDir "CakraDlpAgent.ps1"
    if (-not (Test-Path -LiteralPath $installer)) {
        throw "Installer not found after copy: $installer"
    }
    if (-not (Test-Path -LiteralPath $agent)) {
        throw "Agent not found after copy: $agent"
    }

    Stop-AgentTasks

    $installArgs = @{
        PanelUrl = $panel
        Token = $Token
        Tenant = $Tenant
        Mode = $Mode
        Force = $true
    }
    if ($TlsPin) {
        $installArgs.TlsPin = $pinHex
    } else {
        $installArgs.VerifyTls = $true
    }
    if ($SkipRemoteAssist) {
        $installArgs.SkipRemoteAssist = $true
    } else {
        $installArgs.RemoteToken = $RemoteToken
    }

    Write-Step "Running install.ps1 (full task set)"
    & $installer @installArgs
    if ($LASTEXITCODE -ne 0) {
        throw "install.ps1 exited with code $LASTEXITCODE."
    }

    Start-Sleep -Seconds 3
    $report.tasks[$script:TaskMachine] = Get-TaskState $script:TaskMachine
    $report.tasks[$script:TaskUser] = Get-TaskState $script:TaskUser
    if (-not $SkipRemoteAssist) {
        $report.tasks[$script:TaskRemote] = Get-TaskState $script:TaskRemote
    }

    if ($report.tasks[$script:TaskMachine] -ne "Running") {
        Write-Step "Starting machine task"
        $report.tasks[$script:TaskMachine] = Start-And-WaitTask -Name $script:TaskMachine -Seconds 5
    }
    if ($report.tasks[$script:TaskMachine] -ne "Running") {
        throw "Machine task is not Running."
    }

    if ($report.tasks[$script:TaskUser] -eq "Ready") {
        $started = Start-And-WaitTask -Name $script:TaskUser -Seconds 3
        $report.tasks[$script:TaskUser] = $started
    }
    if ($report.tasks[$script:TaskUser] -eq "Missing") {
        throw "User task is missing."
    }
    if ($report.tasks[$script:TaskUser] -ne "Running") {
        Write-Warn "User task is $($report.tasks[$script:TaskUser]); clipboard starts at the next interactive logon."
    }

    if (-not $SkipRemoteAssist) {
        $remoteState = $report.tasks[$script:TaskRemote]
        if ($remoteState -eq "Ready") {
            $report.tasks[$script:TaskRemote] = Start-And-WaitTask -Name $script:TaskRemote -Seconds 3
        }
        if ($report.tasks[$script:TaskRemote] -eq "Missing") {
            throw "Remote assist task is missing."
        }
        if ($report.tasks[$script:TaskRemote] -ne "Running") {
            Write-Warn "Remote assist task is $($report.tasks[$script:TaskRemote]); it starts at the next logon."
        }
    }

    if (-not (Test-Path -LiteralPath $script:ConfigPath)) {
        throw "Config not found after install: $script:ConfigPath"
    }
    $cfg = Get-Content -LiteralPath $script:ConfigPath -Raw | ConvertFrom-Json
    if (-not $cfg.dlp_token) {
        throw "config.json does not contain a DLP token."
    }
    if (-not $SkipRemoteAssist) {
        $ucfg = Get-Content -LiteralPath $script:UserConfigPath -Raw | ConvertFrom-Json
        if (-not $ucfg.remote_token) {
            throw "config.user.json does not contain a remote assist token."
        }
    }

    # Keep the agent install directory out of its own scan set when it is not
    # already covered by the default Program Files exclusion.
    $null = Add-AllowPath -ConfigPath $script:ConfigPath -Path $InstallDir

    Write-Step "Running agent self-test"
    $stage = "self-test"
    $null = Invoke-AgentSelfTest -AgentPath $agent
    $report.self_test = "pass"
    Write-Ok "Agent self-test passed."

    if (-not $SkipSmokeTest) {
        $stage = "smoke-test"
        $testFile = Invoke-SmokeTest -ConfigPath $script:ConfigPath -Path $TestPath
        $report.smoke_test = "pass"
        $report.smoke_file = $testFile
    } else {
        $report.smoke_test = "skipped"
    }

    $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $script:ReportPath -Encoding UTF8

    Write-Host ""
    Write-Ok "SETUP PASS"
    Write-Host ("Report: {0}" -f $script:ReportPath)
    Write-Host ("Panel:  {0}/dlp" -f $panel)
    exit 0
} catch {
    if ($stage -eq "self-test") { $report.self_test = "fail" }
    if ($stage -eq "smoke-test") { $report.smoke_test = "fail" }
    try {
        $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $script:ReportPath -Encoding UTF8
    } catch {
    }
    Write-Host ""
    Write-Host ("SETUP FAIL: " + $_.Exception.Message) -ForegroundColor Red
    Write-Host ("Report: {0}" -f $script:ReportPath)
    exit 1
}
