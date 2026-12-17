#requires -Version 5.1
<#
Setup-CakraDlp.ps1

One-run setup of the Cakra DLP Python agent on a Windows PC (based on Rangga's
Setup-CakraDlpPc2.ps1, made generic in 2.7.0: no built-in panel, pin or token).

Flow:
  1. verify the zip SHA-256 (sidecar .sha256 or -ExpectedSha)
  2. extract the zip to a fresh folder (-ExtractDir)
  3. resolve a real Python (not the WindowsApps alias)
  4. pip install -r requirements.txt
  5. run Install-PythonAgent.ps1 from the extracted folder
  6. optional: set daemon_vectors in config-user.json
  7. start the scheduled tasks, run --doctor and --verify-integrity
  8. optional on-PC checks (Test-DlpPrecision.ps1; visibility/document tests
     only with -RunVisibilityTests, since visibility is off by default)

Required:
  - run from an elevated PowerShell
  - -PanelUrl, and -DlpToken or env CAKRA_DLP_TOKEN (one token per PC, from the panel)
  - the zip from the panel (/static/downloads/cakra-dlp-python-<version>.zip)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Zip,
    [Parameter(Mandatory=$true)][string]$PanelUrl,
    [string]$ExpectedSha = '',
    [string]$DlpToken = '',
    [string]$RemoteToken = '',
    [string]$TlsPin = '',
    [string]$PolicyKeyPin = '',
    [string]$TargetDir = '',
    [string]$ExtractDir = '',
    [string]$PythonExe = '',
    [string[]]$WatchPaths = @(),
    [string[]]$DaemonVectors = @(),
    [int]$Interval = 60,
    [int]$ConfigRefresh = 300,
    [int]$RemoteQuality = 60,
    [switch]$EnablePrevent,
    [switch]$AllowPerUser,
    [switch]$SkipPanelCheck,
    [switch]$SkipTests,
    [switch]$RunVisibilityTests
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Write-Step([string]$m) { Write-Host "[*] $m" -ForegroundColor Cyan }
function Write-Ok([string]$m)   { Write-Host "[+] $m" -ForegroundColor Green }
function Write-Warn([string]$m) { Write-Host "[!] $m" -ForegroundColor Yellow }
function Write-Fail([string]$m) { Write-Host "[x] $m" -ForegroundColor Red }

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Jalankan script ini dari PowerShell Administrator.'
    }
}

function Resolve-RealPython([string]$Hint) {
    $candidates = @()
    if ($Hint) { $candidates += $Hint }
    foreach ($cmd in @('py','python','python3')) {
        $c = Get-Command $cmd -ErrorAction SilentlyContinue
        if (-not $c) { continue }
        try {
            if ($cmd -eq 'py') {
                $real = (& py -3 -c "import sys;print(sys.executable)" 2>$null)
            } else {
                $real = (& $c.Source -c "import sys;print(sys.executable)" 2>$null)
            }
            if ($real) { $candidates += ($real | Select-Object -First 1).Trim() }
        } catch { }
    }
    foreach ($candidate in ($candidates | Where-Object { $_ } | Select-Object -Unique)) {
        if (Test-Path -LiteralPath $candidate) {
            $exe = (Resolve-Path -LiteralPath $candidate).Path
            if ($exe -match '\\WindowsApps\\') { continue }
            return $exe
        }
    }
    return $null
}

function Invoke-Native {
    param(
        [Parameter(Mandatory=$true)][string]$FilePath,
        [Parameter(Mandatory=$true)][string[]]$Arguments,
        [Parameter(Mandatory=$true)][string]$Name,
        [switch]$FailOnFailWord
    )
    Write-Step $Name
    if ($FilePath -match '\.ps1$') {
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $out = & $ps -NoProfile -ExecutionPolicy Bypass -File $FilePath @Arguments 2>&1
    } else {
        $out = & $FilePath @Arguments 2>&1
    }
    $code = $LASTEXITCODE
    if ($out) { $out | ForEach-Object { Write-Host $_ } }
    if ($code -ne 0) { throw "$Name gagal (exit $code)" }
    if ($FailOnFailWord -and ($out | Select-String -Pattern '\bFAIL\b' -Quiet)) {
        throw "$Name mengandung FAIL"
    }
    return $out
}

try {
    Assert-Admin

    if (-not $DlpToken) { $DlpToken = [string]$env:CAKRA_DLP_TOKEN }
    if (-not $RemoteToken) { $RemoteToken = [string]$env:CAKRA_REMOTE_TOKEN }
    if (-not $DlpToken) { throw 'Isi -DlpToken atau set env CAKRA_DLP_TOKEN.' }

    Write-Step 'Cek zip + SHA-256'
    if (-not (Test-Path -LiteralPath $Zip)) { throw "Zip tidak ditemukan: $Zip" }
    if (-not $ExpectedSha) {
        $sidecar = "$Zip.sha256"
        if (Test-Path -LiteralPath $sidecar) {
            $ExpectedSha = ((Get-Content -LiteralPath $sidecar -Raw).Trim() -split '\s+')[0]
        }
    }
    $actualSha = (Get-FileHash -LiteralPath $Zip -Algorithm SHA256).Hash.ToLower()
    if (-not $ExpectedSha) {
        throw "Tidak ada .sha256 di samping zip dan -ExpectedSha kosong (sha256 zip: $actualSha)"
    }
    if ($actualSha -ne $ExpectedSha.ToLower()) {
        throw "SHA256 zip tidak cocok.`nexpected: $ExpectedSha`nactual  : $actualSha"
    }
    Write-Ok "SHA256 OK: $actualSha"

    if (-not $ExtractDir) {
        $ExtractDir = Join-Path $env:TEMP ('cakra-dlp-python-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    }
    if (Test-Path -LiteralPath $ExtractDir) { throw "ExtractDir sudah ada: $ExtractDir" }
    Write-Step "Extract ke $ExtractDir"
    Expand-Archive -LiteralPath $Zip -DestinationPath $ExtractDir
    $installer = Join-Path $ExtractDir 'Install-PythonAgent.ps1'
    if (-not (Test-Path -LiteralPath $installer)) { throw "Installer tidak ditemukan: $installer" }

    $Py = Resolve-RealPython $PythonExe
    if (-not $Py) {
        throw 'Python 3.10+ x64 dari python.org tidak ditemukan. Jangan pakai WindowsApps alias.'
    }
    Write-Ok "Python: $Py"
    & $Py -c "import sys, ssl, sqlite3, tkinter; print(sys.version)"

    Invoke-Native -FilePath $Py -Name 'Install dependency Python' -Arguments @(
        '-m','pip','install','-r',(Join-Path $ExtractDir 'requirements.txt')
    ) | Out-Null

    $installArgs = @(
        '-PanelUrl', $PanelUrl,
        '-PythonExe', $Py,
        '-UseTask',
        '-Interval', [string]$Interval,
        '-ConfigRefresh', [string]$ConfigRefresh,
        '-RemoteQuality', [string]$RemoteQuality
    )
    if ($TargetDir) { $installArgs += @('-TargetDir', $TargetDir) }
    if ($TlsPin) { $installArgs += @('-TlsPin', $TlsPin) }
    if ($PolicyKeyPin) { $installArgs += @('-PolicyKeyPin', $PolicyKeyPin) }
    # CAKRA-71: token diwariskan lewat env proses ini, tidak ditaruh di command line
    # powershell.exe anak (terlihat di audit proses 4688 dan log EDR).
    $env:CAKRA_DLP_TOKEN = $DlpToken
    if ($RemoteToken) { $env:CAKRA_REMOTE_TOKEN = $RemoteToken } else { Remove-Item Env:CAKRA_REMOTE_TOKEN -ErrorAction SilentlyContinue }
    if ($EnablePrevent) { $installArgs += '-EnablePrevent' }
    if ($AllowPerUser) { $installArgs += '-AllowPerUser' }       # CAKRA-75
    if ($SkipPanelCheck) { $installArgs += '-SkipPanelCheck' }
    if ($WatchPaths.Count -gt 0) { $installArgs += '-WatchPaths'; $installArgs += $WatchPaths }

    try {
        Invoke-Native -FilePath $installer -Name 'Install Cakra DLP agent' -Arguments $installArgs | Out-Null
    } finally {
        Remove-Item Env:CAKRA_DLP_TOKEN, Env:CAKRA_REMOTE_TOKEN -ErrorAction SilentlyContinue
    }
    if (-not $TargetDir) { $TargetDir = 'C:\Program Files\CakraDlpAgent' }

    $userCfg = Join-Path $env:LOCALAPPDATA 'CakraDlp\config-user.json'
    if (-not (Test-Path -LiteralPath $userCfg)) { throw "config-user tidak ditemukan: $userCfg" }

    if ($DaemonVectors.Count -gt 0) {
        Write-Step "Set daemon_vectors: $($DaemonVectors -join ',')"
        $j = Get-Content -LiteralPath $userCfg -Raw | ConvertFrom-Json
        $j | Add-Member -NotePropertyName 'daemon_vectors' -NotePropertyValue $DaemonVectors -Force
        $j | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $userCfg -Encoding UTF8
    }

    Write-Step 'Start scheduled tasks'
    $tasks = Get-ScheduledTask -TaskName 'CakraDlp*' -ErrorAction SilentlyContinue
    foreach ($t in $tasks) { Start-ScheduledTask -TaskName $t.TaskName -ErrorAction SilentlyContinue }
    $tasks | Get-ScheduledTaskInfo | Format-Table TaskName, LastRunTime, LastTaskResult, NextRunTime

    Invoke-Native -FilePath $Py -Name 'Doctor' -FailOnFailWord -Arguments @(
        (Join-Path $TargetDir 'dlp_agent.py'),'--config',$userCfg,'--doctor'
    ) | Out-Null
    Invoke-Native -FilePath $Py -Name 'Verify integrity' -Arguments @(
        (Join-Path $TargetDir 'dlp_agent.py'),'--config',$userCfg,'--verify-integrity'
    ) | Out-Null

    if (-not $SkipTests) {
        Invoke-Native -FilePath (Join-Path $ExtractDir 'Test-DlpPrecision.ps1') -Name 'Test precision' -Arguments @(
            '-PythonExe',$Py,'-TargetDir',$TargetDir,'-ConfigPath',$userCfg
        ) | Out-Null
        if ($RunVisibilityTests) {
            Invoke-Native -FilePath (Join-Path $ExtractDir 'Test-DlpEndpointVisibility.ps1') -Name 'Test endpoint visibility' -Arguments @(
                '-AgentRoot',$TargetDir,'-ConfigPath',$userCfg,'-PythonExe',$Py
            ) | Out-Null
            Invoke-Native -FilePath (Join-Path $ExtractDir 'Test-PythonDocumentPipeline.ps1') -Name 'Test document pipeline' -Arguments @(
                '-PythonExe',$Py,'-TargetDir',$TargetDir,'-WaitSeconds','240'
            ) | Out-Null
            Invoke-Native -FilePath (Join-Path $ExtractDir 'Test-DlpVisibilityFull.ps1') -Name 'Test full visibility' -Arguments @(
                '-ConfigPath',$userCfg,'-PythonExe',$Py,'-SkipIdle'
            ) | Out-Null
        }
    } else {
        Write-Warn 'SkipTests: tes di PC dilewati'
    }

    Write-Ok 'SETUP SELESAI'
    Write-Host "Target      : $TargetDir"
    Write-Host "Config user : $userCfg"
    exit 0
} catch {
    Write-Fail $_.Exception.Message
    exit 1
}
