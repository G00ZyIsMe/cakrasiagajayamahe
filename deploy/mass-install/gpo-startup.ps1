# gpo-startup.ps1 - Cakra DLP agent, Group Policy computer startup script (CAKRA-91)
#
# Runs as SYSTEM at every boot. Installs the agent once, with an enrollment code
# from the panel (Pengaturan > Koneksi > Kode pendaftaran). A PC that already has
# the agent is left alone, so the script is cheap on every later boot.
#
# Share layout (read access for "Domain Computers"):
#   \\fileserver\cakra$\agent\             extracted cakra-dlp-python-<version>.zip
#   \\fileserver\cakra$\enroll-code.txt     the enrollment code, one line
#   \\fileserver\cakra$\python-3.12.x-amd64.exe   (optional) python.org installer
#
# GPO: Computer Configuration > Policies > Windows Settings > Scripts > Startup >
#      PowerShell Scripts > Add: gpo-startup.ps1, parameters for example:
#      -Source \\fileserver\cakra$ -PanelUrl https://panel.example.id -PolicyKeyPin <64 hex>
#
# Log: C:\ProgramData\CakraDlp\gpo-install.log
# Revoke the enrollment code in the panel when the rollout is finished.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Source,
    [Parameter(Mandatory = $true)][string]$PanelUrl,
    [string]$PolicyKeyPin = "",
    [string]$TlsPin = "",
    [string]$EnrollCode = "",          # default: <Source>\enroll-code.txt
    [string]$PythonInstaller = "",     # default: <Source>\python-3*-amd64.exe if present
    [string]$TargetDir = "C:\Program Files\CakraDlpAgent"
)

$ErrorActionPreference = "Stop"
$logDir = Join-Path $env:ProgramData "CakraDlp"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir "gpo-install.log"
function Write-Log([string]$msg) {
    Add-Content -LiteralPath $log -Value ("{0:yyyy-MM-dd HH:mm:ss} {1}" -f (Get-Date), $msg)
}

# Already installed: nothing to do (updates are not handled here).
$cfg = Join-Path $TargetDir "dlp_config.json"
if (Test-Path -LiteralPath $cfg) {
    try {
        $c = Get-Content -LiteralPath $cfg -Raw | ConvertFrom-Json
        if ([string]$c.dlp_token -like "cakra_dlp_*") { exit 0 }
    } catch { }
}

# One run at a time (a slow boot can start the script twice).
$lock = Join-Path $logDir "gpo-install.lock"
try {
    $lockStream = [IO.File]::Open($lock, "OpenOrCreate", "ReadWrite", "None")
} catch {
    exit 0
}

$work = Join-Path $env:windir ("Temp\CakraDlpSetup-" + [guid]::NewGuid().ToString("N"))
try {
    Write-Log "start on $env:COMPUTERNAME"
    if (-not $EnrollCode) {
        $codeFile = Join-Path $Source "enroll-code.txt"
        if (-not (Test-Path -LiteralPath $codeFile)) { throw "no enrollment code: $codeFile" }
        $EnrollCode = (Get-Content -LiteralPath $codeFile -TotalCount 1).Trim()
    }

    # Python for all users (C:\Program Files). The agent refuses a per-user Python.
    $py = Get-Command py -ErrorAction SilentlyContinue
    if (-not $py) { $py = Get-Command python -ErrorAction SilentlyContinue }
    if (-not $py) {
        if (-not $PythonInstaller) {
            $PythonInstaller = Get-ChildItem -LiteralPath $Source -Filter "python-3*-amd64.exe" -ErrorAction SilentlyContinue |
                Sort-Object Name | Select-Object -Last 1 -ExpandProperty FullName
        }
        if (-not $PythonInstaller) { throw "Python 3 is missing and no python-3*-amd64.exe on the share" }
        Write-Log "installing Python from $PythonInstaller"
        $p = Start-Process -FilePath $PythonInstaller -Wait -PassThru `
            -ArgumentList "/quiet InstallAllUsers=1 PrependPath=1 Include_tcltk=1 Include_launcher=1"
        if ($p.ExitCode -ne 0) { throw "Python installer exit code $($p.ExitCode)" }
        $env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine")
    }

    Copy-Item -LiteralPath (Join-Path $Source "agent") -Destination $work -Recurse -Force
    $args2 = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", (Join-Path $work "Install-PythonAgent.ps1"),
               "-PanelUrl", $PanelUrl, "-TargetDir", $TargetDir)
    if ($PolicyKeyPin) { $args2 += @("-PolicyKeyPin", $PolicyKeyPin) }
    if ($TlsPin) { $args2 += @("-TlsPin", $TlsPin) }
    # The code goes through the environment: not on a command line, not in event 4688.
    $env:CAKRA_ENROLL_CODE = $EnrollCode
    $out = & powershell.exe @args2 2>&1
    $rc = $LASTEXITCODE
    $env:CAKRA_ENROLL_CODE = ""
    $out | ForEach-Object { Write-Log ([string]$_) }
    Write-Log "installer exit code $rc"
    exit $rc
} catch {
    Write-Log ("failed: " + $_.Exception.Message)
    exit 1
} finally {
    $env:CAKRA_ENROLL_CODE = ""
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    if ($lockStream) { $lockStream.Close() }
}
