# intune-install.ps1 - Cakra DLP agent as an Intune Win32 app (CAKRA-91)
#
# Package: put this script, intune-uninstall.ps1 and enroll-code.txt (one line:
# the enrollment code from Pengaturan > Koneksi > Kode pendaftaran) in the folder
# with the extracted cakra-dlp-python-<version>.zip, then wrap it:
#   IntuneWinAppUtil.exe -c <folder> -s intune-install.ps1 -o <out>
#
# Intune > Apps > Windows > Add > Windows app (Win32):
#   Install command:   powershell.exe -NoProfile -ExecutionPolicy Bypass -File intune-install.ps1 -PanelUrl https://panel.example.id -PolicyKeyPin <64 hex>
#   Uninstall command: powershell.exe -NoProfile -ExecutionPolicy Bypass -File intune-uninstall.ps1
#   Install behavior:  System.  Detection: custom script intune-detect.ps1.
#   Requirement:       Python 3.10+ for all users (deploy python.org as a dependency app:
#                      python-3.12.x-amd64.exe /quiet InstallAllUsers=1 PrependPath=1 Include_tcltk=1)
#
# The code is read from enroll-code.txt, not passed on the command line: Intune
# writes install command lines to its log on the PC. Revoke the code in the panel
# when the rollout is finished.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PanelUrl,
    [string]$PolicyKeyPin = "",
    [string]$TlsPin = "",
    [string]$TargetDir = "C:\Program Files\CakraDlpAgent"
)

$ErrorActionPreference = "Stop"
$here = $PSScriptRoot
$codeFile = Join-Path $here "enroll-code.txt"
if (-not (Test-Path -LiteralPath $codeFile)) {
    Write-Output "enroll-code.txt is missing from the package"
    exit 1
}
$params = @{ PanelUrl = $PanelUrl; TargetDir = $TargetDir }
if ($PolicyKeyPin) { $params.PolicyKeyPin = $PolicyKeyPin }
if ($TlsPin) { $params.TlsPin = $TlsPin }
$env:CAKRA_ENROLL_CODE = (Get-Content -LiteralPath $codeFile -TotalCount 1).Trim()
try {
    & (Join-Path $here "Install-PythonAgent.ps1") @params
    $rc = $LASTEXITCODE
} finally {
    $env:CAKRA_ENROLL_CODE = ""
}
exit $rc
