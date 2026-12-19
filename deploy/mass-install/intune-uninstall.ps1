# intune-uninstall.ps1 - remove the Cakra DLP agent (CAKRA-91)
#
# By design (CAKRA-66) the agent is removed only with a one-time uninstall code
# for that one PC, made in the panel: Pengaturan > Koneksi > Token terdaftar >
# Kode uninstall. A mass uninstall is therefore not possible; use this for one
# device at a time (assign "Uninstall" to that device), with the code in
# uninstall-code.txt next to this script or as -UninstallCode.
[CmdletBinding()]
param(
    [string]$UninstallCode = "",
    [string]$TargetDir = "C:\Program Files\CakraDlpAgent"
)

$ErrorActionPreference = "Stop"
$here = $PSScriptRoot
if (-not $UninstallCode) {
    $codeFile = Join-Path $here "uninstall-code.txt"
    if (Test-Path -LiteralPath $codeFile) {
        $UninstallCode = (Get-Content -LiteralPath $codeFile -TotalCount 1).Trim()
    }
}
if (-not $UninstallCode) {
    Write-Output "No uninstall code: make one in the panel for this PC (Pengaturan > Koneksi > Kode uninstall)."
    exit 1
}
$installer = Join-Path $TargetDir "Install-PythonAgent.ps1"
if (-not (Test-Path -LiteralPath $installer)) { $installer = Join-Path $here "Install-PythonAgent.ps1" }
$env:CAKRA_UNINSTALL_CODE = $UninstallCode
try {
    & $installer -Uninstall -TargetDir $TargetDir
    $rc = $LASTEXITCODE
} finally {
    $env:CAKRA_UNINSTALL_CODE = ""
}
exit $rc
