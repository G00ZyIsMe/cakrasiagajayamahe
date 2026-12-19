# intune-detect.ps1 - Intune / SCCM detection script for the Cakra DLP agent (CAKRA-91)
# Installed = exit 0 with output; not installed = exit 1 without output.
$cfg = "C:\Program Files\CakraDlpAgent\dlp_config.json"
try {
    $c = Get-Content -LiteralPath $cfg -Raw -ErrorAction Stop | ConvertFrom-Json
    $running = (Get-Service -Name "DLPAgentService" -ErrorAction SilentlyContinue) -or
               (Get-ScheduledTask -TaskName "CakraDlpAgentSystem" -ErrorAction SilentlyContinue)
    if ([string]$c.dlp_token -like "cakra_dlp_*" -and $running) {
        Write-Output ("Cakra DLP agent " + [string]$c.agent_version)
        exit 0
    }
} catch { }
exit 1
