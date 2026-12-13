<#
.SYNOPSIS
  Writes the Chrome and Edge policies for the Cakra Siaga DLP browser extension.

.DESCRIPTION
  Run as administrator (for example as a GPO computer startup script or with Intune).
  - force-installs the extension in Chrome and Edge (cannot be removed by the user);
  - gives it the panel URL, the web ingest token and the PC name (managed storage);
  - optional: -UserName writes the user for the current user (HKCU), for a logon script.

  The token is readable by anyone on the PC (registry). It can only send DLP web
  events to Cakra; revoke it on the DLP page if it leaks.

.EXAMPLE
  .\Install-CakraBrowserPolicy.ps1 -ExtensionId ibebakljmmihamaebnmdbakfonicafpb `
     -UpdateUrl https://files.kantor.id/cakra/update.xml `
     -PanelUrl https://cakra.kantor.id -IngestToken cakra_dlp_xxx

.EXAMPLE
  # logon script, per user, no admin rights needed
  .\Install-CakraBrowserPolicy.ps1 -ExtensionId ibebakljmmihamaebnmdbakfonicafpb -UserOnly
#>
param(
  [Parameter(Mandatory = $true)][ValidatePattern('^[a-p]{32}$')][string]$ExtensionId,
  # update.xml for a self-hosted .crx; leave empty for the Chrome Web Store / Edge Add-ons
  [string]$UpdateUrl = "",
  [string]$PanelUrl = "",
  [string]$IngestToken = "",
  [string]$DeviceName = $env:COMPUTERNAME,
  [string]$UserName = $env:USERNAME,
  [switch]$NoDownloads,
  [string[]]$IgnoreDomains = @(),
  [switch]$UserOnly,
  [switch]$Uninstall
)
$ErrorActionPreference = "Stop"
if ($PanelUrl -match '^http://' -and $PanelUrl -notmatch '^http://(localhost|127\.\d+\.\d+\.\d+|\[::1\])([:/]|$)') {
  throw "PanelUrl must be https://. The extension refuses plain http (the token would travel in clear text)."
}
if ($IngestToken -and -not $UserOnly) {
  Write-Warning ("The token is written to HKLM policy and is readable by every local user (chrome://policy, registry). " +
    "Use a web-channel token only, one per department, and revoke it from the DLP page if a PC is lost.")
}

$browsers = @(
  @{ Name = "Chrome"; Root = "SOFTWARE\Policies\Google\Chrome"; Store = "https://clients2.google.com/service/update2/crx" },
  @{ Name = "Edge";   Root = "SOFTWARE\Policies\Microsoft\Edge"; Store = "https://edge.microsoft.com/extensionwebstorebase/v1/crx" }
)

function Set-ForceInstall($hive, $b) {
  $key = "$hive\$($b.Root)\ExtensionInstallForcelist"
  New-Item -Path $key -Force | Out-Null
  $url = if ($UpdateUrl) { $UpdateUrl } else { $b.Store }
  $value = "$ExtensionId;$url"
  $props = (Get-Item $key).Property
  foreach ($p in $props) {
    if ((Get-ItemPropertyValue $key $p) -like "$ExtensionId;*") {
      if ($Uninstall) { Remove-ItemProperty $key $p } else { Set-ItemProperty $key $p $value }
      return
    }
  }
  if ($Uninstall) { return }
  $n = 1; while ($props -contains "$n") { $n++ }
  New-ItemProperty -Path $key -Name "$n" -Value $value -PropertyType String | Out-Null
}

function Set-ExtPolicy($hive, $b, [hashtable]$values) {
  $key = "$hive\$($b.Root)\3rdparty\extensions\$ExtensionId\policy"
  if ($Uninstall) { if (Test-Path $key) { Remove-Item $key -Recurse -Force }; return }
  New-Item -Path $key -Force | Out-Null
  foreach ($k in $values.Keys) {
    $v = $values[$k]
    if ($v -is [bool]) { New-ItemProperty $key $k -Value ([int]$v) -PropertyType DWord -Force | Out-Null }
    elseif ($v -is [array]) {
      $sub = "$key\$k"; if (Test-Path $sub) { Remove-Item $sub -Recurse -Force }
      New-Item -Path $sub -Force | Out-Null
      for ($i = 0; $i -lt $v.Count; $i++) { New-ItemProperty $sub "$($i + 1)" -Value $v[$i] -PropertyType String | Out-Null }
    }
    elseif ("$v" -ne "") { New-ItemProperty $key $k -Value "$v" -PropertyType String -Force | Out-Null }
  }
}

foreach ($b in $browsers) {
  if ($UserOnly) {
    Set-ExtPolicy "HKCU:" $b @{ userName = $UserName }
    Write-Host "$($b.Name): user $UserName"
    continue
  }
  Set-ForceInstall "HKLM:" $b
  $values = @{ panelUrl = $PanelUrl; ingestToken = $IngestToken; deviceName = $DeviceName }
  if ($NoDownloads) { $values.monitorDownloads = $false }
  if ($IgnoreDomains.Count) { $values.ignoreDomains = $IgnoreDomains }
  Set-ExtPolicy "HKLM:" $b $values
  Write-Host ("{0}: {1}" -f $b.Name, $(if ($Uninstall) { "removed" } else { "force-install + policy written" }))
}
Write-Host "Check in the browser: chrome://policy or edge://policy (Reload policies)."
