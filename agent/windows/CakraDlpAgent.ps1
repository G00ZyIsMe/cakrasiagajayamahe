#requires -Version 5.1
<#
Cakra Siaga Endpoint DLP Agent for Windows.

Runs on Windows PowerShell 5.1 (built into Windows) or PowerShell 7.
No external modules, no compiled driver, no internet dependency beyond the
Cakra panel. Detects validated sensitive data moving through endpoint egress
vectors: removable media, clipboard, print spool, cloud sync folders, and
network shares.

Usage:
  powershell.exe -ExecutionPolicy Bypass -File CakraDlpAgent.ps1 -SelfTest
  powershell.exe -ExecutionPolicy Bypass -File CakraDlpAgent.ps1 -TestFile C:\path\file.txt
  powershell.exe -ExecutionPolicy Bypass -File CakraDlpAgent.ps1 -Status
  powershell.exe -ExecutionPolicy Bypass -File CakraDlpAgent.ps1 -Once
  powershell.exe -ExecutionPolicy Bypass -File CakraDlpAgent.ps1
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = $(if ($env:ProgramData) { $env:ProgramData + "\CakraDlp\config.json" } else { "/tmp/cakra-dlp/config.json" }),
    [switch]$Once,
    [switch]$SelfTest,
    [switch]$Status,
    [string]$TestFile = "",
    [ValidateSet("machine", "user")]
    [string]$Role = "machine",
    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$script:AgentVersion = "1.0.9"
$script:AgentTag = "cakra-dlp-win"
$script:Root = Split-Path -Parent $ConfigPath
$script:Role = $Role
$script:LogRoot = Join-Path $script:Root "logs"
$script:StateRoot = Join-Path $script:Root "state"
$script:UserStateRoot = Join-Path $script:StateRoot "user"
$script:RuntimePath = Join-Path $script:UserStateRoot "runtime.json"
if ($Role -eq "user") {
    $userKey = $env:USERNAME
    if (-not $userKey) { $userKey = "default" }
    $userKey = ($userKey -replace "[^A-Za-z0-9_.-]", "_")
    $script:LogDir = Join-Path (Join-Path $script:LogRoot "user") $userKey
    $script:StateDir = Join-Path $script:UserStateRoot $userKey
    $script:MutexName = "Local\CakraDlpAgentUser"
} else {
    $script:LogDir = $script:LogRoot
    $script:StateDir = $script:StateRoot
    $script:MutexName = "Global\CakraDlpAgentMachine"
}
$script:LogPath = Join-Path $script:LogDir "agent.log"
$script:QueuePath = Join-Path $script:StateDir "queue.jsonl"
$script:DedupPath = Join-Path $script:StateDir "dedup.json"
$script:HostName = $env:COMPUTERNAME
$script:UserName = $env:USERNAME
$script:RuntimeMode = "detect"
$script:Playbooks = @()
$script:PlaybookVersion = ""
$script:PlaybooksEnabled = $true
$script:PlaybookPath = Join-Path $script:StateRoot "playbooks.json"
$script:PlaybookPinPath = Join-Path $script:StateRoot "playbook_pin.json"
$script:PlaybookStamp = [double]0
$script:PlaybookSaved = ""   # signature of what is in the cache file
$script:ConfMin = 0.85
$script:ConfBlock = 0.95
$script:Cfg = $null
$script:PanelEndpoint = $null
$script:StopRequested = $false
$script:LastClipHash = ""
$script:LastClipFileHash = ""
$script:ClipboardFailures = 0
$script:ClipboardDisabled = $false
$script:LastPrintRecordId = 0
$script:PrintInitialized = $false
$script:PrintUnavailableLogged = $false
$script:DriveState = @{}
$script:CloudState = @{}
$script:NetworkState = @{}
$script:WatchState = @{}
$script:Dedup = @{}
$script:DedupDirty = $false
$script:QueueCount = 0
$script:UsbOriginalProtect = -2
$script:UsbProtectSetByAgent = $false

function Get-Epoch {
    try {
        return [int64][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    } catch {
        return [int64](([DateTime]::UtcNow - [DateTime]"1970-01-01T00:00:00Z").TotalSeconds)
    }
}

function Write-Log {
    param([string]$Level, [string]$Message)
    if ($Quiet -and $Level -eq "INFO") { return }
    $line = ""
    try {
        if (-not (Test-Path -LiteralPath $script:LogDir)) {
            New-Item -ItemType Directory -Path $script:LogDir -Force | Out-Null
        }
        if (Test-Path -LiteralPath $script:LogPath) {
            $size = (Get-Item -LiteralPath $script:LogPath).Length
            if ($size -gt 5MB) {
                $old = $script:LogPath + ".1"
                if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue }
                Move-Item -LiteralPath $script:LogPath -Destination $old -Force -ErrorAction SilentlyContinue
            }
        }
        $line = "{0} [{1}] {2}" -f ([DateTime]::Now.ToString("yyyy-MM-dd HH:mm:ss")), $Level, $Message
        Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8 -ErrorAction SilentlyContinue
    } catch {
    }
    if (-not $Quiet) {
        Write-Host $line
    }
}

function Get-DefaultConfig {
    $programFilesX86 = ""
    if (${env:ProgramFiles(x86)}) { $programFilesX86 = ${env:ProgramFiles(x86)} }
    $programData = "C:\ProgramData"
    if ($env:ProgramData) { $programData = $env:ProgramData }
    $programFiles = "C:\Program Files"
    if ($env:ProgramFiles) { $programFiles = $env:ProgramFiles }
    $windowsDir = "C:\Windows"
    if ($env:WINDIR) { $windowsDir = $env:WINDIR }
    return @{
        panel_url = "https://157-20-159-35.sslip.io:8443"
        dlp_token = ""
        tenant = "default"
        mode = "detect"
        feature_playbooks = $true
        playbook_key_sha256 = ""
        remote_assist_enabled = $false
        remote_token = ""
        verify_tls = $false
        tls_pin_sha256 = ""
        poll_seconds = 60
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
            $windowsDir,
            $programFiles,
            $programFilesX86,
            ($programData.TrimEnd("\") + "\CakraDlp")
        )
        allow_sha256 = @()
        scan_extensions = @(
            ".txt", ".csv", ".log", ".md", ".json", ".xml", ".html", ".htm",
            ".ps1", ".bat", ".cmd", ".ini", ".cfg", ".conf", ".sql", ".yaml",
            ".yml", ".docx", ".xlsx", ".pptx", ".pdf", ".rtf"
        )
    }
}

function Import-AgentConfig {
    $defaults = Get-DefaultConfig
    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        throw "Config not found: $ConfigPath. Run install.ps1 first."
    }
    $raw = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop
    $loaded = $raw | ConvertFrom-Json -ErrorAction Stop
    foreach ($key in @($defaults.Keys)) {
        $prop = $loaded.PSObject.Properties[$key]
        if ($null -ne $prop) {
            $defaults[$key] = $prop.Value
        }
    }
    return $defaults
}

function Initialize-Tls {
    param($Config)
    $pin = ""
    if ($Config.tls_pin_sha256) {
        $pin = ([string]$Config.tls_pin_sha256 -replace "[^0-9A-Fa-f]", "").ToUpperInvariant()
    }
    $source = @'
using System;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

// No #pragma directives in this source. Windows PowerShell 5.1 compiles
// Add-Type sources with the legacy C# 5 CodeDom compiler, which rejects
// alphabetic warning ids (e.g. SYSLIB0014) as "Invalid number". The
// ServicePointManager APIs used below are not obsolete on .NET Framework;
// on PowerShell 7 they only emit a warning and Add-Type still succeeds.
public static class CakraTls
{
    public static void EnableTls12()
    {
        try { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12; }
        catch { }
        ServicePointManager.Expect100Continue = false;
    }

    public static void TrustAll()
    {
        ServicePointManager.ServerCertificateValidationCallback =
            delegate(object sender, X509Certificate cert, X509Chain chain, System.Net.Security.SslPolicyErrors errors)
            { return true; };
    }

    public static void Pin(string hex)
    {
        ServicePointManager.ServerCertificateValidationCallback =
            delegate(object sender, X509Certificate cert, X509Chain chain, System.Net.Security.SslPolicyErrors errors)
            {
                if (cert == null) return false;
                using (SHA256 sha = SHA256.Create())
                {
                    byte[] hash = sha.ComputeHash(cert.GetRawCertData());
                    System.Text.StringBuilder sb = new System.Text.StringBuilder();
                    foreach (byte b in hash) sb.Append(b.ToString("X2"));
                    return string.Equals(sb.ToString(), hex, StringComparison.OrdinalIgnoreCase);
                }
            };
    }
}
'@
    if (-not ("CakraTls" -as [type])) {
        Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop | Out-Null
    }
    [CakraTls]::EnableTls12()
    if ($pin.Length -eq 64) {
        [CakraTls]::Pin($pin)
        Write-Log "INFO" "TLS pinning enabled."
    } elseif ($Config.verify_tls) {
        Write-Log "INFO" "TLS verification enabled (system trust store)."
    } else {
        [CakraTls]::TrustAll()
        Write-Log "WARN" "TLS verification disabled (verify_tls=false). Pin the panel certificate for production."
    }
    [System.Net.WebRequest]::DefaultWebProxy = $null
}

function Get-PanelEndpoint {
    # .NET Framework's HttpWebRequest walks DNS answers sequentially and has no
    # Happy Eyeballs. On IPv6-only / DNS64 networks the synthesized AAAA (e.g.
    # 64:ff9b::a.b.c.d) can black-hole while the A record works, so the request
    # burns the whole timeout before falling back. Resolve the panel host to an
    # A record ourselves and connect to that literal, keeping the original
    # hostname in the Host header and in TLS pin checks. Skipped when
    # verify_tls is on without a pin, because system hostname validation needs
    # the request URI to carry the hostname.
    $base = ([string]$script:Cfg.panel_url).TrimEnd("/")
    if ($null -ne $script:PanelEndpoint -and $script:PanelEndpoint.Base -eq $base) {
        return $script:PanelEndpoint
    }
    $result = @{ Base = $base; HostHeader = "" }
    try {
        $uri = New-Object System.Uri($base)
        $name = $uri.Host
        $parsed = $null
        $isIp = [System.Net.IPAddress]::TryParse($name, [ref]$parsed)
        $pinLen = (([string]$script:Cfg.tls_pin_sha256) -replace "[^0-9A-Fa-f]", "").Length
        $allowIpv4 = (-not [bool]$script:Cfg.verify_tls) -or ($pinLen -eq 64)
        if (-not $isIp -and $allowIpv4) {
            $v4 = @([System.Net.Dns]::GetHostAddresses($name) |
                Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork })
            if ($v4.Count -gt 0) {
                $builder = New-Object System.UriBuilder($uri)
                $builder.Host = $v4[0].IPAddressToString
                $result.Base = $builder.Uri.AbsoluteUri.TrimEnd("/")
                if ($uri.IsDefaultPort) {
                    $result.HostHeader = $name
                } else {
                    $result.HostHeader = "{0}:{1}" -f $name, $uri.Port
                }
            }
        }
    } catch {
    }
    $script:PanelEndpoint = $result
    return $result
}

function Invoke-CakraJson {
    param(
        [string]$Method,
        [string]$Path,
        [string]$Json = "",
        [int]$TimeoutSec = 20
    )
    $endpoint = Get-PanelEndpoint
    $url = $endpoint.Base + $Path
    $req = $null
    try {
        $req = [System.Net.HttpWebRequest]::Create($url)
        if ($endpoint.HostHeader) { $req.Host = $endpoint.HostHeader }
        $req.Method = $Method
        $req.Timeout = $TimeoutSec * 1000
        $req.ReadWriteTimeout = $TimeoutSec * 1000
        $req.ContentType = "application/json"
        $req.UserAgent = "CakraDlpWin/$script:AgentVersion"
        $req.Headers.Add("X-DLP-Token", [string]$script:Cfg.dlp_token)
        # CAKRA-53: the token belongs to one PC; the panel pins it to this name.
        $req.Headers.Add("X-Cakra-Host", (([string]$script:HostName) -replace "[^A-Za-z0-9._-]", ""))
        if ($Json) {
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($Json)
            $req.ContentLength = $bytes.Length
            $stream = $req.GetRequestStream()
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Close()
        }
        $resp = $req.GetResponse()
        $code = [int]$resp.StatusCode
        $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
        $body = $reader.ReadToEnd()
        $reader.Close()
        $resp.Close()
        return [pscustomobject]@{ ok = ($code -ge 200 -and $code -lt 300); status = $code; body = $body }
    } catch [System.Net.WebException] {
        $ex = $_.Exception
        if ($null -ne $ex.Response) {
            $code = [int]$ex.Response.StatusCode
            try {
                $reader = New-Object System.IO.StreamReader($ex.Response.GetResponseStream())
                $body = $reader.ReadToEnd()
                $reader.Close()
            } catch { $body = "" }
            return [pscustomobject]@{ ok = $false; status = $code; body = $body }
        }
        return [pscustomobject]@{ ok = $false; status = 0; body = $ex.Message }
    } catch {
        return [pscustomobject]@{ ok = $false; status = 0; body = $_.Exception.Message }
    } finally {
        if ($null -ne $req) { $req.Abort() }
    }
}

function Read-RuntimeState {
    try {
        if (-not (Test-Path -LiteralPath $script:RuntimePath)) { return }
        $conf = Get-Content -LiteralPath $script:RuntimePath -Raw -ErrorAction Stop | ConvertFrom-Json
        if ($conf.mode -eq "prevent" -or $conf.mode -eq "detect") {
            $script:RuntimeMode = [string]$conf.mode
        }
        if ($null -ne $conf.confidence_min) {
            $script:ConfMin = [double]$conf.confidence_min
        }
        if ($null -ne $conf.confidence_block) {
            $script:ConfBlock = [double]$conf.confidence_block
        }
    } catch {
    }
}

function Write-RuntimeState {
    try {
        if (-not (Test-Path -LiteralPath $script:UserStateRoot)) {
            New-Item -ItemType Directory -Path $script:UserStateRoot -Force | Out-Null
        }
        @{
            mode = $script:RuntimeMode
            confidence_min = $script:ConfMin
            confidence_block = $script:ConfBlock
            ts = Get-Epoch
        } | ConvertTo-Json -Compress | Set-Content -LiteralPath $script:RuntimePath -Encoding UTF8
    } catch {
    }
}

function Update-PanelConfig {
    if ($script:Role -eq "user") {
        Read-RuntimeState
        return
    }
    $r = Invoke-CakraJson -Method GET -Path "/api/dlp/agent/config" -TimeoutSec 15
    if (-not $r.ok) {
        $target = ([string]$script:Cfg.panel_url).TrimEnd("/")
        Write-Log "WARN" ("Panel config failed: url={0} status={1} body={2}" -f $target, $r.status, $r.body)
        return
    }
    try {
        $conf = $r.body | ConvertFrom-Json
        if ($conf.mode -eq "prevent" -or $conf.mode -eq "detect") {
            $script:RuntimeMode = [string]$conf.mode
        }
        if ($null -ne $conf.confidence_min) {
            $script:ConfMin = [double]$conf.confidence_min
        }
        if ($null -ne $conf.confidence_block) {
            $script:ConfBlock = [double]$conf.confidence_block
        }
        Update-Playbooks -Conf $conf
        Write-RuntimeState
        Write-Log "INFO" ("Panel config: mode={0} conf_min={1} conf_block={2} playbooks={3}" -f $script:RuntimeMode, $script:ConfMin, $script:ConfBlock, $script:PlaybookVersion)
    } catch {
        Write-Log "WARN" ("Panel config parse failed: {0}" -f $_.Exception.Message)
    }
}

function Test-PlaybookSignature {
    param([string]$PayloadB64, [string]$SignatureB64, $PublicKey)
    if (-not $PayloadB64 -or -not $SignatureB64 -or $null -eq $PublicKey) { return $false }
    $rsa = $null
    $sha = $null
    try {
        $data = [Convert]::FromBase64String($PayloadB64)
        $sig = [Convert]::FromBase64String($SignatureB64)
        $mod = [Convert]::FromBase64String([string]$PublicKey.n)
        $exp = [Convert]::FromBase64String([string]$PublicKey.e)
        $params = New-Object System.Security.Cryptography.RSAParameters
        $params.Modulus = $mod
        $params.Exponent = $exp
        $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
        $rsa.PersistKeyInCsp = $false
        $rsa.ImportParameters($params)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        return $rsa.VerifyData($data, $sha, $sig)
    } catch {
        return $false
    } finally {
        if ($null -ne $sha) { $sha.Dispose() }
        if ($null -ne $rsa) { $rsa.Dispose() }
    }
}

function Get-PlaybookKeyId {
    param($PublicKey)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $text = [string]$PublicKey.n + "." + [string]$PublicKey.e
        $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($text))
        return ([BitConverter]::ToString($hash) -replace "-", "").ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Read-PlaybookDocument {
    # The only way rules get into the agent. Returns the parsed document, or
    # $null when anything about it is not trusted. The key that comes with the
    # payload proves nothing by itself: it must be the pinned one. The pin is
    # playbook_key_sha256 from the config, else the key seen on first contact.
    param([string]$PayloadB64, [string]$SignatureB64, $PublicKey, [switch]$FromCache)
    if (-not (Test-PlaybookSignature -PayloadB64 $PayloadB64 -SignatureB64 $SignatureB64 -PublicKey $PublicKey)) {
        Write-Log "WARN" "Playbook signature invalid or missing; keeping previous rules."
        return $null
    }
    $raw = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($PayloadB64))
    $doc = $raw | ConvertFrom-Json
    $keyId = Get-PlaybookKeyId -PublicKey $PublicKey
    $pinKey = ""
    $pinTenant = ""
    $pinned = Test-Path -LiteralPath $script:PlaybookPinPath
    if ($pinned) {
        # An unreadable pin throws here on purpose: never fall back to trusting anew.
        $pin = Get-Content -LiteralPath $script:PlaybookPinPath -Raw -ErrorAction Stop | ConvertFrom-Json
        $pinKey = [string]$pin.key
        $pinTenant = [string]$pin.tenant
        if (-not $pinKey -or -not $pinTenant) { throw "playbook_pin.json is damaged" }
    }
    $configKey = (([string]$script:Cfg.playbook_key_sha256) -replace "[^0-9A-Fa-f]", "").ToLowerInvariant()
    if ($configKey) {
        if ($pinKey -ne $configKey) {
            $pinned = $false
            $pinTenant = ""
        }
        $pinKey = $configKey
    }
    if ($pinKey -and $pinKey -ne $keyId) {
        Write-Log "WARN" ("Playbook signed with an unknown key ({0}); keeping previous rules. If the panel key was replaced, re-run install.ps1 -Force." -f $keyId)
        return $null
    }
    if ($pinTenant -and $pinTenant -ne [string]$doc.tenant) {
        Write-Log "WARN" ("Playbook is for tenant '{0}', not '{1}'; keeping previous rules." -f $doc.tenant, $pinTenant)
        return $null
    }
    $stamp = [double]$doc.generated_at
    if ($FromCache) {
        if (-not $pinKey) { return $null }
    } else {
        if ($stamp -lt $script:PlaybookStamp) {
            Write-Log "WARN" "Playbook is older than the one in use; keeping previous rules."
            return $null
        }
        if ([Math]::Abs([double](Get-Epoch) - $stamp) -gt 86400) {
            Write-Log "WARN" "Playbook timestamp is more than 24 hours off this PC's clock; keeping previous rules."
            return $null
        }
        if (-not $pinned) {
            @{ key = $keyId; tenant = [string]$doc.tenant; pinned_at = Get-Epoch } |
                ConvertTo-Json -Compress | Set-Content -LiteralPath $script:PlaybookPinPath -Encoding UTF8
            Write-Log "INFO" ("Playbook key pinned: {0} tenant={1}" -f $keyId, $doc.tenant)
        }
    }
    $script:PlaybookStamp = $stamp
    return $doc
}

function Set-PlaybookRules {
    param($Doc, [string]$Version)
    $on = $true
    $prop = $Doc.PSObject.Properties["enabled"]
    if ($null -ne $prop) { $on = [bool]$prop.Value }
    $script:PlaybooksEnabled = $on
    $script:Playbooks = @($Doc.playbooks | Where-Object { $null -ne $_ })
    $script:PlaybookVersion = $Version
}

function Save-PlaybookCache {
    # The panel sends the same signed bytes until a rule changes, or for one hour.
    param([string]$PayloadB64, [string]$SignatureB64, $PublicKey, [string]$Version)
    try {
        if ($SignatureB64 -ceq $script:PlaybookSaved -and (Test-Path -LiteralPath $script:PlaybookPath)) { return }
        if (-not (Test-Path -LiteralPath $script:StateRoot)) {
            New-Item -ItemType Directory -Path $script:StateRoot -Force | Out-Null
        }
        @{
            version = $Version
            payload = $PayloadB64
            signature = $SignatureB64
            public_key = $PublicKey
            saved_at = Get-Epoch
        } | ConvertTo-Json -Depth 6 -Compress | Set-Content -LiteralPath $script:PlaybookPath -Encoding UTF8 -ErrorAction Stop
        $script:PlaybookSaved = $SignatureB64
    } catch {
        Write-Log "WARN" ("Playbook cache write failed: {0}" -f $_.Exception.Message)
    }
}

function Load-PlaybookCache {
    if (-not (Test-Path -LiteralPath $script:PlaybookPath)) { return }
    try {
        $c = Get-Content -LiteralPath $script:PlaybookPath -Raw -ErrorAction Stop | ConvertFrom-Json
        if (-not $c.payload -or -not $c.signature -or $null -eq $c.public_key) { return }
        $doc = Read-PlaybookDocument -PayloadB64 ([string]$c.payload) -SignatureB64 ([string]$c.signature) -PublicKey $c.public_key -FromCache
        if ($null -eq $doc) { return }
        Set-PlaybookRules -Doc $doc -Version ([string]$c.version)
        $script:PlaybookSaved = [string]$c.signature
        Write-Log "INFO" ("Playbook cache loaded: version={0} count={1}" -f $script:PlaybookVersion, $script:Playbooks.Count)
    } catch {
        Write-Log "WARN" ("Playbook cache load failed: {0}" -f $_.Exception.Message)
    }
}

function Update-Playbooks {
    param($Conf)
    if ($null -eq $Conf) { return }
    $payload = ""
    $signature = ""
    $pub = $null
    $ver = ""
    if ($Conf.PSObject.Properties["playbook_payload"]) { $payload = [string]$Conf.playbook_payload }
    if ($Conf.PSObject.Properties["playbook_signature"]) { $signature = [string]$Conf.playbook_signature }
    if ($Conf.PSObject.Properties["playbook_pubkey"]) { $pub = $Conf.playbook_pubkey }
    if ($Conf.PSObject.Properties["playbook_version"]) { $ver = [string]$Conf.playbook_version }
    try {
        # "No rules" and "feature off" arrive signed as well (enabled=false).
        $doc = Read-PlaybookDocument -PayloadB64 $payload -SignatureB64 $signature -PublicKey $pub
        if ($null -eq $doc) { return }
        Set-PlaybookRules -Doc $doc -Version $ver
        $same = $signature -ceq $script:PlaybookSaved
        Save-PlaybookCache -PayloadB64 $payload -SignatureB64 $signature -PublicKey $pub -Version $ver
        if ($same) { return }
        Write-Log "INFO" ("Playbooks updated: version={0} count={1} enabled={2}" -f $script:PlaybookVersion, $script:Playbooks.Count, $script:PlaybooksEnabled)
    } catch {
        Write-Log "WARN" ("Playbook update failed, keeping previous rules: {0}" -f $_.Exception.Message)
    }
}

function Test-PlaybookPath {
    param([string]$Path, $Paths)
    if (-not $Path) { return $false }
    $p = ($Path -replace "/", "\").TrimEnd("\").ToLowerInvariant()
    foreach ($raw in @($Paths)) {
        $root = ([string]$raw -replace "/", "\").TrimEnd("\").ToLowerInvariant()
        if (-not $root) { continue }
        if ($p -eq $root -or $p.StartsWith($root + "\")) { return $true }
    }
    return $false
}

function Test-PlaybookRule {
    param($Rule, [string]$Text, [string]$Path, [string]$Sha, [int64]$Size)
    if ($null -eq $Rule) { return $null }
    if ($Rule.PSObject.Properties["enabled"] -and $Rule.enabled -eq $false) { return $null }
    $type = [string]$Rule.rule_type
    $cfg = $Rule.config
    if ($null -eq $cfg) { return $null }
    if ($type -eq "folder_scope") {
        $paths = @($cfg.paths)
        if (Test-PlaybookPath -Path $Path -Paths $paths) {
            return @{ MatchCount = 1; Why = "path dalam scope"; Evidence = "folder_scope" }
        }
        return $null
    }
    if ($type -eq "keyword") {
        $words = @($cfg.keywords)
        if ($words.Count -eq 0) { return $null }
        $ci = $true
        if ($cfg.PSObject.Properties["case_sensitive"] -and [bool]$cfg.case_sensitive) { $ci = $false }
        $found = 0
        foreach ($w in $words) {
            $needle = [string]$w
            if (-not $needle) { continue }
            $hit = $false
            if ($ci) {
                $hit = $Text.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
            } else {
                $hit = $Text.IndexOf($needle, [System.StringComparison]::Ordinal) -ge 0
            }
            if ($hit) { $found++ }
        }
        $wantAll = $false
        if ($cfg.PSObject.Properties["match"] -and [string]$cfg.match -eq "all") { $wantAll = $true }
        if ($found -eq 0) { return $null }
        if ($wantAll -and $found -lt $words.Count) { return $null }
        return @{ MatchCount = $found; Why = ("keyword cocok x{0}" -f $found); Evidence = ("keyword x{0}" -f $found) }
    }
    if ($type -eq "regex" -or $type -eq "custom") {
        $pattern = [string]$cfg.pattern
        if (-not $pattern -or -not $Text) { return $null }
        $options = [System.Text.RegularExpressions.RegexOptions]::None
        foreach ($f in @($cfg.flags)) {
            $f = ([string]$f).ToLowerInvariant()
            if ($f -eq "i" -or $f -eq "ignorecase") { $options = $options -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase }
            elseif ($f -eq "m" -or $f -eq "multiline") { $options = $options -bor [System.Text.RegularExpressions.RegexOptions]::Multiline }
            elseif ($f -eq "s" -or $f -eq "dotall") { $options = $options -bor [System.Text.RegularExpressions.RegexOptions]::Singleline }
        }
        $timeoutMs = 250
        if ($cfg.PSObject.Properties["timeout_ms"]) { $timeoutMs = [int]$cfg.timeout_ms }
        if ($timeoutMs -lt 10 -or $timeoutMs -gt 5000) { $timeoutMs = 250 }
        try {
            $match = [regex]::Match($Text, $pattern, $options, [TimeSpan]::FromMilliseconds($timeoutMs))
            if (-not $match.Success) { return $null }
            $count = 1
            try { $count = [regex]::Matches($Text, $pattern, $options, [TimeSpan]::FromMilliseconds($timeoutMs)).Count } catch { $count = 1 }
            if ($type -eq "custom") {
                foreach ($neg in @($Rule.negative_examples)) {
                    if ($neg -and $Text.IndexOf([string]$neg, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { return $null }
                }
            }
            return @{ MatchCount = $count; Why = ("regex cocok offset {0}" -f $match.Index); Evidence = ("regex:{0}" -f ([string]$Rule.name)) }
        } catch {
            Write-Log "WARN" ("Playbook regex skipped: {0}" -f $_.Exception.Message)
            return $null
        }
    }
    if ($type -eq "fingerprint") {
        $target = ([string]$cfg.sha256).ToLowerInvariant()
        if (-not $target -or -not $Sha) { return $null }
        if ($Sha.ToLowerInvariant() -ne $target) { return $null }
        if ($cfg.PSObject.Properties["size"] -and [int64]$cfg.size -gt 0 -and $Size -gt 0 -and [int64]$cfg.size -ne $Size) { return $null }
        return @{ MatchCount = 1; Why = "SHA-256 sama dengan fingerprint"; Evidence = ("fingerprint:{0}" -f $target.Substring(0, 12)) }
    }
    if ($type -eq "classification") {
        $label = [string]$cfg.label
        if (-not $label) { $label = [string]$Rule.name }
        $patterns = @($cfg.patterns)
        if ($patterns.Count -eq 0) {
            $patterns = @("(?im)^\s*(SANGAT\s+RAHASIA|RAHASIA|CONFIDENTIAL|RESTRICTED|INTERNAL\s+ONLY|PII|SENSITIVE)\s*(?:$|[:|\-])")
        }
        foreach ($p in $patterns) {
            try {
                if ([regex]::IsMatch($Text, [string]$p, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase, [TimeSpan]::FromMilliseconds(250))) {
                    return @{ MatchCount = 1; Why = ("label klasifikasi: {0}" -f $label); Evidence = ("classification:{0}" -f $label) }
                }
            } catch {
            }
        }
        return $null
    }
    return $null
}

function Get-PlaybookMatch {
    param([string]$Text, [string]$Path, [string]$Sha, [int64]$Size)
    if (-not $script:PlaybooksEnabled) { return $null }
    if ($null -eq $script:Playbooks -or @($script:Playbooks).Count -eq 0) { return $null }
    foreach ($pb in @($script:Playbooks)) {
        if ($null -eq $pb) { continue }
        $rules = @($pb.rules)
        $scopes = @()
        foreach ($r in $rules) {
            if ([string]$r.rule_type -eq "folder_scope" -and -not ($r.PSObject.Properties["enabled"] -and $r.enabled -eq $false)) { $scopes += $r }
        }
        if ($scopes.Count -gt 0) {
            $inScope = $false
            foreach ($r in $scopes) {
                if (Test-PlaybookPath -Path $Path -Paths @($r.config.paths)) { $inScope = $true; break }
            }
            if (-not $inScope) { continue }
        }
        foreach ($rule in $rules) {
            if ([string]$rule.rule_type -eq "folder_scope") { continue }
            $hit = Test-PlaybookRule -Rule $rule -Text $Text -Path $Path -Sha $Sha -Size $Size
            if ($null -eq $hit) { continue }
            return [pscustomobject]@{
                Matched = $true
                PlaybookId = [int]$pb.id
                PlaybookName = [string]$pb.name
                PlaybookVersion = [string]$pb.version
                PlaybookLabel = [string]$pb.label
                PlaybookMode = [string]$pb.mode
                RuleName = [string]$rule.name
                RuleType = [string]$rule.rule_type
                MatchCount = [int]$hit.MatchCount
                Evidence = [string]$hit.Evidence
                Why = [string]$hit.Why
            }
        }
    }
    return $null
}

function Test-PathAllowed {
    param([string]$Path)
    if (-not $Path) { return $true }
    $full = $Path
    try { $full = [System.IO.Path]::GetFullPath($Path) } catch { }
    foreach ($allowed in @($script:Cfg.allow_paths)) {
        if (-not $allowed) { continue }
        $prefix = [string]$allowed
        if ($full.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

function Get-TextFromBytes {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return "" }
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
        return [System.Text.Encoding]::UTF8.GetString($Bytes, 3, $Bytes.Length - 3)
    }
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) {
        return [System.Text.Encoding]::Unicode.GetString($Bytes, 2, $Bytes.Length - 2)
    }
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) {
        return [System.Text.Encoding]::BigEndianUnicode.GetString($Bytes, 2, $Bytes.Length - 2)
    }
    try {
        $strict = New-Object System.Text.UTF8Encoding($false, $true)
        return $strict.GetString($Bytes)
    } catch {
        return [System.Text.Encoding]::Default.GetString($Bytes)
    }
}

function Get-OfficeText {
    param([string]$Path)
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue | Out-Null
    $zip = $null
    $parts = New-Object System.Collections.Generic.List[string]
    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
        foreach ($entry in $zip.Entries) {
            $name = $entry.FullName.ToLowerInvariant()
            $wanted = $false
            if ($name -eq "word/document.xml") { $wanted = $true }
            if ($name -eq "xl/sharedstrings.xml") { $wanted = $true }
            if ($name -like "xl/worksheets/*.xml") { $wanted = $true }
            if ($name -like "ppt/slides/*.xml") { $wanted = $true }
            if (-not $wanted) { continue }
            $stream = $entry.Open()
            $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8)
            $xml = $reader.ReadToEnd()
            $reader.Close()
            $stream.Close()
            $text = [regex]::Replace($xml, "<[^>]+>", " ")
            $text = [System.Net.WebUtility]::HtmlDecode($text)
            $parts.Add($text)
            if (($parts | Measure-Object -Character).Characters -gt 2097152) { break }
        }
    } catch {
        return ""
    } finally {
        if ($null -ne $zip) { $zip.Dispose() }
    }
    return ($parts -join " ")
}

function Get-PdfText {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return "" }
    $latin = [System.Text.Encoding]::GetEncoding(28591).GetString($Bytes)
    $chunks = New-Object System.Collections.Generic.List[string]
    foreach ($m in [regex]::Matches($latin, "\(([^\)]{4,})\)")) {
        $chunks.Add($m.Groups[1].Value)
        if ($chunks.Count -ge 2000) { break }
    }
    return ($chunks -join " ")
}

function Get-FileText {
    param([string]$Path)
    $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant()
    $extensions = @($script:Cfg.scan_extensions)
    if (-not ($extensions -contains $ext)) { return $null }
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($item.Length -le 0) { return $null }
        if ($item.Length -gt ([int64]$script:Cfg.max_file_mb * 1MB)) { return $null }
    } catch {
        return $null
    }
    try {
        if ($ext -eq ".docx" -or $ext -eq ".xlsx" -or $ext -eq ".pptx") {
            return Get-OfficeText -Path $Path
        }
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        if ($ext -eq ".pdf") {
            return Get-PdfText -Bytes $bytes
        }
        return Get-TextFromBytes -Bytes $bytes
    } catch {
        return $null
    }
}

function Test-Nik {
    param([string]$Digits)
    if ($Digits.Length -ne 16) { return $false }
    if ($Digits -notmatch "^\d{16}$") { return $false }
    $validProv = @(11,12,13,14,15,16,17,18,19,21,31,32,33,34,35,36,
                   51,52,53,61,62,63,64,65,71,72,73,74,75,76,
                   81,82,91,92,93,94)
    $prov = [int]$Digits.Substring(0, 2)
    if (-not ($validProv -contains $prov)) { return $false }
    $day = [int]$Digits.Substring(6, 2)
    $month = [int]$Digits.Substring(8, 2)
    $yy = [int]$Digits.Substring(10, 2)
    if ($day -gt 40) { $day -= 40 }
    if ($day -lt 1 -or $day -gt 31) { return $false }
    if ($month -lt 1 -or $month -gt 12) { return $false }
    $year = 1900 + $yy
    if ($yy -lt 30) { $year = 2000 + $yy }
    try {
        $null = New-Object System.DateTime($year, $month, $day)
        return $true
    } catch {
        return $false
    }
}

function Test-Luhn {
    param([string]$Digits)
    if ($Digits.Length -lt 13 -or $Digits.Length -gt 19) { return $false }
    $sum = 0
    $alt = $false
    for ($i = $Digits.Length - 1; $i -ge 0; $i--) {
        $n = [int][string]$Digits[$i]
        if ($alt) {
            $n = $n * 2
            if ($n -gt 9) { $n -= 9 }
        }
        $sum += $n
        $alt = -not $alt
    }
    return ($sum % 10) -eq 0
}

function Test-CardIin {
    param([string]$Digits)
    if ($Digits.StartsWith("4")) { return $true }
    if ($Digits.Length -ge 2) {
        $two = [int]$Digits.Substring(0, 2)
        if ($two -ge 51 -and $two -le 55) { return $true }
        if ($two -eq 34 -or $two -eq 37) { return $true }
        if ($two -eq 65) { return $true }
        if ($two -eq 35) { return $true }
        if ($two -eq 30 -or $two -eq 36 -or $two -eq 38) { return $true }
        if ($two -eq 62) { return $true }
    }
    if ($Digits.Length -ge 4) {
        $four = [int]$Digits.Substring(0, 4)
        if ($four -ge 2221 -and $four -le 2720) { return $true }
        if ($four -eq 6011) { return $true }
    }
    return $false
}

function Test-TestCard {
    param([string]$Digits)
    $known = @(
        "4111111111111111", "4012888888881881", "4222222222222",
        "5555555555554444", "5105105105105100", "378282246310005",
        "371449635398431", "6011111111111117", "30569309025904",
        "3530111333300000", "4000000000000002", "4000000000000000000",
        "0000000000000000"
    )
    if ($known -contains $Digits) { return $true }
    if ($Digits -match "^(\d)\1+$") { return $true }
    return $false
}

function Get-Entropy {
    param([string]$Value)
    if (-not $Value -or $Value.Length -lt 8) { return 0.0 }
    $freq = @{}
    foreach ($ch in $Value.ToCharArray()) {
        $k = [string]$ch
        if ($freq.ContainsKey($k)) { $freq[$k] = $freq[$k] + 1 } else { $freq[$k] = 1 }
    }
    $entropy = 0.0
    $len = [double]$Value.Length
    foreach ($count in $freq.Values) {
        $p = [double]$count / $len
        $entropy -= $p * [Math]::Log($p, 2)
    }
    return $entropy
}

function Get-Masked {
    param([string]$Value, [string]$Kind)
    if (-not $Value) { return "" }
    $clean = $Value -replace "[^0-9A-Za-z]", ""
    if ($clean.Length -le 8) { return $Kind + ":****" }
    $show = if ($clean.Length -le 12) { 2 } elseif ($clean.Length -le 15) { 3 } else { 4 }
    $tail = $clean.Substring($clean.Length - $show)
    $head = $clean.Substring(0, $show)
    return ("{0}:{1}****{2}" -f $Kind, $head, $tail)
}

function Find-Sensitive {
    param([string]$Text)
    $result = [pscustomobject]@{
        Verdict = $false
        DataClass = ""
        Confidence = 0.0
        Validators = @()
        MatchCount = 0
        Evidence = ""
    }
    if (-not $Text -or $Text.Length -lt 8) { return $result }

    $validators = New-Object System.Collections.Generic.List[string]
    $evidence = New-Object System.Collections.Generic.List[string]
    $best = 0.0
    $class = ""
    $count = 0

    $bannerMatch = [regex]::Match($Text, "(?im)^\s*(SANGAT\s+RAHASIA|RAHASIA|CONFIDENTIAL|RESTRICTED|INTERNAL\s+ONLY|PII|SENSITIVE)\s*(?:$|[:|\-])")
    if ($bannerMatch.Success) {
        $label = $bannerMatch.Groups[1].Value.ToUpperInvariant()
        $validators.Add("classification_banner")
        $evidence.Add("banner:" + $label)
        $best = [Math]::Max($best, 0.90)
        $class = "CONFIDENTIAL"
        $count++
    }

    $privateKey = [regex]::Match($Text, "-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----")
    if ($privateKey.Success) {
        $validators.Add("private_key")
        $evidence.Add("private_key:header")
        $best = [Math]::Max($best, 0.99)
        $class = "SECRET"
        $count++
    }

    $apiPatterns = @(
        @{ Name = "aws_access_key"; Regex = "\bAKIA[0-9A-Z]{16}\b"; Exclude = "AKIAIOSFODNN7EXAMPLE" },
        @{ Name = "aws_temp_key"; Regex = "\bASIA[0-9A-Z]{16}\b"; Exclude = "" },
        @{ Name = "stripe_live_key"; Regex = "\b[rs]k_live_[0-9A-Za-z]{24,}\b"; Exclude = "" },
        @{ Name = "github_token"; Regex = "\bgh[pousr]_[A-Za-z0-9]{36,}\b"; Exclude = "ghp_000000000000000000000000000000000000" },
        @{ Name = "slack_token"; Regex = "\bxox[baprs]-[0-9A-Za-z-]{10,}\b"; Exclude = "" },
        @{ Name = "google_api_key"; Regex = "\bAIza[0-9A-Za-z_\-]{35}\b"; Exclude = "" },
        @{ Name = "openai_key"; Regex = "\bsk-[A-Za-z0-9]{32,}\b"; Exclude = "" },
        @{ Name = "jwt"; Regex = "\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"; Exclude = "" }
    )
    foreach ($p in $apiPatterns) {
        $m = [regex]::Match($Text, $p.Regex)
        if (-not $m.Success) { continue }
        if ($p.Exclude -and $m.Value -eq $p.Exclude) { continue }
        if ($m.Value -match "EXAMPLE|example|test_test|your_|xxxx") { continue }
        $validators.Add($p.Name)
        $evidence.Add((Get-Masked -Value $m.Value -Kind $p.Name))
        $best = [Math]::Max($best, 0.96)
        $class = "CREDENTIAL"
        $count++
    }

    $cardRegex = [regex]::Matches($Text, "(?<!\d)(?:\d[ \-]?){13,19}(?!\d)")
    foreach ($m in $cardRegex) {
        $digits = ($m.Value -replace "[^0-9]", "")
        if ($digits.Length -lt 13 -or $digits.Length -gt 19) { continue }
        if (-not (Test-CardIin -Digits $digits)) { continue }
        if (-not (Test-Luhn -Digits $digits)) { continue }
        if (Test-TestCard -Digits $digits) { continue }
        $validators.Add("credit_card")
        $evidence.Add((Get-Masked -Value $digits -Kind "card"))
        $best = [Math]::Max($best, 0.98)
        if ($class -ne "SECRET" -and $class -ne "CREDENTIAL") { $class = "PCI" }
        $count++
        break
    }

    $nikRegex = [regex]::Matches($Text, "(?<!\d)\d{16}(?!\d)")
    foreach ($m in $nikRegex) {
        if (-not (Test-Nik -Digits $m.Value)) { continue }
        $validators.Add("nik")
        $evidence.Add((Get-Masked -Value $m.Value -Kind "nik"))
        $best = [Math]::Max($best, 0.97)
        if ($class -eq "") { $class = "PII" }
        $count++
        break
    }

    $npwp = [regex]::Match($Text, "(?<!\d)\d{2}\.?\d{3}\.?\d{3}\.?\d-?\d{3}\.?\d{3}(?!\d)")
    if ($npwp.Success) {
        $validators.Add("npwp")
        $evidence.Add((Get-Masked -Value $npwp.Value -Kind "npwp"))
        $best = [Math]::Max($best, 0.90)
        if ($class -eq "") { $class = "PII" }
        $count++
    }

    $ibanRegex = [regex]::Matches($Text, "\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
    foreach ($m in $ibanRegex) {
        $raw = $m.Value
        $rearranged = $raw.Substring(4) + $raw.Substring(0, 4)
        $numeric = ""
        foreach ($ch in $rearranged.ToCharArray()) {
            if ([char]::IsDigit($ch)) { $numeric += [string]$ch }
            else { $numeric += [string]([int][char]$ch - 55) }
        }
        $rem = 0
        foreach ($ch in $numeric.ToCharArray()) {
            $rem = ($rem * 10 + [int][string]$ch) % 97
        }
        if ($rem -ne 1) { continue }
        $validators.Add("iban")
        $evidence.Add((Get-Masked -Value $raw -Kind "iban"))
        $best = [Math]::Max($best, 0.95)
        if ($class -eq "") { $class = "PII" }
        $count++
        break
    }

    $pwRegex = [regex]::Matches($Text, "(?i)(?:password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*[`"']?([A-Za-z0-9!@#$%^&*_\-+=/.]{12,})")
    foreach ($m in $pwRegex) {
        $value = $m.Groups[1].Value
        if ($value -match "^(?i)(changeme|password|passw0rd|example|sample|your[_-]?|placeholder|dummy|test123|admin123)") { continue }
        if ($value -match "^(\d)\1+$") { continue }
        if ((Get-Entropy -Value $value) -lt 3.2) { continue }
        $validators.Add("password_assignment")
        $evidence.Add("password_assignment:****")
        $best = [Math]::Max($best, 0.90)
        $class = "CREDENTIAL"
        $count++
        break
    }

    $result.Validators = @($validators)
    $result.MatchCount = $count
    $result.Evidence = (($evidence | Select-Object -First 6) -join ",")
    if ($best -gt 0.0) {
        $result.Confidence = [Math]::Round($best, 3)
    }
    if ($class) {
        $result.DataClass = $class
    }
    $strong = $false
    if ($validators.Count -gt 0) {
        if ($best -ge $script:ConfMin) { $strong = $true }
    }
    $result.Verdict = $strong
    return $result
}

function Get-FileSignature {
    param([System.IO.FileInfo]$File)
    return ("{0}:{1}" -f $File.Length, $File.LastWriteTimeUtc.Ticks)
}

function Get-Sha256 {
    param([string]$Path)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $stream = [System.IO.File]::OpenRead($Path)
        $hash = $sha.ComputeHash($stream)
        $stream.Close()
        $sha.Dispose()
        $sb = New-Object System.Text.StringBuilder
        foreach ($b in $hash) { $sb.Append($b.ToString("x2")) | Out-Null }
        return $sb.ToString()
    } catch {
        return ""
    }
}

function Test-Dedup {
    param([string]$Key)
    if ($script:Dedup.ContainsKey($Key)) {
        $ts = [int64]$script:Dedup[$Key]
        $cutoff = (Get-Epoch) - ([int64]$script:Cfg.dedup_hours * 3600)
        if ($ts -ge $cutoff) { return $true }
    }
    return $false
}

function Add-Dedup {
    param([string]$Key)
    $script:Dedup[$Key] = Get-Epoch
    $script:DedupDirty = $true
}

function Save-Dedup {
    if (-not $script:DedupDirty) { return }
    try {
        if (-not (Test-Path -LiteralPath $script:StateDir)) {
            New-Item -ItemType Directory -Path $script:StateDir -Force | Out-Null
        }
        $cutoff = (Get-Epoch) - ([int64]$script:Cfg.dedup_hours * 3600)
        $pruned = @{}
        foreach ($k in $script:Dedup.Keys) {
            if ([int64]$script:Dedup[$k] -ge $cutoff) { $pruned[$k] = $script:Dedup[$k] }
        }
        $script:Dedup = $pruned
        $tmp = $script:DedupPath + ".tmp"
        ($script:Dedup | ConvertTo-Json -Compress -Depth 3) | Set-Content -LiteralPath $tmp -Encoding UTF8
        Move-Item -LiteralPath $tmp -Destination $script:DedupPath -Force
        $script:DedupDirty = $false
    } catch {
        Write-Log "WARN" ("Dedup save failed: {0}" -f $_.Exception.Message)
    }
}

function Load-Dedup {
    if (-not (Test-Path -LiteralPath $script:DedupPath)) { return }
    try {
        $raw = Get-Content -LiteralPath $script:DedupPath -Raw
        if (-not $raw) { return }
        $obj = $raw | ConvertFrom-Json
        foreach ($p in $obj.PSObject.Properties) {
            $script:Dedup[$p.Name] = [int64]$p.Value
        }
    } catch {
        $script:Dedup = @{}
    }
}

function Get-DedupKey {
    param([string]$Policy, [string]$DestType, [string]$Destination, [string]$Path, [string]$Signature)
    $basis = "$Policy|$DestType|$Destination|$Path|$Signature"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($basis))
    $sha.Dispose()
    $sb = New-Object System.Text.StringBuilder
    foreach ($b in $hash) { $sb.Append($b.ToString("x2")) | Out-Null }
    return $sb.ToString()
}

function Get-ActionFor {
    param([string]$DestType)
    if ($script:RuntimeMode -ne "prevent") { return "report" }
    if ($DestType -eq "removable" -and $script:Cfg.usb_write_block) { return "block" }
    if ($DestType -eq "clipboard" -and $script:Cfg.clipboard_block) { return "block" }
    if ($DestType -eq "print" -and $script:Cfg.print_suspend) { return "block" }
    return "report"
}

function New-DlpEvent {
    param(
        $Finding,
        [string]$Policy,
        [string]$DestType,
        [string]$Destination,
        [string]$Path,
        [int64]$Bytes = 0,
        $Playbook = $null
    )
    $severity = "medium"
    if ($Finding.DataClass -eq "SECRET" -or $Finding.DataClass -eq "CREDENTIAL" -or $Finding.DataClass -eq "PCI") {
        $severity = "high"
    }
    if ($DestType -eq "removable" -or $DestType -eq "network" -or $DestType -eq "cloud") {
        if ($Finding.Confidence -ge 0.95) { $severity = "high" }
    }
    $validators = @($Finding.Validators)
    $matchCount = [int]$Finding.MatchCount
    $dataClass = [string]$Finding.DataClass
    if ($null -ne $Playbook) {
        $validators += ("playbook:" + [string]$Playbook.PlaybookName)
        if ([int]$Playbook.MatchCount -gt $matchCount) { $matchCount = [int]$Playbook.MatchCount }
        if (-not $dataClass) { $dataClass = [string]$Playbook.PlaybookLabel }
        if (-not $dataClass) { $dataClass = "PLAYBOOK" }
        $severity = "high"
    }
    $action = Get-ActionFor -DestType $DestType
    if ($null -ne $Playbook -and [string]$Playbook.PlaybookMode -eq "block" -and $script:RuntimeMode -eq "prevent") {
        $action = "block"
    }
    $event = @{
        ts = Get-Epoch
        channel = "endpoint"
        host = $script:HostName
        user = $script:UserName
        policy = $Policy
        action = $action
        severity = $severity
        data_class = $dataClass
        destination = $Destination
        destination_type = $DestType
        path = $Path
        bytes = $Bytes
        confidence = $Finding.Confidence
        validators = @($validators)
        match_count = $matchCount
        evidence = $Finding.Evidence
        agent = "$script:AgentTag/$script:AgentVersion"
        agent_role = $script:Role
    }
    if ($null -ne $Playbook) {
        $event.playbook_id = [int]$Playbook.PlaybookId
        $event.playbook_name = [string]$Playbook.PlaybookName
        $event.playbook_version = [string]$Playbook.PlaybookVersion
        $event.playbook_rule = [string]$Playbook.RuleName
        $event.playbook_match_count = [int]$Playbook.MatchCount
        if ($script:PlaybookVersion) { $event.playbook_config_version = $script:PlaybookVersion }
    }
    return $event
}

function Add-Queue {
    param($Event)
    try {
        if (-not (Test-Path -LiteralPath $script:StateDir)) {
            New-Item -ItemType Directory -Path $script:StateDir -Force | Out-Null
        }
        $line = $Event | ConvertTo-Json -Compress -Depth 5
        Add-Content -LiteralPath $script:QueuePath -Value $line -Encoding UTF8
        $script:QueueCount++
    } catch {
        Write-Log "WARN" ("Queue write failed: {0}" -f $_.Exception.Message)
    }
}

function Send-DlpEvents {
    param([object[]]$Events)
    if ($null -eq $Events -or $Events.Count -eq 0) { return $true }
    $payload = @{
        channel = "endpoint"
        source = $script:AgentTag
        events = @($Events)
    } | ConvertTo-Json -Depth 6 -Compress
    $r = Invoke-CakraJson -Method POST -Path "/api/dlp/ingest" -Json $payload -TimeoutSec 25
    if ($r.ok) {
        return $true
    }
    Write-Log "WARN" ("Ingest failed: status={0} body={1}" -f $r.status, $r.body)
    return $false
}

function Submit-DlpEvent {
    param($Event)
    Add-Queue -Event $Event
    return $true
}

function Get-UserQueuePaths {
    $paths = @()
    try {
        if (Test-Path -LiteralPath $script:UserStateRoot) {
            foreach ($d in @(Get-ChildItem -LiteralPath $script:UserStateRoot -Directory -Force -ErrorAction SilentlyContinue)) {
                $q = Join-Path $d.FullName "queue.jsonl"
                if (Test-Path -LiteralPath $q) { $paths += $q }
            }
        }
    } catch {
    }
    return $paths
}

function Flush-Queue {
    param([string]$Path = "")
    if (-not $Path) { $Path = $script:QueuePath }
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $work = $Path + ".work"
    try {
        if (Test-Path -LiteralPath $work) {
            Remove-Item -LiteralPath $work -Force -ErrorAction SilentlyContinue
        }
        Move-Item -LiteralPath $Path -Destination $work -Force -ErrorAction Stop
    } catch {
        return
    }
    $rawLines = @()
    try {
        $rawLines = @(Get-Content -LiteralPath $work -ErrorAction Stop |
            Where-Object { $_.Trim() })
    } catch {
        Move-Item -LiteralPath $work -Destination $Path -Force -ErrorAction SilentlyContinue
        return
    }
    if ($rawLines.Count -eq 0) {
        Remove-Item -LiteralPath $work -Force -ErrorAction SilentlyContinue
        return
    }
    $maxBytes = [int64]$script:Cfg.queue_max_mb * 1MB
    try {
        if ((Get-Item -LiteralPath $work).Length -gt $maxBytes) {
            $rawLines = @($rawLines | Select-Object -Last 500)
            Write-Log "WARN" "Queue trimmed to last 500 events."
        }
    } catch {
    }
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($line in $rawLines) {
        try { $items.Add(($line | ConvertFrom-Json)) } catch { }
    }
    $pending = New-Object System.Collections.Generic.List[string]
    $sent = 0
    $index = 0
    while ($index -lt $items.Count) {
        $last = [Math]::Min($index + 99, $items.Count - 1)
        $batch = @($items[$index..$last])
        if (Send-DlpEvents -Events $batch) {
            $sent += $batch.Count
            $index += $batch.Count
        } else {
            for ($j = $index; $j -lt $items.Count; $j++) {
                $pending.Add(($items[$j] | ConvertTo-Json -Compress -Depth 5))
            }
            break
        }
    }
    try {
        if ($pending.Count -gt 0) {
            $pending | Add-Content -LiteralPath $Path -Encoding UTF8
        }
        Remove-Item -LiteralPath $work -Force -ErrorAction SilentlyContinue
        if ($Path -eq $script:QueuePath) { $script:QueueCount = $pending.Count }
        Write-Log "INFO" ("Queue flush {0}: sent={1} pending={2}" -f $Path, $sent, $pending.Count)
    } catch {
        Move-Item -LiteralPath $work -Destination $Path -Force -ErrorAction SilentlyContinue
        Write-Log "WARN" ("Queue rewrite failed: {0}" -f $_.Exception.Message)
    }
}

function Scan-FileForDlp {
    param(
        [string]$Path,
        [string]$Policy,
        [string]$DestType,
        [string]$Destination
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    if (Test-PathAllowed -Path $Path) { return }
    $text = Get-FileText -Path $Path
    $sha = Get-Sha256 -Path $Path
    if ($sha) {
        foreach ($allowed in @($script:Cfg.allow_sha256)) {
            if ($allowed -and $allowed.ToLowerInvariant() -eq $sha) { return }
        }
    }
    $fileSize = 0
    try { $fileSize = (Get-Item -LiteralPath $Path -Force).Length } catch { }
    $playbook = Get-PlaybookMatch -Text $text -Path $Path -Sha $sha -Size $fileSize
    if (($null -eq $text -or $text.Length -lt 8) -and $null -eq $playbook) { return }
    $finding = Find-Sensitive -Text ([string]$text)
    if (-not $finding.Verdict -and $null -eq $playbook) { return }
    if (-not $finding.Verdict -and $null -ne $playbook) {
        $finding = [pscustomobject]@{
            Verdict = $true
            DataClass = [string]$playbook.PlaybookLabel
            Confidence = 0.95
            Validators = @("playbook")
            MatchCount = [int]$playbook.MatchCount
            Evidence = [string]$playbook.Evidence
        }
    }
    $signature = ""
    try {
        $signature = Get-FileSignature -File (Get-Item -LiteralPath $Path -Force)
    } catch {
        $signature = [string]$sha
    }
    $key = Get-DedupKey -Policy $Policy -DestType $DestType -Destination $Destination -Path $Path -Signature $signature
    if (Test-Dedup -Key $key) { return }
    Add-Dedup -Key $key
    $bytes = 0
    try { $bytes = (Get-Item -LiteralPath $Path -Force).Length } catch { }
    $event = New-DlpEvent -Finding $finding -Policy $Policy -DestType $DestType -Destination $Destination -Path $Path -Bytes $bytes -Playbook $playbook
    $pbText = ""
    if ($null -ne $playbook) { $pbText = (" playbook={0}/v{1}/{2}" -f $playbook.PlaybookName, $playbook.PlaybookVersion, $playbook.RuleName) }
    Write-Log "WARN" ("DLP hit: policy={0} dest={1} path={2} class={3} conf={4} validators={5}{6}" -f $Policy, $DestType, $Path, $finding.DataClass, $finding.Confidence, ($finding.Validators -join ","), $pbText)
    $null = Submit-DlpEvent -Event $event
}

function Get-DriveFiles {
    param([string]$Drive, [int]$MaxFiles = 400)
    $files = @()
    try {
        $files = @(Get-ChildItem -LiteralPath $Drive -Recurse -File -Force -Depth 4 -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -notmatch '\\System Volume Information\\|\\\$RECYCLE\.BIN\\' } |
            Select-Object -First $MaxFiles)
    } catch {
    }
    return $files
}

function Invoke-RemovableCheck {
    if (-not $script:Cfg.removable_enabled) { return }
    $drives = @()
    try {
        $drives = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DriveType=2" -ErrorAction Stop)
    } catch {
        return
    }
    foreach ($drive in $drives) {
        $id = [string]$drive.DeviceID
        if (-not $script:DriveState.ContainsKey($id)) {
            $state = @{}
            $nowUtc = [DateTime]::UtcNow
            foreach ($f in (Get-DriveFiles -Drive $id)) {
                if (($nowUtc - $f.LastWriteTimeUtc).TotalSeconds -lt 120) { continue }
                $state[$f.FullName] = Get-FileSignature -File $f
            }
            $script:DriveState[$id] = $state
            Write-Log "INFO" ("Removable baseline {0}: {1} files (recent files left for scan)" -f $id, $state.Count)
            continue
        }
        $known = $script:DriveState[$id]
        foreach ($f in (Get-DriveFiles -Drive $id)) {
            $sig = Get-FileSignature -File $f
            if ($known.ContainsKey($f.FullName) -and $known[$f.FullName] -eq $sig) { continue }
            $known[$f.FullName] = $sig
            Scan-FileForDlp -Path $f.FullName -Policy "endpoint-usb-write" -DestType "removable" -Destination $id
        }
    }
    $present = @($drives | ForEach-Object { [string]$_.DeviceID })
    foreach ($key in @($script:DriveState.Keys)) {
        if (-not ($present -contains $key)) {
            $script:DriveState.Remove($key)
        }
    }
}

function Get-ClipboardFilePaths {
    $paths = @()
    try {
        $items = @(Get-Clipboard -Format FileDropList -ErrorAction Stop)
    } catch {
        return @()
    }
    foreach ($item in $items) {
        $path = ""
        if ($item -is [System.IO.FileSystemInfo]) {
            $path = [string]$item.FullName
        } elseif ($null -ne $item -and $null -ne $item.PSObject.Properties["FullName"]) {
            $path = [string]$item.FullName
        } else {
            $path = [string]$item
        }
        if ($path) { $paths += $path }
    }
    return @($paths | Select-Object -Unique)
}

function Get-TextDigest {
    param([string]$Text)
    if (-not $Text) { return "" }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))
    } finally {
        $sha.Dispose()
    }
    $sb = New-Object System.Text.StringBuilder
    foreach ($b in $hash) { $sb.Append($b.ToString("x2")) | Out-Null }
    return $sb.ToString()
}

function Invoke-ClipboardCheck {
    if (-not $script:Cfg.clipboard_enabled) { return }
    if ($script:ClipboardDisabled) { return }

    $files = @(Get-ClipboardFilePaths)
    if ($files.Count -gt 0) {
        $fileDigest = Get-TextDigest -Text (($files | Sort-Object) -join "|")
        if ($fileDigest -ne $script:LastClipFileHash) {
            $script:LastClipFileHash = $fileDigest
            $maxFiles = [int]$script:Cfg.clipboard_file_max
            if ($maxFiles -le 0) { $maxFiles = 50 }
            $seen = 0
            foreach ($item in $files) {
                if ($seen -ge $maxFiles) { break }
                if (Test-Path -LiteralPath $item -PathType Container) {
                    $remaining = $maxFiles - $seen
                    $clipDepth = 3
                    if ($null -ne $script:Cfg -and $script:Cfg.tree_depth) { $clipDepth = [int]$script:Cfg.tree_depth }
                    if ($clipDepth -le 0) { $clipDepth = 3 }
                    foreach ($f in (Get-TreeFiles -Root $item -MaxFiles $remaining -Depth $clipDepth)) {
                        Scan-FileForDlp -Path $f.FullName -Policy "endpoint-clipboard-file" -DestType "clipboard" -Destination "clipboard"
                        $seen++
                        if ($seen -ge $maxFiles) { break }
                    }
                } elseif (Test-Path -LiteralPath $item -PathType Leaf) {
                    Scan-FileForDlp -Path $item -Policy "endpoint-clipboard-file" -DestType "clipboard" -Destination "clipboard"
                    $seen++
                }
            }
            Write-Log "INFO" ("Clipboard file list: {0} path(s), scanned={1}" -f $files.Count, $seen)
        }
    }

    $text = $null
    try {
        $text = Get-Clipboard -Raw -ErrorAction Stop
        $script:ClipboardFailures = 0
    } catch {
        $script:ClipboardFailures++
        if ($script:ClipboardFailures -ge 3) {
            $script:ClipboardDisabled = $true
            Write-Log "WARN" ("Clipboard unavailable (session 0 or no desktop); disabled: {0}" -f $_.Exception.Message)
        }
        return
    }
    if ($null -eq $text) { return }
    $text = [string]$text
    if ($text.Length -lt 12) { return }
    $h = Get-TextDigest -Text $text
    if ($h -eq $script:LastClipHash) { return }
    $script:LastClipHash = $h
    $finding = Find-Sensitive -Text $text
    if (-not $finding.Verdict) { return }
    $key = Get-DedupKey -Policy "endpoint-clipboard" -DestType "clipboard" -Destination "clipboard" -Path "clipboard" -Signature $h
    if (Test-Dedup -Key $key) { return }
    Add-Dedup -Key $key
    $event = New-DlpEvent -Finding $finding -Policy "endpoint-clipboard" -DestType "clipboard" -Destination "clipboard" -Path "clipboard" -Bytes ($text.Length)
    Write-Log "WARN" ("Clipboard DLP hit: class={0} conf={1} validators={2}" -f $finding.DataClass, $finding.Confidence, ($finding.Validators -join ","))
    $null = Submit-DlpEvent -Event $event
    if ($script:RuntimeMode -eq "prevent" -and $script:Cfg.clipboard_block -and $finding.Confidence -ge $script:ConfBlock) {
        try {
            Set-Clipboard -Value "" -ErrorAction Stop
            Write-Log "WARN" "Clipboard cleared by prevent policy."
        } catch {
            Write-Log "WARN" ("Clipboard clear failed: {0}" -f $_.Exception.Message)
        }
    }
}

function Invoke-PrintCheck {
    if (-not $script:Cfg.print_enabled) { return }
    $events = @()
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PrintService/Operational"; Id = 307 } -MaxEvents 20 -ErrorAction Stop)
    } catch {
        if (-not $script:PrintUnavailableLogged) {
            Write-Log "WARN" ("Print event log unavailable: {0}" -f $_.Exception.Message)
            $script:PrintUnavailableLogged = $true
        }
        return
    }
    if ($events.Count -eq 0) { return }
    $maxId = ($events | Measure-Object -Property RecordId -Maximum).Maximum
    if (-not $script:PrintInitialized) {
        $script:LastPrintRecordId = $maxId
        $script:PrintInitialized = $true
        Write-Log "INFO" ("Print baseline record id {0}" -f $maxId)
        return
    }
    foreach ($evt in ($events | Sort-Object RecordId)) {
        if ($evt.RecordId -le $script:LastPrintRecordId) { continue }
        $script:LastPrintRecordId = $evt.RecordId
        $jobId = 0
        $document = ""
        $owner = ""
        $printer = ""
        try {
            if ($evt.Properties.Count -ge 4) {
                $jobId = [int]$evt.Properties[0].Value
                $document = [string]$evt.Properties[1].Value
                $owner = [string]$evt.Properties[2].Value
                $printer = [string]$evt.Properties[3].Value
            }
        } catch {
        }
        if (-not $document) {
            $m = [regex]::Match([string]$evt.Message, "Document \d+, (.+?) owned by (.+?) was printed on printer (.+?) via port")
            if ($m.Success) {
                $document = $m.Groups[1].Value
                $owner = $m.Groups[2].Value
                $printer = $m.Groups[3].Value
            }
        }
        if ($jobId -le 0) { $jobId = [int]$evt.RecordId }
        if ($jobId -le 0) { continue }
        $spool = Join-Path $env:WINDIR ("System32\spool\PRINTERS\{0}.SPL" -f $jobId)
        $finding = $null
        $metadataOnly = $false
        if (Test-Path -LiteralPath $spool) {
            $text = ""
            try {
                $bytes = [System.IO.File]::ReadAllBytes($spool)
                $limit = [Math]::Min($bytes.Length, 2097152)
                $slice = New-Object byte[] $limit
                [Array]::Copy($bytes, $slice, $limit)
                $text = (Get-TextFromBytes -Bytes $slice)
                $text += " " + [System.Text.Encoding]::Unicode.GetString($slice)
                $finding = Find-Sensitive -Text $text
            } catch {
                $finding = $null
            }
        }
        if ($null -eq $finding -or -not $finding.Verdict) {
            $finding = Find-Sensitive -Text ([string]$document)
            $metadataOnly = $true
        }
        if (-not $finding.Verdict) { continue }
        $key = Get-DedupKey -Policy "endpoint-print" -DestType "print" -Destination $printer -Path $document -Signature ([string]$jobId)
        if (Test-Dedup -Key $key) { continue }
        Add-Dedup -Key $key
        $event = New-DlpEvent -Finding $finding -Policy "endpoint-print" -DestType "print" -Destination $printer -Path $document -Bytes 0
        if ($metadataOnly) {
            $event.data_class = "PRINT_METADATA"
            $event.evidence = ("print_document:" + $document)
        }
        Write-Log "WARN" ("Print DLP hit: printer={0} doc={1} class={2} conf={3} metadata={4}" -f $printer, $document, $finding.DataClass, $finding.Confidence, $metadataOnly)
        $null = Submit-DlpEvent -Event $event
        if ($script:RuntimeMode -eq "prevent" -and $script:Cfg.print_suspend -and $finding.Confidence -ge $script:ConfBlock) {
            try {
                Import-Module PrintManagement -ErrorAction Stop
                Suspend-PrintJob -PrinterName $printer -ID $jobId -ErrorAction Stop
                Write-Log "WARN" ("Print job {0} suspended by prevent policy." -f $jobId)
            } catch {
                Write-Log "WARN" ("Print suspend failed: {0}" -f $_.Exception.Message)
            }
        }
    }
}

function Get-CloudPaths {
    $paths = New-Object System.Collections.Generic.List[string]
    foreach ($p in @($script:Cfg.cloud_paths)) {
        if ($p) { $paths.Add([string]$p) }
    }
    $profiles = New-Object System.Collections.Generic.List[string]
    if ($script:Role -eq "machine") {
        $systemDrive = $env:SystemDrive
        if (-not $systemDrive) { $systemDrive = "C:" }
        $usersRoot = $systemDrive.TrimEnd("\") + "\Users"
        try {
            if (Test-Path -LiteralPath $usersRoot) {
                foreach ($d in @(Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction SilentlyContinue)) {
                    $profiles.Add($d.FullName)
                }
            }
        } catch {
        }
    } elseif ($env:USERPROFILE) {
        $profiles.Add($env:USERPROFILE)
    }
    foreach ($envName in @("OneDrive", "OneDriveCommercial", "OneDriveConsumer")) {
        $v = [Environment]::GetEnvironmentVariable($envName)
        if ($v) { $paths.Add($v) }
    }
    foreach ($profile in $profiles) {
        foreach ($name in @("Dropbox", "Google Drive", "Google Drive\My Drive", "iCloudDrive")) {
            $candidate = [System.IO.Path]::Combine($profile, $name)
            try {
                if (Test-Path -LiteralPath $candidate) { $paths.Add($candidate) }
            } catch {
            }
        }
        foreach ($od in @(Get-ChildItem -LiteralPath $profile -Directory -Filter "OneDrive*" -Force -ErrorAction SilentlyContinue)) {
            $paths.Add($od.FullName)
        }
    }
    return @($paths | Select-Object -Unique)
}

function Get-TreeFiles {
    param([string]$Root, [int]$MaxFiles = 0, [int]$Depth = 0)
    if ($MaxFiles -le 0) {
        $MaxFiles = 800
        if ($null -ne $script:Cfg -and $script:Cfg.max_tree_files) { $MaxFiles = [int]$script:Cfg.max_tree_files }
        if ($MaxFiles -le 0) { $MaxFiles = 800 }
    }
    if ($Depth -le 0) {
        $Depth = 5
        if ($null -ne $script:Cfg -and $script:Cfg.tree_depth) { $Depth = [int]$script:Cfg.tree_depth }
        if ($Depth -le 0) { $Depth = 5 }
    }
    $files = @()
    try {
        $files = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Force -Depth $Depth -ErrorAction SilentlyContinue |
            Select-Object -First $MaxFiles)
    } catch {
    }
    return $files
}

function Invoke-CloudCheck {
    if (-not $script:Cfg.cloud_enabled) { return }
    foreach ($root in (Get-CloudPaths)) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        if (-not $script:CloudState.ContainsKey($root)) {
            $state = @{}
            $nowUtc = [DateTime]::UtcNow
            foreach ($f in (Get-TreeFiles -Root $root)) {
                if (($nowUtc - $f.LastWriteTimeUtc).TotalSeconds -lt 120) { continue }
                $state[$f.FullName] = Get-FileSignature -File $f
            }
            $script:CloudState[$root] = $state
            Write-Log "INFO" ("Cloud baseline {0}: {1} files (recent files left for scan)" -f $root, $state.Count)
            continue
        }
        $known = $script:CloudState[$root]
        foreach ($f in (Get-TreeFiles -Root $root)) {
            $sig = Get-FileSignature -File $f
            if ($known.ContainsKey($f.FullName) -and $known[$f.FullName] -eq $sig) { continue }
            $known[$f.FullName] = $sig
            Scan-FileForDlp -Path $f.FullName -Policy "endpoint-cloud-sync" -DestType "cloud" -Destination $root
        }
    }
}

function Get-NetworkRoots {
    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($p in @($script:Cfg.network_paths)) {
        if ($p) { $roots.Add([string]$p) }
    }
    try {
        $drives = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DriveType=4" -ErrorAction Stop)
        foreach ($d in $drives) { $roots.Add([string]$d.DeviceID) }
    } catch {
    }
    $hives = @()
    try {
        if ($script:Role -eq "machine") {
            $hives = @(Get-ChildItem -Path "Registry::HKEY_USERS" -ErrorAction Stop |
                Where-Object { $_.PSChildName -match '^S-1-5-21-' })
        } else {
            $hives = @(Get-Item -Path "Registry::HKEY_CURRENT_USER" -ErrorAction Stop)
        }
    } catch {
    }
    foreach ($hive in $hives) {
        try {
            $netKey = Join-Path $hive.PSPath "Network"
            if (-not (Test-Path -LiteralPath $netKey)) { continue }
            foreach ($entry in @(Get-ChildItem -LiteralPath $netKey -ErrorAction SilentlyContinue)) {
                $remote = (Get-ItemProperty -LiteralPath $entry.PSPath -Name "RemotePath" -ErrorAction SilentlyContinue).RemotePath
                if ($remote) { $roots.Add([string]$remote) }
            }
        } catch {
        }
    }
    return @($roots | Select-Object -Unique)
}

function Invoke-NetworkCheck {
    if (-not $script:Cfg.network_enabled) { return }
    foreach ($root in (Get-NetworkRoots)) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        if (-not $script:NetworkState.ContainsKey($root)) {
            $state = @{}
            $nowUtc = [DateTime]::UtcNow
            foreach ($f in (Get-TreeFiles -Root $root)) {
                if (($nowUtc - $f.LastWriteTimeUtc).TotalSeconds -lt 120) { continue }
                $state[$f.FullName] = Get-FileSignature -File $f
            }
            $script:NetworkState[$root] = $state
            Write-Log "INFO" ("Network baseline {0}: {1} files (recent files left for scan)" -f $root, $state.Count)
            continue
        }
        $known = $script:NetworkState[$root]
        foreach ($f in (Get-TreeFiles -Root $root)) {
            $sig = Get-FileSignature -File $f
            if ($known.ContainsKey($f.FullName) -and $known[$f.FullName] -eq $sig) { continue }
            $known[$f.FullName] = $sig
            Scan-FileForDlp -Path $f.FullName -Policy "endpoint-network-share" -DestType "network" -Destination $root
        }
    }
}

function Invoke-WatchPathCheck {
    foreach ($entry in @($script:Cfg.watch_paths)) {
        $root = ""
        $destType = "network"
        if ($entry -is [string]) {
            $root = [string]$entry
        } else {
            $root = [string]$entry.path
            if ($entry.destination_type) { $destType = [string]$entry.destination_type }
        }
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        if (-not $script:WatchState.ContainsKey($root)) {
            $state = @{}
            $nowUtc = [DateTime]::UtcNow
            foreach ($f in (Get-TreeFiles -Root $root)) {
                if (($nowUtc - $f.LastWriteTimeUtc).TotalSeconds -lt 120) { continue }
                $state[$f.FullName] = Get-FileSignature -File $f
            }
            $script:WatchState[$root] = $state
            Write-Log "INFO" ("Watch baseline {0}: {1} files (recent files left for scan)" -f $root, $state.Count)
            continue
        }
        $known = $script:WatchState[$root]
        foreach ($f in (Get-TreeFiles -Root $root)) {
            $sig = Get-FileSignature -File $f
            if ($known.ContainsKey($f.FullName) -and $known[$f.FullName] -eq $sig) { continue }
            $known[$f.FullName] = $sig
            Scan-FileForDlp -Path $f.FullName -Policy "endpoint-sensitive-path" -DestType $destType -Destination $root
        }
    }
}

function Get-UsbWriteProtect {
    try {
        $path = "HKLM:\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies"
        $item = Get-ItemProperty -Path $path -Name "WriteProtect" -ErrorAction Stop
        return [int]$item.WriteProtect
    } catch {
        return -1
    }
}

function Set-UsbWriteProtect {
    param([bool]$Enabled)
    try {
        $path = "HKLM:\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies"
        if (-not (Test-Path -LiteralPath $path)) {
            New-Item -Path $path -Force | Out-Null
        }
        $value = 0
        if ($Enabled) { $value = 1 }
        Set-ItemProperty -Path $path -Name "WriteProtect" -Value $value -Type DWord -Force
        Write-Log "WARN" ("USB WriteProtect set to {0}." -f $value)
    } catch {
        Write-Log "WARN" ("USB WriteProtect failed: {0}" -f $_.Exception.Message)
    }
}

function Test-SelfTest {
    $cases = @(
        @{ Name = "nik_valid"; Text = "Data nasabah NIK 3201010101900001 atas nama A"; Expect = $true },
        @{ Name = "nik_invalid_date"; Text = "NIK 3201019902990001"; Expect = $false },
        @{ Name = "nik_invalid_prov"; Text = "NIK 9901010101900001"; Expect = $false },
        @{ Name = "card_valid"; Text = "kartu 4532015112830366"; Expect = $true },
        @{ Name = "card_luhn_bad"; Text = "kartu 4532015112830367"; Expect = $false },
        @{ Name = "card_test_number"; Text = "kartu 4111 1111 1111 1111"; Expect = $false },
        @{ Name = "aws_key"; Text = "AKIAABCDEFGHIJKLMNOP"; Expect = $true },
        @{ Name = "aws_example"; Text = "AKIAIOSFODNN7EXAMPLE"; Expect = $false },
        @{ Name = "private_key"; Text = "-----BEGIN RSA PRIVATE KEY-----"; Expect = $true },
        @{ Name = "banner"; Text = "RAHASIA`nLaporan internal"; Expect = $true },
        @{ Name = "email_only"; Text = "hubungi budi@example.com"; Expect = $false },
        @{ Name = "password_weak"; Text = "password: changeme"; Expect = $false },
        @{ Name = "password_strong"; Text = "password: Xk9#mQ2!vL7@pR4z"; Expect = $true },
        @{ Name = "npwp"; Text = "NPWP 09.254.294.3-407.000"; Expect = $true },
        @{ Name = "jwt"; Text = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"; Expect = $true }
    )
    $failed = 0
    Write-Host "Cakra DLP classifier self-test"
    foreach ($case in $cases) {
        $finding = Find-Sensitive -Text $case.Text
        $got = [bool]$finding.Verdict
        $want = [bool]$case.Expect
        if ($got -eq $want) {
            Write-Host ("PASS {0,-20} verdict={1} conf={2} class={3}" -f $case.Name, $got, $finding.Confidence, $finding.DataClass)
        } else {
            $failed++
            Write-Host ("FAIL {0,-20} want={1} got={2} conf={3} validators={4}" -f $case.Name, $want, $got, $finding.Confidence, ($finding.Validators -join ","))
        }
    }
    Write-Host ("`n{0} failed" -f $failed)
    if ($failed -eq 0) { return 0 }
    return 1
}

function Test-OneFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Host ("File not found: {0}" -f $Path)
        return 1
    }
    $text = Get-FileText -Path $Path
    if ($null -eq $text) {
        Write-Host "File type not scanned or unreadable."
        return 1
    }
    $finding = Find-Sensitive -Text $text
    $out = [pscustomobject]@{
        path = $Path
        verdict = $finding.Verdict
        data_class = $finding.DataClass
        confidence = $finding.Confidence
        validators = @($finding.Validators)
        match_count = $finding.MatchCount
        evidence = $finding.Evidence
    }
    Write-Host ($out | ConvertTo-Json -Depth 4)
    if ($finding.Verdict) { return 0 }
    return 2
}

function Show-Status {
    Write-Host "Cakra DLP Agent $script:AgentVersion"
    Write-Host ("Config: {0}" -f $ConfigPath)
    try {
        $cfg = Import-AgentConfig
        Write-Host ("Panel: {0}" -f $cfg.panel_url)
        Write-Host ("Tenant: {0}  Mode(local): {1}" -f $cfg.tenant, $cfg.mode)
        Write-Host ("Token set: {0}" -f ([bool]($cfg.dlp_token)))
    } catch {
        Write-Host ("Config error: {0}" -f $_.Exception.Message)
    }
    $task = Get-ScheduledTask -TaskName "CakraDlpAgent" -ErrorAction SilentlyContinue
    if ($task) {
        Write-Host ("Task: {0}  State: {1}" -f $task.TaskName, $task.State)
    } else {
        Write-Host "Task: not installed"
    }
    $proc = Get-Process -Name "powershell" -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.MainWindowTitle -eq "" }
    Write-Host ("Queue file: {0} exists={1}" -f $script:QueuePath, (Test-Path -LiteralPath $script:QueuePath))
    if (Test-Path -LiteralPath $script:LogPath) {
        Write-Host "Last log lines:"
        Get-Content -LiteralPath $script:LogPath -Tail 10 | ForEach-Object { Write-Host ("  " + $_) }
    }
}

function Invoke-AgentLoop {
    $mutex = $null
    $acquired = $false
    try {
        $mutex = New-Object System.Threading.Mutex($false, $script:MutexName)
    } catch {
        $detail = $_.Exception.Message
        if ($null -ne $_.Exception.InnerException) { $detail = $_.Exception.InnerException.Message }
        Write-Log "WARN" ("Cannot open mutex {0} ({1}); another agent instance is probably running under a different account. Exiting." -f $script:MutexName, $detail)
        return
    }
    try {
        $acquired = $mutex.WaitOne(0, $false)
    } catch [System.Threading.AbandonedMutexException] {
        $acquired = $true
    }
    if (-not $acquired) {
        Write-Log "WARN" "Another agent instance is running; exiting."
        try { $mutex.Dispose() } catch { }
        return
    }
    try {
        $script:Cfg = Import-AgentConfig
        if ($script:Role -eq "machine") { Initialize-Tls -Config $script:Cfg }
        $script:RuntimeMode = [string]$script:Cfg.mode
        Load-Dedup
        Load-PlaybookCache
        Update-PanelConfig
        if ($script:RuntimeMode -eq "prevent" -and $script:Cfg.usb_write_block) {
            $script:UsbOriginalProtect = Get-UsbWriteProtect
            Set-UsbWriteProtect -Enabled $true
            $script:UsbProtectSetByAgent = $true
        }
        Write-Log "INFO" ("Agent started: host={0} user={1} mode={2} role={3}" -f $script:HostName, $script:UserName, $script:RuntimeMode, $script:Role)

        $next = @{
            config = [DateTime]::UtcNow
            clipboard = [DateTime]::UtcNow
            removable = [DateTime]::UtcNow
            print = [DateTime]::UtcNow
            cloud = [DateTime]::UtcNow
            network = [DateTime]::UtcNow
            watch = [DateTime]::UtcNow
            flush = [DateTime]::UtcNow
            dedup = [DateTime]::UtcNow
        }
        $iterations = 0
        while (-not $script:StopRequested) {
            $now = [DateTime]::UtcNow
            if ($now -ge $next.config) {
                Update-PanelConfig
                if ($script:RuntimeMode -ne "prevent" -and $script:UsbProtectSetByAgent) {
                    $restore = 0
                    if ($script:UsbOriginalProtect -eq 1) { $restore = 1 }
                    Set-UsbWriteProtect -Enabled ([bool]$restore)
                    $script:UsbProtectSetByAgent = $false
                }
                $next.config = $now.AddSeconds([int]$script:Cfg.poll_seconds)
            }
            if ($script:Role -eq "user" -and $now -ge $next.clipboard) {
                try { Invoke-ClipboardCheck } catch { Write-Log "WARN" ("clipboard: {0}" -f $_.Exception.Message) }
                $next.clipboard = $now.AddSeconds(2)
            }
            if ($script:Role -eq "machine") {
                if ($now -ge $next.removable) {
                    try { Invoke-RemovableCheck } catch { Write-Log "WARN" ("removable: {0}" -f $_.Exception.Message) }
                    $next.removable = $now.AddSeconds(5)
                }
                if ($now -ge $next.print) {
                    try { Invoke-PrintCheck } catch { Write-Log "WARN" ("print: {0}" -f $_.Exception.Message) }
                    $next.print = $now.AddSeconds(5)
                }
            }
            if ($now -ge $next.network) {
                try { Invoke-NetworkCheck } catch { Write-Log "WARN" ("network: {0}" -f $_.Exception.Message) }
                $next.network = $now.AddSeconds(20)
            }
            if ($now -ge $next.cloud) {
                try { Invoke-CloudCheck } catch { Write-Log "WARN" ("cloud: {0}" -f $_.Exception.Message) }
                $next.cloud = $now.AddSeconds(20)
            }
            if ($now -ge $next.watch) {
                try { Invoke-WatchPathCheck } catch { Write-Log "WARN" ("watch: {0}" -f $_.Exception.Message) }
                $next.watch = $now.AddSeconds(30)
            }
            if ($script:Role -eq "machine" -and $now -ge $next.flush) {
                try {
                    Flush-Queue
                    foreach ($q in (Get-UserQueuePaths)) { Flush-Queue -Path $q }
                } catch {
                    Write-Log "WARN" ("flush: {0}" -f $_.Exception.Message)
                }
                $next.flush = $now.AddSeconds(30)
            }
            if ($now -ge $next.dedup) {
                Save-Dedup
                $next.dedup = $now.AddSeconds(60)
            }
            $iterations++
            if ($Once -and $iterations -ge 2) { break }
            Start-Sleep -Milliseconds 500
        }
        Save-Dedup
        if ($script:Role -eq "machine") {
            Flush-Queue
            foreach ($q in (Get-UserQueuePaths)) { Flush-Queue -Path $q }
        }
        Write-Log "INFO" "Agent stopped."
    } finally {
        if ($acquired) {
            try { $mutex.ReleaseMutex() } catch { }
        }
        $mutex.Dispose()
    }
}

try {
    if ($SelfTest) {
        exit (Test-SelfTest)
    }
    if ($TestFile) {
        $script:Cfg = Get-DefaultConfig
        if (Test-Path -LiteralPath $ConfigPath) {
            $script:Cfg = Import-AgentConfig
        }
        exit (Test-OneFile -Path $TestFile)
    }
    if ($Status) {
        Show-Status
        exit 0
    }
    Invoke-AgentLoop
    exit 0
} catch {
    Write-Log "ERROR" ("Fatal: {0}" -f $_.Exception.Message)
    Write-Log "ERROR" ("Stack: {0}" -f $_.ScriptStackTrace)
    if (-not $Quiet) {
        Write-Host ("Fatal: {0}" -f $_.Exception.Message)
        Write-Host ("Stack: {0}" -f $_.ScriptStackTrace)
    }
    exit 1
}
