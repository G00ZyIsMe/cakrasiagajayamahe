#requires -Version 5.1
<#
Cakra Siaga Endpoint DLP - consent-based remote assist task.

Runs in the logged-in user session. It connects to the panel over WebSocket,
shows a local Accept/Deny prompt with a countdown, and only then accepts
snapshot / process-list / network-connection / chat commands. No shell, no
keyboard/mouse injection, no file transfer, no persistent access.

Install as a per-user logon task (see install.ps1). The machine agent does not
run this task because Session 0 cannot capture the interactive desktop.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = $(if ($env:ProgramData) { $env:ProgramData + "\CakraDlp\config.user.json" } else { "/tmp/cakra-dlp/config.user.json" }),
    [switch]$Once,
    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$script:AgentVersion = "1.2.1"
$script:Root = Split-Path -Parent $ConfigPath
# The task runs as the logged-on (normally non-admin) user. logs\ itself is
# SYSTEM/Administrators only; install.ps1 grants BUILTIN\Users Modify on
# logs\user, so write there (one sub-folder per user, like the DLP user agent).
$script:UserKey = ([string]$env:USERNAME) -replace "[^A-Za-z0-9_.-]", "_"
if (-not $script:UserKey) { $script:UserKey = "default" }
$script:LogDir = Join-Path (Join-Path (Join-Path $script:Root "logs") "user") $script:UserKey
$script:LogPath = Join-Path $script:LogDir "remote-assist.log"
$script:HostName = $env:COMPUTERNAME
$script:UserName = $env:USERNAME
$script:Cfg = $null
$script:Ws = $null
$script:Stop = $false
$script:SessionId = ""
$script:LastPing = [DateTime]::UtcNow
$script:Dialogs = @()
$script:RecvTask = $null
$script:RecvBuf = $null
$script:RecvSeg = $null
$script:RecvMs = $null
$script:LastCloseCode = 0
$script:LastCloseReason = ""
$script:AuthRejected = $false
$script:DuplicateAgent = $false
$script:Mutex = $null
# W29: consent answers given while the socket was down (or whose send failed),
# keyed by session id; delivered after the next hello if still pending.
$script:ConsentAnswers = @{}
$script:HelloSeen = $false
$script:Proxy = $null

function Write-Log {
    param([string]$Level, [string]$Message)
    $line = ""
    try {
        if (-not (Test-Path -LiteralPath $script:LogDir)) {
            New-Item -ItemType Directory -Path $script:LogDir -Force | Out-Null
        }
        $line = "{0} [{1}] {2}" -f ([DateTime]::Now.ToString("yyyy-MM-dd HH:mm:ss")), $Level, $Message
        Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8 -ErrorAction SilentlyContinue
    } catch {
    }
    if (-not $Quiet) { Write-Host $line }
}

function Get-DefaultConfig {
    return @{
        panel_url = "https://157-20-159-35.sslip.io:8443"
        remote_token = ""
        remote_assist_enabled = $true
        # verify_tls is shared with the DLP agent (config written by install.ps1)
        # and is NOT used here: Remote Assist always validates the certificate
        # unless insecure_tls is explicitly true (W15).
        verify_tls = $true
        insecure_tls = $false
        tls_pin_sha256 = ""
        # "" = system proxy (IE/WinINET, then WinHTTP), "direct" = no proxy,
        # otherwise an explicit proxy URL such as http://proxy.corp:8080 (W14).
        proxy_url = ""
        consent_timeout = 60
        tenant = "default"
    }
}

function Import-Config {
    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        throw "Config not found: $ConfigPath"
    }
    $defaults = Get-DefaultConfig
    $loaded = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop | ConvertFrom-Json
    foreach ($key in @($defaults.Keys)) {
        $prop = $loaded.PSObject.Properties[$key]
        if ($null -ne $prop) { $defaults[$key] = $prop.Value }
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

public static class CakraRemoteTls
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
    if (-not ("CakraRemoteTls" -as [type])) {
        Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop | Out-Null
    }
    [CakraRemoteTls]::EnableTls12()
    $insecure = $false
    try { $insecure = [bool]$Config.insecure_tls } catch { $insecure = $false }
    if ($Config.insecure_tls -is [string]) { $insecure = ([string]$Config.insecure_tls) -match "^(?i)(1|true|yes)$" }
    if ($pin.Length -eq 64) {
        [CakraRemoteTls]::Pin($pin)
        Write-Log "INFO" "TLS: certificate pinned (tls_pin_sha256)."
    } elseif ($insecure) {
        [CakraRemoteTls]::TrustAll()
        Write-Log "WARN" "!!!!! TLS CERTIFICATE VERIFICATION IS DISABLED (insecure_tls=true) !!!!!"
        Write-Log "WARN" "!!!!! Anyone on the network path can impersonate the panel and steal the remote token and screenshots. LAB USE ONLY. !!!!!"
    } else {
        # System trust store + hostname check; no callback override (W15).
        Write-Log "INFO" "TLS: certificate verification ON (system trust store)."
        $legacy = $false
        try { $legacy = ($null -ne $Config.verify_tls) -and (-not [bool]$Config.verify_tls) } catch { }
        if ($legacy) {
            Write-Log "INFO" "verify_tls=false in config is ignored by Remote Assist; set insecure_tls=true to disable verification (lab only)."
        }
    }
}

function Get-WinHttpProxy {
    # Machine WinHTTP proxy (netsh winhttp set proxy), read from the registry
    # blob because .NET Framework does not use it. Returns "" when direct.
    try {
        $key = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections"
        $blob = (Get-ItemProperty -LiteralPath $key -Name WinHttpSettings -ErrorAction Stop).WinHttpSettings
        return (ConvertFrom-WinHttpBlob $blob)
    } catch {
        return ""
    }
}

function ConvertFrom-WinHttpBlob {
    # Layout: int32 size, int32 counter, int32 flags (2 = proxy set),
    # int32 proxy length, proxy string (ASCII), int32 bypass length, bypass.
    param([byte[]]$blob)
    try {
        if ($null -eq $blob -or $blob.Length -lt 16) { return "" }
        $flags = [BitConverter]::ToInt32($blob, 8)
        $len = [BitConverter]::ToInt32($blob, 12)
        if (($flags -band 2) -eq 0 -or $len -le 0 -or (16 + $len) -gt $blob.Length) { return "" }
        $server = [System.Text.Encoding]::ASCII.GetString($blob, 16, $len)
        # "proxy:8080" or per-scheme "http=p1:80;https=p2:8080".
        $pick = ""
        foreach ($part in ($server -split ";")) {
            $part = $part.Trim()
            if (-not $part) { continue }
            if ($part -match "^(?i)https=(.+)$") { $pick = $Matches[1]; break }
            if ($part -notmatch "=" -and -not $pick) { $pick = $part }
            if ($part -match "^(?i)http=(.+)$" -and -not $pick) { $pick = $Matches[1] }
        }
        if (-not $pick) { return "" }
        if ($pick -notmatch "^[A-Za-z][A-Za-z0-9+.-]*://") { $pick = "http://" + $pick }
        return $pick
    } catch {
        return ""
    }
}

function Initialize-Proxy {
    # W14: office networks often only allow HTTPS out through a proxy. Resolve
    # it once at startup; the same object is used for every connect.
    param($Config)
    $setting = ""
    if ($Config.proxy_url) { $setting = ([string]$Config.proxy_url).Trim() }
    $panel = [System.Uri]([string]$Config.panel_url)
    if ($setting -match "^(?i)(direct|none|off)$") {
        $script:Proxy = New-Object System.Net.WebProxy
        Write-Log "INFO" "Proxy: none (proxy_url=direct)."
        return
    }
    if ($setting) {
        $p = New-Object System.Net.WebProxy($setting, $true)
        $p.UseDefaultCredentials = $true
        $script:Proxy = $p
        Write-Log "INFO" ("Proxy: explicit {0} (Windows credentials of the logged-on user)." -f $p.Address)
        return
    }
    # System proxy of the logged-on user (IE/WinINET settings, PAC/WPAD).
    try {
        $sys = [System.Net.WebRequest]::GetSystemWebProxy()
        $sys.Credentials = [System.Net.CredentialCache]::DefaultNetworkCredentials
        $via = $sys.GetProxy($panel)
        if ($null -ne $via -and -not $sys.IsBypassed($panel) -and $via.AbsoluteUri -ne $panel.AbsoluteUri) {
            $script:Proxy = $sys
            Write-Log "INFO" ("Proxy: system (IE/WinINET) -> {0}" -f $via.Authority)
            return
        }
    } catch {
        Write-Log "WARN" ("System proxy lookup failed: {0}" -f (Get-RootMessage $_.Exception))
    }
    $wh = Get-WinHttpProxy
    if ($wh) {
        try {
            $p = New-Object System.Net.WebProxy($wh, $true)
            $p.UseDefaultCredentials = $true
            $script:Proxy = $p
            Write-Log "INFO" ("Proxy: WinHTTP (netsh winhttp) -> {0}" -f $p.Address)
            return
        } catch {
            Write-Log "WARN" ("WinHTTP proxy '{0}' unusable: {1}" -f $wh, (Get-RootMessage $_.Exception))
        }
    }
    $script:Proxy = New-Object System.Net.WebProxy
    Write-Log "INFO" "Proxy: none (no system proxy for the panel)."
}

function Get-WsUri {
    $base = ([string]$script:Cfg.panel_url).TrimEnd("/")
    if ($base.StartsWith("https://")) {
        $base = "wss://" + $base.Substring(8)
    } elseif ($base.StartsWith("http://")) {
        $base = "ws://" + $base.Substring(7)
    }
    # C2/W18: the token travels in the Authorization header, never in the URL
    # (URLs end up in proxy and access logs).
    return "$base/ws/dlp/remote/agent"
}

function Stop-BrokenSocket {
    # Abort (not Close: the close handshake would queue behind the stuck send).
    # State becomes Aborted, so the main loop breaks out and reconnects, and no
    # further SendAsync runs on this socket while the old one is pending (W13).
    param([string]$Why)
    Write-Log "WARN" ("WebSocket aborted: {0}; reconnecting." -f $Why)
    if ($null -ne $script:Ws) {
        try { $script:Ws.Abort() } catch { }
    }
}

function Send-Json {
    param($Message)
    if ($null -eq $script:Ws -or $script:Ws.State -ne [System.Net.WebSockets.WebSocketState]::Open) { return $false }
    try {
        $json = $Message | ConvertTo-Json -Depth 8 -Compress
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
        $seg = [System.ArraySegment[byte]]::new($bytes)
    } catch {
        Write-Log "WARN" ("Send skipped, message not serializable: {0}" -f (Get-RootMessage $_.Exception))
        return $false
    }
    # 15 s plus ~1 s per 50 KB (slow uplinks, large snapshots), at most 120 s.
    $timeoutMs = [int][Math]::Min(120000, 15000 + [Math]::Floor($bytes.Length / 50))
    try {
        $task = $script:Ws.SendAsync($seg, [System.Net.WebSockets.WebSocketMessageType]::Text, $true,
            [System.Threading.CancellationToken]::None)
        if (-not $task.Wait($timeoutMs)) {
            Stop-BrokenSocket ("send of {0} bytes ({1}) did not finish in {2} ms" -f $bytes.Length, [string]$Message.type, $timeoutMs)
            return $false
        }
        return $true
    } catch {
        Stop-BrokenSocket ("send failed: {0}" -f (Get-RootMessage $_.Exception))
        return $false
    }
}

function Receive-Json {
    # Non-blocking style receive: waits at most $TimeoutMs, then returns $null
    # WITHOUT discarding the pending ReceiveAsync (kept in $script:RecvTask), so
    # the caller can do other work (dialogs, pings) between calls.
    param([int]$TimeoutMs = 500)
    if ($null -eq $script:Ws -or $script:Ws.State -ne [System.Net.WebSockets.WebSocketState]::Open) { return $null }
    try {
        if ($null -eq $script:RecvTask) {
            $script:RecvTask = $script:Ws.ReceiveAsync($script:RecvSeg, [System.Threading.CancellationToken]::None)
        }
        if (-not $script:RecvTask.Wait($TimeoutMs)) { return $null }
        $task = $script:RecvTask
        $script:RecvTask = $null
        $r = $task.Result
        if ($r.MessageType -eq [System.Net.WebSockets.WebSocketMessageType]::Close) {
            $script:LastCloseCode = 0
            try { $script:LastCloseCode = [int]$script:Ws.CloseStatus } catch { }
            $script:LastCloseReason = [string]$script:Ws.CloseStatusDescription
            return $null
        }
        if ($r.Count -gt 0) { $script:RecvMs.Write($script:RecvBuf, 0, $r.Count) }
        if (-not $r.EndOfMessage) { return $null }
        $text = [System.Text.Encoding]::UTF8.GetString($script:RecvMs.ToArray())
        $script:RecvMs.SetLength(0)
        if (-not $text) { return $null }
        return ($text | ConvertFrom-Json)
    } catch {
        Write-Log "WARN" ("Receive failed: {0}" -f (Get-RootMessage $_.Exception))
        $script:RecvTask = $null
        return $null
    }
}

function Get-RootMessage {
    param($Exception)
    $e = $Exception
    while ($null -ne $e.InnerException) { $e = $e.InnerException }
    return [string]$e.Message
}

function Get-Epoch {
    try { return [int64][DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
    catch { return [int64](([DateTime]::UtcNow - [DateTime]"1970-01-01T00:00:00Z").TotalSeconds) }
}

# --- Dialogs -----------------------------------------------------------------
# Windows Forms dialogs run in their own STA runspace/thread so that the socket
# loop keeps reading (and the server keeps getting pongs) while a dialog is open.
# The main thread polls Update-Dialogs for results.

$script:ConsentDialogScript = {
    param($state)
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $state.Result = $false
    $endAt = $state.EndAt
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "Cakra Siaga - Permintaan Remote Assist"
    $form.Width = 560
    $form.Height = 300
    $form.StartPosition = "CenterScreen"
    $form.TopMost = $true
    $form.FormBorderStyle = "FixedDialog"
    $form.MaximizeBox = $false
    $form.MinimizeBox = $false
    $form.BackColor = [System.Drawing.Color]::FromArgb(18, 24, 38)
    $form.ForeColor = [System.Drawing.Color]::White

    $label = New-Object System.Windows.Forms.Label
    $label.Left = 20
    $label.Top = 18
    $label.Width = 510
    $label.Height = 150
    $label.Font = New-Object System.Drawing.Font("Segoe UI", 10)
    $label.Text = "Operator " + $state.Actor + " meminta remote assist.`n`nTujuan: " + $state.Purpose + "`n`nYang diizinkan: screenshot, daftar proses, koneksi jaringan, chat, terminate. Tidak ada shell, keyboard/mouse, atau transfer file.`n`nSetujui? Menutup jendela = menolak."
    $form.Controls.Add($label)

    $countdown = New-Object System.Windows.Forms.Label
    $countdown.Left = 20
    $countdown.Top = 172
    $countdown.Width = 510
    $countdown.Height = 24
    $countdown.Font = New-Object System.Drawing.Font("Segoe UI", 10, [System.Drawing.FontStyle]::Bold)
    $left0 = [int][Math]::Ceiling(($endAt - [DateTime]::UtcNow).TotalSeconds)
    $countdown.Text = "Waktu tersisa: $left0 detik"
    $form.Controls.Add($countdown)

    $accept = New-Object System.Windows.Forms.Button
    $accept.Text = "Setujui"
    $accept.Left = 300
    $accept.Top = 210
    $accept.Width = 100
    $accept.Height = 34
    $form.Controls.Add($accept)

    $deny = New-Object System.Windows.Forms.Button
    $deny.Text = "Tolak"
    $deny.Left = 420
    $deny.Top = 210
    $deny.Width = 100
    $deny.Height = 34
    $form.Controls.Add($deny)

    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 500
    $timer.Add_Tick({
        if ($state.Cancel) { $timer.Stop(); $form.Close(); return }
        $left = [int][Math]::Ceiling(($endAt - [DateTime]::UtcNow).TotalSeconds)
        if ($left -le 0) {
            $state.TimedOut = $true
            $timer.Stop()
            $form.Close()
        } else {
            $countdown.Text = "Waktu tersisa: $left detik"
        }
    }.GetNewClosure())
    $accept.Add_Click({ $state.Result = $true; $timer.Stop(); $form.Close() }.GetNewClosure())
    $deny.Add_Click({ $state.Result = $false; $timer.Stop(); $form.Close() }.GetNewClosure())
    $form.Add_Shown({ $timer.Start() }.GetNewClosure())
    [void]$form.ShowDialog()
    $timer.Dispose()
    $form.Dispose()
}

$script:ChatDialogScript = {
    param($state)
    Add-Type -AssemblyName System.Windows.Forms
    $owner = $null
    try {
        $owner = New-Object System.Windows.Forms.Form
        $owner.TopMost = $true
        $owner.ShowInTaskbar = $false
        [void][System.Windows.Forms.MessageBox]::Show($owner, [string]$state.Text, "Pesan operator (remote assist)",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Information)
    } catch {
        [void][System.Windows.Forms.MessageBox]::Show([string]$state.Text, "Pesan operator (remote assist)")
    } finally {
        if ($null -ne $owner) { $owner.Dispose() }
    }
}

function Start-DialogRunspace {
    param([scriptblock]$Script, $State)
    $rs = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace()
    $rs.ApartmentState = [System.Threading.ApartmentState]::STA
    $rs.ThreadOptions = [System.Management.Automation.Runspaces.PSThreadOptions]::ReuseThread
    $rs.Open()
    $ps = [System.Management.Automation.PowerShell]::Create()
    $ps.Runspace = $rs
    [void]$ps.AddScript($Script.ToString()).AddArgument($State)
    $handle = $ps.BeginInvoke()
    return @{ Ps = $ps; Rs = $rs; Handle = $handle }
}

function Close-DialogRunspace {
    param($Dialog)
    try { $Dialog.Ps.Dispose() } catch { }
    try { $Dialog.Rs.Dispose() } catch { }
}

function Get-SessionIdOf {
    param($Request)
    $sid = ""
    if ($Request.PSObject.Properties["session_id"]) { $sid = [string]$Request.session_id }
    if (-not $sid -and $Request.PSObject.Properties["id"]) { $sid = [string]$Request.id }
    return $sid
}

function Show-Consent {
    # Starts the consent dialog in the background; the answer is sent from
    # Update-Dialogs when the user clicks (or the countdown ends).
    param($Request)
    $sid = Get-SessionIdOf $Request
    # W29: one dialog per session. A dialog stays in $script:Dialogs until
    # Update-Dialogs harvests it (also when it already finished), so a re-sent
    # request (hello after reconnect, duplicate consent_request) never opens a
    # second dialog for the same session.
    foreach ($d in @($script:Dialogs)) {
        if ($d.Kind -eq "consent" -and $d.SessionId -eq $sid) { return }
    }
    Remove-ExpiredConsents
    if ($sid -and $script:ConsentAnswers.ContainsKey($sid)) {
        # Already answered (maybe while disconnected): deliver that answer if
        # it has not gone out yet, never ask the user twice.
        Send-QueuedConsent -SessionId $sid
        return
    }
    if (-not [Environment]::UserInteractive) {
        Write-Log "WARN" "Non-interactive session; denying consent."
        $null = Send-Consent -Request $Request -Accept $false
        return
    }
    $actor = [string]$Request.actor
    $purpose = [string]$Request.purpose
    if (-not $purpose) { $purpose = "(tanpa keterangan)" }
    $seconds = 60
    if ($Request.PSObject.Properties["deadline"]) { $seconds = [int]$Request.deadline - [int](Get-Epoch) }
    if ($seconds -le 0) { $seconds = 60 }
    $state = [hashtable]::Synchronized(@{
        Cancel = $false; Result = $false; TimedOut = $false; Actor = $actor; Purpose = $purpose
        EndAt = [DateTime]::UtcNow.AddSeconds($seconds)
    })
    try {
        $d = Start-DialogRunspace -Script $script:ConsentDialogScript -State $state
        $d.Kind = "consent"
        $d.SessionId = $sid
        $d.State = $state
        $d.Request = $Request
        $script:Dialogs = @($script:Dialogs) + @($d)
    } catch {
        Write-Log "WARN" ("Consent UI failed: {0}" -f $_.Exception.Message)
        $null = Send-Consent -Request $Request -Accept $false
    }
}

function Show-Chat {
    param($Request)
    $text = [string]$Request.text
    if (-not $text) { return }
    $open = @(@($script:Dialogs) | Where-Object { $_.Kind -eq "chat" -and -not $_.Handle.IsCompleted })
    if ($open.Count -ge 5) {
        Write-Log "INFO" ("Chat (too many open dialogs): {0}" -f $text)
        return
    }
    try {
        $state = @{ Text = $text }
        $d = Start-DialogRunspace -Script $script:ChatDialogScript -State $state
        $d.Kind = "chat"
        $d.SessionId = ""
        $d.State = $state
        $d.Request = $Request
        $script:Dialogs = @($script:Dialogs) + @($d)
    } catch {
        Write-Log "INFO" ("Chat: {0}" -f $text)
    }
}

function Update-Dialogs {
    # Called from the main loop: harvest finished dialogs, send consent answers.
    $remaining = @()
    foreach ($d in @($script:Dialogs)) {
        if (-not $d.Handle.IsCompleted) { $remaining += $d; continue }
        try { [void]$d.Ps.EndInvoke($d.Handle) } catch {
            Write-Log "WARN" ("Dialog error: {0}" -f (Get-RootMessage $_.Exception))
        }
        Close-DialogRunspace -Dialog $d
        if ($d.Kind -eq "consent") {
            if ($d.State.Cancel) {
                Write-Log "INFO" ("Consent dialog cancelled: session={0}" -f $d.SessionId)
            } elseif ([bool]$d.State.TimedOut -and -not (Test-Online)) {
                # Countdown ran out while offline: the server expires it anyway.
                Write-Log "INFO" ("Consent timed out while disconnected: session={0}" -f $d.SessionId)
            } elseif (-not $d.SessionId) {
                $null = Send-Consent -Request $d.Request -Accept ([bool]$d.State.Result)
            } else {
                # Keep the answer until the server confirms it no longer waits
                # for it (W29): sent now when online, else after the next hello.
                $script:ConsentAnswers[$d.SessionId] = @{
                    Request = $d.Request
                    Accept = [bool]$d.State.Result
                    Until = ([DateTime]$d.State.EndAt).AddSeconds(60)
                    Sent = $false
                }
                if (Test-Online) {
                    Send-QueuedConsent -SessionId $d.SessionId
                } else {
                    Write-Log "INFO" ("Consent answer kept until reconnect: session={0} accept={1}" -f $d.SessionId, [bool]$d.State.Result)
                }
            }
        }
    }
    $script:Dialogs = $remaining
}

function Test-Online {
    # Connected AND the server's hello (with the pending list) was processed.
    return ($script:HelloSeen -and $null -ne $script:Ws -and
        $script:Ws.State -eq [System.Net.WebSockets.WebSocketState]::Open)
}

function Remove-ExpiredConsents {
    $now = [DateTime]::UtcNow
    foreach ($sid in @($script:ConsentAnswers.Keys)) {
        if ($now -gt $script:ConsentAnswers[$sid].Until) { $script:ConsentAnswers.Remove($sid) }
    }
}

function Send-QueuedConsent {
    param([string]$SessionId, [switch]$Force)
    if (-not $script:ConsentAnswers.ContainsKey($SessionId)) { return }
    $a = $script:ConsentAnswers[$SessionId]
    if ([DateTime]::UtcNow -gt $a.Until) {
        $script:ConsentAnswers.Remove($SessionId)
        Write-Log "INFO" ("Kept consent answer expired, dropped: session={0}" -f $SessionId)
        return
    }
    if ($a.Sent -and -not $Force) { return }
    if (-not (Test-Online)) { return }
    if (Send-Consent -Request $a.Request -Accept ([bool]$a.Accept)) {
        $a.Sent = $true
    }
}

function Sync-QueuedConsents {
    # After hello: (re)deliver answers whose session the server still lists as
    # pending (also one sent just before a disconnect that never arrived); drop
    # the others (session accepted/expired/closed meanwhile).
    param([string[]]$PendingIds)
    foreach ($sid in @($script:ConsentAnswers.Keys)) {
        if ($PendingIds -contains $sid) {
            Send-QueuedConsent -SessionId $sid -Force
        } else {
            if (-not $script:ConsentAnswers[$sid].Sent) {
                Write-Log "INFO" ("Kept consent answer dropped, session no longer pending: session={0}" -f $sid)
            }
            $script:ConsentAnswers.Remove($sid)
        }
    }
}

function Stop-ConsentDialogs {
    # Cancel open consent dialogs (all, or only those of one session).
    param([string]$SessionId = "")
    foreach ($d in @($script:Dialogs)) {
        if ($d.Kind -ne "consent") { continue }
        if ($SessionId -and $d.SessionId -ne $SessionId) { continue }
        $d.State.Cancel = $true
    }
    if ($SessionId) {
        $script:ConsentAnswers.Remove($SessionId)
    } else {
        $script:ConsentAnswers.Clear()
    }
}

function Send-Consent {
    param($Request, [bool]$Accept)
    $decision = "deny"
    if ($Accept) { $decision = "accept" }
    $sid = [string]$Request.session_id
    if (-not $sid -and $Request.PSObject.Properties["id"]) { $sid = [string]$Request.id }
    $ok = Send-Json @{
        type = "consent"
        session_id = $sid
        decision = $decision
        user = $script:UserName
    }
    if ($ok) {
        Write-Log "INFO" ("Consent {0} sent: session={1}" -f $decision, $sid)
    } else {
        Write-Log "WARN" ("Consent {0} NOT sent (socket down): session={1}" -f $decision, $sid)
    }
    return [bool]$ok
}

function Capture-Screen {
    # Format "jpeg": quality 20-90, optional downscale to $MaxWidth (frame).
    # Snapshot = JPEG quality 90, full virtual screen, no downscale (C1/W25).
    # Format "png": lossless (kept for diagnostics; no longer used).
    param([int]$Quality = 60, [string]$Format = "jpeg", [int]$MaxWidth = 0)
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    if ($Quality -lt 20) { $Quality = 20 }
    if ($Quality -gt 90) { $Quality = 90 }
    $bounds = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object System.Drawing.Bitmap $bounds.Width, $bounds.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $out = $bmp
    $small = $null
    $ms = $null
    $ep = $null
    try {
        $g.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
        if ($MaxWidth -gt 0 -and $bmp.Width -gt $MaxWidth) {
            $newH = [int][Math]::Max(1, [Math]::Round($bmp.Height * $MaxWidth / $bmp.Width))
            $small = New-Object System.Drawing.Bitmap $MaxWidth, $newH
            $g2 = [System.Drawing.Graphics]::FromImage($small)
            try {
                $g2.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBilinear
                $g2.DrawImage($bmp, 0, 0, $MaxWidth, $newH)
            } finally {
                $g2.Dispose()
            }
            $out = $small
        }
        $ms = New-Object System.IO.MemoryStream
        if ($Format -eq "png") {
            $out.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
        } else {
            $codec = [System.Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() |
                Where-Object { $_.MimeType -eq "image/jpeg" } | Select-Object -First 1
            if ($null -eq $codec) {
                $out.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
            } else {
                $ep = New-Object System.Drawing.Imaging.EncoderParameters(1)
                $ep.Param[0] = New-Object System.Drawing.Imaging.EncoderParameter([System.Drawing.Imaging.Encoder]::Quality, [int64]$Quality)
                $out.Save($ms, $codec, $ep)
            }
        }
        return [Convert]::ToBase64String($ms.ToArray())
    } finally {
        if ($null -ne $ep) { $ep.Dispose() }
        if ($null -ne $ms) { $ms.Dispose() }
        if ($null -ne $small) { $small.Dispose() }
        $g.Dispose()
        $bmp.Dispose()
    }
}

function Get-ProcessList {
    $items = @()
    try {
        $items = @(Get-CimInstance Win32_Process -ErrorAction Stop |
            Select-Object ProcessId, ParentProcessId, Name, WorkingSetSize |
            Sort-Object Name)
    } catch {
        $items = @(Get-Process -ErrorAction SilentlyContinue |
            Select-Object Id, ProcessName, WorkingSet64 |
            ForEach-Object { @{ ProcessId = $_.Id; ParentProcessId = 0; Name = $_.ProcessName; WorkingSetSize = $_.WorkingSet64 } })
    }
    return $items
}

function Get-NetworkList {
    try {
        return @(Get-NetTCPConnection -ErrorAction Stop |
            Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess |
            Sort-Object RemoteAddress, RemotePort)
    } catch {
        $out = @()
        foreach ($line in @(netstat -ano -p tcp 2>$null)) {
            if ($line -match "^\s*TCP\s+(\S+):(\d+)\s+(\S+):(\d+)\s+(\S+)\s+(\d+)\s*$") {
                $out += @{
                    LocalAddress = $Matches[1]; LocalPort = [int]$Matches[2]
                    RemoteAddress = $Matches[3]; RemotePort = [int]$Matches[4]
                    State = $Matches[5]; OwningProcess = [int]$Matches[6]
                }
            }
        }
        return $out
    }
}

function Send-Result {
    param([string]$SessionId, [string]$CmdId, [string]$Cmd, [string]$DataB64 = "", $Data = $null, [string]$Error = "")
    $msg = @{
        type = "result"
        session_id = $SessionId
        cmd_id = $CmdId
        cmd = $Cmd
        error = $Error
    }
    if ($DataB64) { $msg.data_b64 = $DataB64 }
    if ($null -ne $Data) { $msg.data = $Data }
    $null = Send-Json $msg
}

function Handle-Message {
    param($Message)
    if ($null -eq $Message) { return }
    $type = [string]$Message.type
    if ($type -eq "hello" -or $type -eq "pending") {
        $pending = @()
        if ($Message.PSObject.Properties["pending"]) { $pending = @($Message.pending) }
        if ($Message.PSObject.Properties["sessions"]) { $pending = @($Message.sessions) }
        $pendingIds = @()
        foreach ($req in $pending) {
            if ($null -eq $req) { continue }
            $pendingIds += (Get-SessionIdOf $req)
        }
        if ($type -eq "hello") {
            # Harvest dialogs closed while offline, then deliver kept answers
            # for sessions the server still has pending (W29).
            # HelloSeen stays false during Update-Dialogs so answers given
            # offline are kept, not sent blindly; Sync then sends only those
            # the server still waits for.
            $script:HelloSeen = $false
            Update-Dialogs
            $script:HelloSeen = $true
            Sync-QueuedConsents -PendingIds $pendingIds
        }
        foreach ($req in $pending) {
            if ($null -eq $req) { continue }
            $sid = ""
            if ($req.PSObject.Properties["session_id"]) { $sid = [string]$req.session_id }
            if (-not $sid -and $req.PSObject.Properties["id"]) { $sid = [string]$req.id }
            $req | Add-Member -NotePropertyName session_id -NotePropertyValue $sid -Force
            if ($req.PSObject.Properties["consent_deadline"] -and -not $req.PSObject.Properties["deadline"]) {
                $req | Add-Member -NotePropertyName deadline -NotePropertyValue $req.consent_deadline -Force
            }
            Show-Consent -Request $req
        }
        return
    }
    if ($type -eq "consent_request") {
        Show-Consent -Request $Message
        return
    }
    if ($type -eq "session_active") {
        $script:SessionId = [string]$Message.session_id
        Write-Log "INFO" ("Session active: {0}" -f $script:SessionId)
        return
    }
    if ($type -eq "session_extended") {
        Write-Log "INFO" ("Session extended: {0}" -f $Message.session_id)
        return
    }
    if ($type -eq "terminate") {
        # The server sends terminate on EVERY session close (timeout, operator,
        # revoke). Only the session ends; the agent stays connected and waits.
        $tsid = ""
        if ($Message.PSObject.Properties["session_id"]) { $tsid = [string]$Message.session_id }
        Write-Log "INFO" ("Session terminated by server: {0}; agent stays connected." -f $tsid)
        Stop-ConsentDialogs -SessionId $tsid
        if (-not $tsid -or $tsid -eq $script:SessionId) { $script:SessionId = "" }
        return
    }
    if ($type -eq "error") {
        $etext = ""
        foreach ($k in @("message", "error", "reason", "detail", "code")) {
            if ($Message.PSObject.Properties[$k]) { $etext += " " + [string]$Message.$k }
        }
        Write-Log "WARN" ("Server error:{0}" -f $etext)
        if (Test-DuplicateText $etext) {
            $script:DuplicateAgent = $true
        } elseif (Test-AuthText $etext) {
            $script:AuthRejected = $true
        }
        return
    }
    if ($type -ne "command") { return }
    $sid = [string]$Message.session_id
    $cmdId = [string]$Message.cmd_id
    $cmd = [string]$Message.cmd
    try {
        if ($cmd -eq "snapshot") {
            # C1/W25: JPEG q90 of the full virtual screen. A multi-MB PNG sent
            # as one WS frame could outlast the server ping timeout or the
            # 16 MiB frame limit on slow uplinks. The server accepts PNG or JPEG.
            $b64 = Capture-Screen -Quality 90 -Format "jpeg"
            Send-Result -SessionId $sid -CmdId $cmdId -Cmd "snapshot" -DataB64 $b64
        } elseif ($cmd -eq "frame") {
            $q = 45
            if ($Message.PSObject.Properties["quality"]) { $q = [int]$Message.quality }
            $b64 = Capture-Screen -Quality $q -Format "jpeg" -MaxWidth 1600
            Send-Result -SessionId $sid -CmdId $cmdId -Cmd "frame" -DataB64 $b64
        } elseif ($cmd -eq "processes") {
            Send-Result -SessionId $sid -CmdId $cmdId -Cmd "processes" -Data (Get-ProcessList)
        } elseif ($cmd -eq "connections") {
            Send-Result -SessionId $sid -CmdId $cmdId -Cmd "connections" -Data (Get-NetworkList)
        } elseif ($cmd -eq "chat") {
            Show-Chat -Request $Message
            Send-Result -SessionId $sid -CmdId $cmdId -Cmd "chat"
        } else {
            Send-Result -SessionId $sid -CmdId $cmdId -Cmd $cmd -Error "perintah tidak didukung"
        }
    } catch {
        Send-Result -SessionId $sid -CmdId $cmdId -Cmd $cmd -Error $_.Exception.Message
    }
}

function Connect-Panel {
    $uri = Get-WsUri
    $ws = New-Object System.Net.WebSockets.ClientWebSocket
    $ws.Options.KeepAliveInterval = [TimeSpan]::FromSeconds(20)
    # C2/W18: token in a header, not in the URL.
    $ws.Options.SetRequestHeader("Authorization", "Bearer " + [string]$script:Cfg.remote_token)
    # The panel shows this computer name; percent-encoded, headers are ASCII.
    $ws.Options.SetRequestHeader("X-Cakra-Host", [System.Uri]::EscapeDataString([string]$script:HostName))
    if ($null -ne $script:Proxy) { $ws.Options.Proxy = $script:Proxy }
    $script:HelloSeen = $false
    $ct = [System.Threading.CancellationToken]::None
    $script:RecvTask = $null
    $script:RecvBuf = New-Object byte[] 65536
    $script:RecvSeg = [System.ArraySegment[byte]]::new($script:RecvBuf)
    $script:RecvMs = New-Object System.IO.MemoryStream
    $script:LastCloseCode = 0
    $script:LastCloseReason = ""
    try {
        if (-not $ws.ConnectAsync([System.Uri]$uri, $ct).Wait(20000)) {
            try { $ws.Abort() } catch { }
            $ws.Dispose()
            throw "Connect timeout (20 s)"
        }
    } catch {
        $ws.Dispose()
        throw
    }
    if ($ws.State -ne [System.Net.WebSockets.WebSocketState]::Open) {
        $ws.Dispose()
        throw "WebSocket tidak terbuka"
    }
    $script:Ws = $ws
    $script:LastPing = [DateTime]::UtcNow
    Write-Log "INFO" ("Connected: {0}" -f $script:Cfg.panel_url)
}

function Test-AuthText {
    param([string]$Text)
    if (-not $Text) { return $false }
    return ($Text -match "\b(401|403|4401)\b" -or $Text -match "(?i)token|unauthori[sz]ed|forbidden")
}

function Test-DuplicateText {
    param([string]$Text)
    if (-not $Text) { return $false }
    return ($Text -match "\b4409\b" -or $Text -match "(?i)duplicate_agent")
}

function Invoke-RemoteLoop {
    $minDelay = 10
    # W30: network errors / 5xx back off 10, 20, 40, 60, 60 ... s (+-20%), so
    # the agent is back within about a minute after a server restart. The long
    # 300 s waits are only for rejections (4401/403, 4409, repeated 4000).
    $netMaxDelay = 60
    $maxDelay = 300
    # 4409 duplicate_agent: another instance (other PC / copied config / other
    # session) uses the same token. Back off long so the two stop kicking each
    # other; reset only after a stable connection.
    $duplicateDelay = 300
    # 4000: this connection was replaced by a newer one for the same token.
    # Slower than a normal reconnect so a flapping pair calms down; doubles on
    # consecutive replacements (45, 90, 180, 300 s).
    $replacedDelay = 45
    $replacedCount = 0
    $delay = $minDelay
    $rng = New-Object System.Random
    while (-not $script:Stop) {
        $script:AuthRejected = $false
        $script:DuplicateAgent = $false
        $gotMsg = $false
        $connectedAt = $null
        $errText = ""
        try {
            Connect-Panel
            $connectedAt = [DateTime]::UtcNow
            while (-not $script:Stop) {
                $msg = Receive-Json -TimeoutMs 500
                Update-Dialogs
                if ($null -ne $msg) {
                    if ([string]$msg.type -ne "error") { $gotMsg = $true }
                    Handle-Message -Message $msg
                    if ($Once) { break }
                }
                if ($script:Ws.State -ne [System.Net.WebSockets.WebSocketState]::Open) { break }
                if (([DateTime]::UtcNow - $script:LastPing).TotalSeconds -ge 25) {
                    $null = Send-Json @{ type = "ping"; ts = [int64](Get-Epoch) }
                    $script:LastPing = [DateTime]::UtcNow
                }
            }
        } catch {
            $errText = Get-RootMessage $_.Exception
        } finally {
            # W29: consent dialogs stay open across a reconnect; the answer is
            # delivered after the next hello if the session is still pending.
            $script:HelloSeen = $false
            if ($null -ne $script:Ws) {
                try { $script:Ws.Dispose() } catch { }
                $script:Ws = $null
            }
            $script:RecvTask = $null
        }
        if ($Once -or $script:Stop) { break }

        $closeCode = $script:LastCloseCode
        $closeReason = [string]$script:LastCloseReason
        if ($closeCode -eq 4409 -or (Test-DuplicateText $closeReason)) {
            $script:DuplicateAgent = $true
        }
        if (-not $script:DuplicateAgent -and ($closeCode -eq 4401 -or $errText -match "\b(401|403)\b")) {
            $script:AuthRejected = $true
        }
        $livedSec = 0
        if ($null -ne $connectedAt) { $livedSec = ([DateTime]::UtcNow - $connectedAt).TotalSeconds }
        $stable = $gotMsg -or $livedSec -ge 30
        # Jitter factor: +-20% normally, +-30% for the duplicate/replaced cases
        # so two instances sharing a token drift apart instead of reconnecting
        # in lock-step.
        $jitter = 0.8 + 0.4 * $rng.NextDouble()
        if ($script:DuplicateAgent) {
            $delay = $duplicateDelay
            $jitter = 0.7 + 0.6 * $rng.NextDouble()
            Write-Log "ERROR" ("Another agent instance is using this token (close {0} {1}); backing off ~{2}s. Use one remote token per PC." -f $closeCode, $closeReason, $delay)
        } elseif ($script:AuthRejected) {
            $delay = $maxDelay
            Write-Log "ERROR" ("Token remote ditolak server (kode {0} {1} {2}); coba lagi dalam ~{3}s. Periksa remote_token di config.user.json." -f $closeCode, $closeReason, $errText, $delay)
        } elseif ($closeCode -eq 4000) {
            # A connection that survived 10+ minutes before being replaced is
            # not flapping: start the escalation over.
            if ($livedSec -ge 600) { $replacedCount = 0 }
            $replacedCount++
            $delay = [Math]::Min($replacedDelay * [Math]::Pow(2, $replacedCount - 1), $maxDelay)
            $jitter = 0.7 + 0.6 * $rng.NextDouble()
            Write-Log "WARN" ("Replaced by a newer connection for this token (close 4000, #{0}); reconnect in ~{1}s. If this repeats, another PC or session uses the same remote token." -f $replacedCount, $delay)
        } else {
            if ($stable) {
                $delay = $minDelay
                $replacedCount = 0
            } else {
                $delay = [Math]::Min($delay * 2, $netMaxDelay)
            }
            if ($errText) { Write-Log "WARN" ("Connection error: {0}" -f $errText) }
            Write-Log "INFO" ("Reconnect dalam ~{0}s (close {1})" -f $delay, $closeCode)
        }
        $sleepMs = [int]($delay * 1000 * $jitter)
        # Sleep in slices so consent dialogs answered while offline are
        # harvested (kept) promptly and their runspaces released.
        $until = [DateTime]::UtcNow.AddMilliseconds($sleepMs)
        while (-not $script:Stop -and [DateTime]::UtcNow -lt $until) {
            Start-Sleep -Milliseconds 500
            Update-Dialogs
        }
    }
}

try {
    $script:Cfg = Import-Config
    if (-not $script:Cfg.remote_assist_enabled) {
        Write-Log "INFO" "Remote assist disabled by config."
        exit 0
    }
    # Single instance per PC (Global\, not Local\): one remote token = one PC,
    # and the task now runs for every logged-on member of BUILTIN\Users. With
    # several interactive sessions (fast user switching, RDS) only the first
    # session runs the agent; another session takes over via the 5-minute
    # repeat trigger once that one logs off. A mutex created by another account
    # cannot be opened by this user (UnauthorizedAccess): treat that as "held".
    $mutexName = "Global\CakraDlpRemoteAssist"
    $acquired = $false
    try {
        $script:Mutex = New-Object System.Threading.Mutex($false, $mutexName)
        try {
            $acquired = $script:Mutex.WaitOne(0, $false)
        } catch [System.Threading.AbandonedMutexException] {
            $acquired = $true
        }
    } catch {
        $detail = Get-RootMessage $_.Exception
        Write-Log "INFO" ("Remote assist mutex {0} is held by another account/session ({1}); exiting." -f $mutexName, $detail)
        exit 0
    }
    if (-not $acquired) {
        Write-Log "INFO" ("Another remote assist instance (any session on this PC) holds {0}; exiting." -f $mutexName)
        exit 0
    }
    if (-not $script:Cfg.remote_token) {
        # W31: do not exit 1 (the task would be restarted every minute and the
        # log filled with Fatal lines). Wait quietly, re-reading the config;
        # start as soon as a token is filled in, exit 0 if disabled.
        Write-Log "WARN" ("remote_token is empty in {0}; Remote Assist idles until it is set (config re-read every 60 s)." -f $ConfigPath)
        while (-not $script:Cfg.remote_token) {
            Start-Sleep -Seconds 60
            try { $script:Cfg = Import-Config } catch { }
            if (-not $script:Cfg.remote_assist_enabled) {
                Write-Log "INFO" "Remote assist disabled by config."
                exit 0
            }
        }
        Write-Log "INFO" "remote_token found in config; starting."
    }
    Write-Log "INFO" ("Remote assist agent {0} starting as {1} (session {2})." -f $script:AgentVersion, $script:UserName, [System.Diagnostics.Process]::GetCurrentProcess().SessionId)
    Initialize-Tls -Config $script:Cfg
    Initialize-Proxy -Config $script:Cfg
    Invoke-RemoteLoop
    exit 0
} catch {
    Write-Log "ERROR" ("Fatal: {0}" -f $_.Exception.Message)
    exit 1
}
