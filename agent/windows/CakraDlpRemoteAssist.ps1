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

$script:AgentVersion = "1.0.0"
$script:Root = Split-Path -Parent $ConfigPath
$script:LogDir = Join-Path $script:Root "logs"
$script:LogPath = Join-Path $script:LogDir "remote-assist.log"
$script:HostName = $env:COMPUTERNAME
$script:UserName = $env:USERNAME
$script:Cfg = $null
$script:Ws = $null
$script:Stop = $false
$script:SessionId = ""
$script:LastPing = [DateTime]::UtcNow
$script:ConsentResult = $false
$script:ConsentSeconds = 60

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
        verify_tls = $false
        tls_pin_sha256 = ""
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
    if ($pin.Length -eq 64) {
        [CakraRemoteTls]::Pin($pin)
    } elseif ($Config.verify_tls) {
        # System trust store; no callback override.
    } else {
        [CakraRemoteTls]::TrustAll()
        Write-Log "WARN" "TLS verification disabled; pin the panel certificate in production."
    }
    [System.Net.WebRequest]::DefaultWebProxy = $null
}

function Get-WsUri {
    $base = ([string]$script:Cfg.panel_url).TrimEnd("/")
    if ($base.StartsWith("https://")) {
        $base = "wss://" + $base.Substring(8)
    } elseif ($base.StartsWith("http://")) {
        $base = "ws://" + $base.Substring(7)
    }
    $token = [System.Uri]::EscapeDataString([string]$script:Cfg.remote_token)
    return "$base/ws/dlp/remote/agent?token=$token"
}

function Send-Json {
    param($Message)
    if ($null -eq $script:Ws -or $script:Ws.State -ne [System.Net.WebSockets.WebSocketState]::Open) { return $false }
    try {
        $json = $Message | ConvertTo-Json -Depth 8 -Compress
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
        $seg = [System.ArraySegment[byte]]::new($bytes)
        $script:Ws.SendAsync($seg, [System.Net.WebSockets.WebSocketMessageType]::Text, $true,
            [System.Threading.CancellationToken]::None).Wait(15000) | Out-Null
        return $true
    } catch {
        Write-Log "WARN" ("Send failed: {0}" -f $_.Exception.Message)
        return $false
    }
}

function Receive-Json {
    param([int]$TimeoutMs = 30000)
    if ($null -eq $script:Ws -or $script:Ws.State -ne [System.Net.WebSockets.WebSocketState]::Open) { return $null }
    $buffer = New-Object byte[] 65536
    $seg = [System.ArraySegment[byte]]::new($buffer)
    $ms = New-Object System.IO.MemoryStream
    try {
        $recv = $script:Ws.ReceiveAsync($seg, [System.Threading.CancellationToken]::None)
        while ($true) {
            $done = [System.Threading.Tasks.Task]::WhenAny($recv, [System.Threading.Tasks.Task]::Delay($TimeoutMs)).Result
            if ($done -ne $recv) {
                # Keep the pending receive alive; a ping does not break it.
                $null = Send-Json @{ type = "ping"; ts = [int64](Get-Epoch) }
                $TimeoutMs = 30000
                continue
            }
            $r = $recv.Result
            if ($r.MessageType -eq [System.Net.WebSockets.WebSocketMessageType]::Close) {
                return $null
            }
            if ($r.Count -gt 0) { $ms.Write($buffer, 0, $r.Count) }
            if ($r.EndOfMessage) { break }
            $recv = $script:Ws.ReceiveAsync($seg, [System.Threading.CancellationToken]::None)
        }
        $text = [System.Text.Encoding]::UTF8.GetString($ms.ToArray())
        if (-not $text) { return $null }
        return ($text | ConvertFrom-Json)
    } catch {
        Write-Log "WARN" ("Receive failed: {0}" -f $_.Exception.Message)
        return $null
    } finally {
        $ms.Dispose()
    }
}

function Get-Epoch {
    try { return [int64][DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
    catch { return [int64](([DateTime]::UtcNow - [DateTime]"1970-01-01T00:00:00Z").TotalSeconds) }
}

function Show-Consent {
    param($Request)
    $script:ConsentResult = $false
    if (-not [Environment]::UserInteractive) {
        Write-Log "WARN" "Non-interactive session; denying consent."
        return $false
    }
    try {
        Add-Type -AssemblyName System.Windows.Forms
        Add-Type -AssemblyName System.Drawing
        $form = New-Object System.Windows.Forms.Form
        $script:ConsentForm = $form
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
        $actor = [string]$Request.actor
        $purpose = [string]$Request.purpose
        if (-not $purpose) { $purpose = "(tanpa keterangan)" }
        $seconds = [int]$Request.deadline - [int](Get-Epoch)
        if ($seconds -le 0) { $seconds = 60 }
        $script:ConsentSeconds = $seconds
        $label.Text = "Operator $actor meminta remote assist.`n`nTujuan: $purpose`n`nYang diizinkan: screenshot, daftar proses, koneksi jaringan, chat, terminate. Tidak ada shell, keyboard/mouse, atau transfer file.`n`nSetujui? Menutup jendela = menolak."
        $form.Controls.Add($label)

        $countdown = New-Object System.Windows.Forms.Label
        $script:ConsentCountdown = $countdown
        $countdown.Left = 20
        $countdown.Top = 172
        $countdown.Width = 510
        $countdown.Height = 24
        $countdown.Font = New-Object System.Drawing.Font("Segoe UI", 10, [System.Drawing.FontStyle]::Bold)
        $countdown.Text = "Waktu tersisa: $script:ConsentSeconds detik"
        $form.Controls.Add($countdown)

        $accept = New-Object System.Windows.Forms.Button
        $accept.Text = "Setujui"
        $accept.Left = 300
        $accept.Top = 210
        $accept.Width = 100
        $accept.Height = 34
        $accept.DialogResult = [System.Windows.Forms.DialogResult]::None
        $form.Controls.Add($accept)

        $deny = New-Object System.Windows.Forms.Button
        $deny.Text = "Tolak"
        $deny.Left = 420
        $deny.Top = 210
        $deny.Width = 100
        $deny.Height = 34
        $form.Controls.Add($deny)

        $timer = New-Object System.Windows.Forms.Timer
        $script:ConsentTimer = $timer
        $timer.Interval = 1000
        $timer.Add_Tick({
            $script:ConsentSeconds--
            if ($script:ConsentSeconds -le 0) {
                $script:ConsentResult = $false
                $script:ConsentTimer.Stop()
                $script:ConsentForm.Close()
            } else {
                $script:ConsentCountdown.Text = "Waktu tersisa: $script:ConsentSeconds detik"
            }
        })
        $accept.Add_Click({ $script:ConsentResult = $true; $script:ConsentTimer.Stop(); $script:ConsentForm.Close() })
        $deny.Add_Click({ $script:ConsentResult = $false; $script:ConsentTimer.Stop(); $script:ConsentForm.Close() })
        $form.Add_Shown({ $script:ConsentTimer.Start() })
        $form.ShowDialog() | Out-Null
        $timer.Dispose()
        $form.Dispose()
        return [bool]$script:ConsentResult
    } catch {
        Write-Log "WARN" ("Consent UI failed: {0}" -f $_.Exception.Message)
        return $false
    }
}

function Send-Consent {
    param($Request, [bool]$Accept)
    $decision = "deny"
    if ($Accept) { $decision = "accept" }
    $sid = [string]$Request.session_id
    if (-not $sid -and $Request.PSObject.Properties["id"]) { $sid = [string]$Request.id }
    $null = Send-Json @{
        type = "consent"
        session_id = $sid
        decision = $decision
        user = $script:UserName
    }
    Write-Log "INFO" ("Consent {0}: session={1}" -f $decision, $sid)
}

function Capture-Screen {
    param([int]$Quality = 60)
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $bounds = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object System.Drawing.Bitmap $bounds.Width, $bounds.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
        $ms = New-Object System.IO.MemoryStream
        try {
            $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
            return [Convert]::ToBase64String($ms.ToArray())
        } finally {
            $ms.Dispose()
        }
    } finally {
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

function Show-Chat {
    param($Request)
    $text = [string]$Request.text
    if (-not $text) { return }
    try {
        Add-Type -AssemblyName System.Windows.Forms
        [System.Windows.Forms.MessageBox]::Show($text, "Pesan operator (remote assist)",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Information) | Out-Null
    } catch {
        Write-Log "INFO" ("Chat: {0}" -f $text)
    }
}

function Handle-Message {
    param($Message)
    if ($null -eq $Message) { return }
    $type = [string]$Message.type
    if ($type -eq "hello" -or $type -eq "pending") {
        $pending = @()
        if ($Message.PSObject.Properties["pending"]) { $pending = @($Message.pending) }
        if ($Message.PSObject.Properties["sessions"]) { $pending = @($Message.sessions) }
        foreach ($req in $pending) {
            $sid = ""
            if ($req.PSObject.Properties["session_id"]) { $sid = [string]$req.session_id }
            if (-not $sid -and $req.PSObject.Properties["id"]) { $sid = [string]$req.id }
            $req | Add-Member -NotePropertyName session_id -NotePropertyValue $sid -Force
            if ($req.PSObject.Properties["consent_deadline"] -and -not $req.PSObject.Properties["deadline"]) {
                $req | Add-Member -NotePropertyName deadline -NotePropertyValue $req.consent_deadline -Force
            }
            $ok = Show-Consent -Request $req
            Send-Consent -Request $req -Accept $ok
        }
        return
    }
    if ($type -eq "consent_request") {
        $ok = Show-Consent -Request $Message
        Send-Consent -Request $Message -Accept $ok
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
        Write-Log "INFO" ("Session terminated by server: {0}" -f $Message.session_id)
        $script:Stop = $true
        return
    }
    if ($type -ne "command") { return }
    $sid = [string]$Message.session_id
    $cmdId = [string]$Message.cmd_id
    $cmd = [string]$Message.cmd
    try {
        if ($cmd -eq "snapshot") {
            $q = 60
            if ($Message.PSObject.Properties["quality"]) { $q = [int]$Message.quality }
            $b64 = Capture-Screen -Quality $q
            Send-Result -SessionId $sid -CmdId $cmdId -Cmd "snapshot" -DataB64 $b64
        } elseif ($cmd -eq "frame") {
            $q = 45
            if ($Message.PSObject.Properties["quality"]) { $q = [int]$Message.quality }
            $b64 = Capture-Screen -Quality $q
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
    $ct = [System.Threading.CancellationToken]::None
    $ws.ConnectAsync([System.Uri]$uri, $ct).Wait(20000) | Out-Null
    if ($ws.State -ne [System.Net.WebSockets.WebSocketState]::Open) {
        throw "WebSocket tidak terbuka"
    }
    $script:Ws = $ws
    $script:LastPing = [DateTime]::UtcNow
    Write-Log "INFO" ("Connected: {0}" -f $script:Cfg.panel_url)
}

function Invoke-RemoteLoop {
    while (-not $script:Stop) {
        try {
            Connect-Panel
            while (-not $script:Stop) {
                $msg = Receive-Json -TimeoutMs 25000
                if ($null -eq $msg) {
                    if ($script:Ws.State -ne [System.Net.WebSockets.WebSocketState]::Open) { break }
                    continue
                }
                Handle-Message -Message $msg
                if ($Once) { break }
            }
        } catch {
            Write-Log "WARN" ("Connection error: {0}" -f $_.Exception.Message)
        } finally {
            if ($null -ne $script:Ws) {
                try { $script:Ws.Dispose() } catch { }
                $script:Ws = $null
            }
        }
        if ($Once -or $script:Stop) { break }
        Start-Sleep -Seconds 10
    }
}

try {
    $script:Cfg = Import-Config
    if (-not $script:Cfg.remote_assist_enabled) {
        Write-Log "INFO" "Remote assist disabled by config."
        exit 0
    }
    if (-not $script:Cfg.remote_token) {
        throw "remote_token kosong di $ConfigPath"
    }
    Initialize-Tls -Config $script:Cfg
    Invoke-RemoteLoop
    exit 0
} catch {
    Write-Log "ERROR" ("Fatal: {0}" -f $_.Exception.Message)
    exit 1
}
