#requires -Version 5.1
<#
End-to-end visibility probe for the Cakra endpoint agent.
Run as Administrator in the interactive user session.

Creates a short-lived file under a watched path, changes the clipboard, starts
notepad, then reads visibility.db through visibility_agent.py. Does not send
anything to the server and does not alter DLP content config.
#>
[CmdletBinding()]
param(
    [string]$AgentRoot = "C:\Program Files\CakraDlpAgent",
    [string]$ConfigPath = "",
    [string]$PythonExe = "",
    [int]$TimeoutSeconds = 90
)

$ErrorActionPreference = "Stop"
function Write-Step($m) { Write-Host "[*] $m" -ForegroundColor Cyan }
function Write-Ok($m)   { Write-Host "[+] $m" -ForegroundColor Green }
function Write-Warn($m) { Write-Host "[!] $m" -ForegroundColor Yellow }
function Write-Err($m)  { Write-Host "[!] $m" -ForegroundColor Red }

if (-not $ConfigPath) { $ConfigPath = Join-Path $AgentRoot "dlp_config.json" }
if (-not (Test-Path -LiteralPath $ConfigPath)) { Write-Err "Config tidak ditemukan: $ConfigPath"; exit 1 }
$cfg = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
if (-not $PythonExe) {
    $py = Get-Command python -ErrorAction SilentlyContinue
    if ($py) { $PythonExe = $py.Source }
    else {
        $py = Get-Command py -ErrorAction SilentlyContinue
        if ($py) { $PythonExe = $py.Source }
    }
}
if (-not $PythonExe -or -not (Test-Path -LiteralPath $PythonExe)) { Write-Err "Python tidak ditemukan"; exit 1 }
$agent = Join-Path $AgentRoot "visibility_agent.py"
if (-not (Test-Path -LiteralPath $agent)) { Write-Err "visibility_agent.py tidak ada di $AgentRoot"; exit 1 }

function Invoke-VisJson {
    param([string[]]$CliArgs)
    $raw = & $PythonExe $agent --config $ConfigPath @CliArgs 2>&1
    if ($LASTEXITCODE -ne 0) { throw ($raw -join "`n") }
    $text = ($raw | Out-String).Trim()
    $start = $text.IndexOf("{")
    $arr = $text.IndexOf("[")
    if ($start -lt 0 -or ($arr -ge 0 -and $arr -lt $start)) { $start = $arr }
    if ($start -lt 0) { throw "JSON tidak ditemukan: $text" }
    return ($text.Substring($start) | ConvertFrom-Json)
}

$watchRoots = @()
if ($cfg.visibility -and $cfg.visibility.watch_paths) { $watchRoots = @($cfg.visibility.watch_paths) }
if ($watchRoots.Count -eq 0) { $watchRoots = @($cfg.watch_paths) }
$watchRoot = $null
foreach ($w in $watchRoots) {
    $p = if ($w -is [string]) { $w } else { [string]$w.path }
    if ($p -and (Test-Path -LiteralPath $p)) { $watchRoot = $p; break }
}
if (-not $watchRoot) { Write-Err "Tidak ada watch path yang bisa dipakai"; exit 1 }

$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$testDir = Join-Path $watchRoot ("CakraDlpVisTest-" + $stamp)
New-Item -ItemType Directory -Path $testDir -Force | Out-Null
$file = Join-Path $testDir "probe.txt"
$clipText = "cakra-vis-probe-$stamp"
$pass = @()
$fail = @()
$skip = @()

Write-Step "Watch root: $watchRoot"
Write-Step "Test dir   : $testDir"

# --- file create / modify / delete -----------------------------------------
try {
    Set-Content -LiteralPath $file -Value "create $stamp" -Encoding UTF8
    Start-Sleep -Milliseconds 2200
    Add-Content -LiteralPath $file -Value "modify $stamp" -Encoding UTF8
    Start-Sleep -Seconds 5
    Remove-Item -LiteralPath $file -Force
    Write-Step "File probe selesai; menunggu event..."
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $types = @{}
    while ((Get-Date) -lt $deadline) {
        $rows = Invoke-VisJson -CliArgs @("--query", "file.create", "--since-hours", "0.1", "--limit", "50", "--json")
        foreach ($r in @($rows)) { if ($r.path -like "$testDir*") { $types["create"] = $true } }
        $rows = Invoke-VisJson -CliArgs @("--query", "file.modify", "--since-hours", "0.1", "--limit", "50", "--json")
        foreach ($r in @($rows)) { if ($r.path -like "$testDir*") { $types["modify"] = $true } }
        $rows = Invoke-VisJson -CliArgs @("--query", "file.delete", "--since-hours", "0.1", "--limit", "50", "--json")
        foreach ($r in @($rows)) { if ($r.path -like "$testDir*") { $types["delete"] = $true } }
        if ($types["create"] -and $types["modify"] -and $types["delete"]) { break }
        Start-Sleep -Seconds 2
    }
    foreach ($k in @("create", "modify", "delete")) {
        if ($types[$k]) { $pass += "file.$k" } else { $fail += "file.$k" }
    }
    if (-not $types["modify"]) {
        $all = Invoke-VisJson -CliArgs @("--path-like", $testDir, "--since-hours", "1", "--limit", "50", "--json")
        foreach ($r in @($all)) { Write-Warn ("file event: {0} {1}" -f $r.event_type, $r.path) }
    }
} catch {
    $fail += "file probe error: $($_.Exception.Message)"
} finally {
    if (Test-Path -LiteralPath $testDir) { Remove-Item -LiteralPath $testDir -Recurse -Force -ErrorAction SilentlyContinue }
}

# --- clipboard --------------------------------------------------------------
try {
    $mySession = (Get-Process -Id $PID).SessionId
    $visProc = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and $_.CommandLine -match "visibility_agent\.py" } |
        Select-Object -First 1
    $visSession = $null
    if ($visProc) {
        try { $visSession = (Get-Process -Id $visProc.ProcessId).SessionId } catch { }
    }
    if ($null -ne $visSession -and $visSession -ne $mySession) {
        $skip += "clipboard.change (session $mySession vs agent $visSession)"
        Write-Warn "Clipboard dilewati: PowerShell session $mySession, visibility_agent session $visSession."
    } else {
        Set-Clipboard -Value $clipText
        Start-Sleep -Seconds 2
        $rows = Invoke-VisJson -CliArgs @("--query", "clipboard.change", "--since-hours", "0.1", "--limit", "20", "--json")
        if (@($rows).Count -gt 0) {
            $pass += "clipboard.change"
        } else {
            $fail += "clipboard.change"
            $nowClip = ""
            try { $nowClip = Get-Clipboard -Raw } catch { }
            Write-Warn ("Clipboard query kosong; clipboard sekarang: {0}" -f (($nowClip -replace "\r?\n", " ")))
            $all = Invoke-VisJson -CliArgs @("--query", "clipboard.change", "--since-hours", "24", "--limit", "10", "--json")
            Write-Warn ("clipboard.change 24h: {0}" -f @($all).Count)
        }
    }
} catch {
    $fail += "clipboard probe error: $($_.Exception.Message)"
}

# --- process ----------------------------------------------------------------
$proc = $null
try {
    $proc = Start-Process -FilePath "notepad.exe" -PassThru
    Start-Sleep -Seconds 3
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $found = $false
    while ((Get-Date) -lt $deadline) {
        $rows = Invoke-VisJson -CliArgs @("--query", "process.start", "--since-hours", "0.1", "--limit", "100", "--json")
        foreach ($r in @($rows)) {
            if ($r.pid -eq $proc.Id -or ($r.process_name -and $r.process_name -like "notepad*")) { $found = $true; break }
        }
        if ($found) { break }
        Start-Sleep -Seconds 2
    }
    if ($found) { $pass += "process.start" } else { $fail += "process.start" }
} catch {
    $fail += "process probe error: $($_.Exception.Message)"
} finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
}

# --- user activity ----------------------------------------------------------
try {
    Start-Sleep -Seconds 3
    $rows = Invoke-VisJson -CliArgs @("--query", "user.activity", "--since-hours", "0.1", "--limit", "20", "--json")
    if (@($rows).Count -gt 0) { $pass += "user.activity" } else { $fail += "user.activity" }
} catch {
    $fail += "user.activity probe error: $($_.Exception.Message)"
}

# --- summary ---------------------------------------------------------------
Write-Host ""
try {
    $sum = Invoke-VisJson -CliArgs @("--summary", "--json")
    Write-Host ("DB       : {0}" -f $sum.db)
    Write-Host ("Events   : {0}" -f $sum.total_events)
    foreach ($r in @($sum.health)) { Write-Host ("Health   : {0,-10} {1,-10} events={2}" -f $r.collector, $r.state, $r.events) }
} catch {
    Write-Warn "Summary gagal: $($_.Exception.Message)"
}
Write-Host ""
Write-Host ("PASS: " + ($(if ($pass.Count) { $pass -join ", " } else { "-" })))
Write-Host ("FAIL: " + ($(if ($fail.Count) { $fail -join ", " } else { "-" })))
if ($skip.Count) { Write-Host ("SKIP: " + ($skip -join ", ")) }
if ($fail.Count -eq 0) { Write-Ok "VISIBILITY_OK"; exit 0 }
if ($pass.Count -gt 0) { Write-Warn "VISIBILITY_PARTIAL"; exit 2 }
Write-Err "VISIBILITY_FAIL"; exit 1
