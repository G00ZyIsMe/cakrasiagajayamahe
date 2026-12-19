# Install-PythonAgent.ps1
# =============================================================================
#  Installer agent DLP Python ke endpoint Windows.
#
#  Menyalin agent ke folder target, menulis panel_url + token ke config,
#  memasang dependency, lalu menjalankan DLP lewat Windows service ATAU
#  scheduled task (otomatis: task bila Python berada di profil user, karena
#  LocalSystem tidak bisa membaca Python di %LOCALAPPDATA%).
#
#  Task per-user:
#    - CakraDlpAgentSystem   : daemon DLP (elevated, sesi user)
#    - CakraDlpAgentClipboard: scan cloud/network tiap 5 menit
#    - CakraDlpAgentClipboardWatch: clipboard tiap 2 detik di sesi user (CAKRA-81);
#      dengan -EnablePrevent salinan data sensitif dikosongkan + popup
#    - CakraDlpWatermark     : watermark layar (CAKRA-68, pythonw, sesi user); tampil
#                              hanya bila dinyalakan di panel; dijalankan lagi tiap menit
#    - CakraDlpRemoteAgent   : remote assist (pythonw, sesi user). Setiap sesi
#                              ditanyakan dulu ke pengguna lewat dialog.
#
#  Jalankan di PowerShell sebagai Administrator:
#    .\Install-PythonAgent.ps1 -PanelUrl "https://panel.contoh.id" `
#        -Token "cakra_dlp_..." -RemoteToken "eyJ..."
#
#  Banyak PC sekaligus (CAKRA-91): ganti -Token dengan kode pendaftaran dari panel
#  (Pengaturan > Koneksi > Kode pendaftaran). PC mendaftar sendiri dan menerima
#  token PC-nya (plus token remote bila kode itu mengizinkan):
#    .\Install-PythonAgent.ps1 -PanelUrl "https://panel.contoh.id" -EnrollCode "CKE-..."
#  atau lewat env CAKRA_ENROLL_CODE. Gagal mendaftar = tidak ada yang diubah di PC.
#
#  Opsi:
#    -TargetDir      folder install (default C:\Program Files\CakraDlpAgent)
#    -PythonExe      path python (default: deteksi py -3 / python)
#    -Interval       detik antar scan vektor (default 60)
#    -ConfigRefresh  detik antar sync config server (default 300)
#    -RemoteToken    token agent remote dari panel (Settings/Remote Agents)
#    -TlsPin         SHA-256 sertifikat panel (64 digit hex), untuk panel dengan
#                    sertifikat self-signed. Tanpa pin, sertifikat diperiksa
#                    dengan trust store Windows.
#    -PolicyKeyPin   SHA-256 kunci tanda tangan panel (64 digit hex, lihat
#                    Pengaturan > Kebijakan). Opsional: tanpa pin, agent memakai
#                    kunci dari kebijakan panel pertama yang diterimanya.
#                    TANPA pin agent mempercayai kunci pertama yang datang dari panel
#                    (TOFU); installer menampilkan peringatan. Untuk produksi: isi pin.
#    -AllowInsecure  izinkan PanelUrl http:// (uji lokal saja; tanpa ini ditolak)
#    -RemoteQuality  kualitas JPEG stream remote (default 60)
#
#  Kebijakan DLP (saluran, folder, jenis file, ukuran, interval scan, tujuan
#  prevent/report, sejak 2.6.0 juga pengecualian folder, ambang
#  confidence, mode audit dan fail mode) diatur di panel: Pengaturan > Kebijakan.
#  Agent menariknya sendiri; installer hanya untuk pemasangan pertama, alamat panel,
#  token, pin TLS, scheduled task, dan uninstall.
#    -UseTask        paksa mode scheduled task
#    -UseService     paksa mode Windows service (hanya Python system-wide)
#    -AllowPerUser   tetap pasang walau Python bisa diubah pengguna biasa (mis. di profil
#                    pengguna). Agent lalu berjalan TANPA hak admin: blokir USB tidak jalan.
#                    Tanpa opsi ini installer berhenti sebelum mengubah apa pun.
#    -SkipPanelCheck lewati cek koneksi ke panel (PC disiapkan saat belum ada jaringan)
#    -Uninstall      hentikan + hapus service, task, dan folder. CAKRA-66: wajib
#                    -UninstallCode (atau env CAKRA_UNINSTALL_CODE): kode sekali pakai
#                    dari panel (Pengaturan > Koneksi > token PC > Kode uninstall),
#                    berlaku 24 jam untuk PC ini saja. Diperiksa online ke panel, atau
#                    offline dengan daftar bertanda tangan bila panel tak terjangkau.
#                    Kode salah = tidak ada yang dihapus + alert di panel.
#    -Upgrade        (CAKRA-90) ganti program agent yang sudah terpasang di -TargetDir dengan
#                    isi folder ini: config, token, kunci, state dan task tetap; tidak pernah
#                    mencopot agent. Dipakai task update otomatis CakraDlpUpdate (SYSTEM).
# =============================================================================
[CmdletBinding()]
param(
    [string]$PanelUrl = "",
    [string]$Token = "",
    [string]$TargetDir = "C:\Program Files\CakraDlpAgent",
    [string]$PythonExe = "",
    [int]$Interval = 60,
    [int]$ConfigRefresh = 300,
    [string]$RemoteToken = "",
    [string]$TlsPin = "",
    [string]$PolicyKeyPin = "",
    [int]$RemoteQuality = 60,
    [string[]]$WatchPaths = @(),
    [switch]$AllowInsecure,   # izinkan PanelUrl http:// (hanya uji lokal)
    [switch]$EnablePrevent,
    [switch]$UseTask,
    [switch]$UseService,
    [switch]$AllowPerUser,    # CAKRA-75: setuju agent tanpa hak admin (blokir USB mati)
    [switch]$SkipPanelCheck,  # CAKRA-75: pemasangan tanpa jaringan
    [switch]$Uninstall,
    [string]$UninstallCode = "",  # CAKRA-66: kode uninstall dari panel
    [switch]$Upgrade,             # CAKRA-90: update agen otomatis
    [string]$EnrollCode = ""      # CAKRA-91: kode pendaftaran (pengganti -Token, banyak PC)
)

$ErrorActionPreference = "Stop"
$ServiceName = "DLPAgentService"
$TaskNameSystem = "CakraDlpAgentSystem"
$TaskNameClipboard = "CakraDlpAgentClipboard"
$TaskNameClipboardWatch = "CakraDlpAgentClipboardWatch"
$TaskNameWatermark = "CakraDlpWatermark"
$TaskNameRemote = "CakraDlpRemoteAgent"
$TaskNameVisibility = "CakraDlpVisibility"
$TaskNameVisibilityWatchdog = "CakraDlpVisibility-Watchdog"
$TaskNameOutlook = "CakraDlpOutlookGuard"
$LegacyTaskNames = @("CakraDlpAgentUser")
$TaskNameUpdate = "CakraDlpUpdate"   # CAKRA-90

function Write-Step($msg) { Write-Host "[*] $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "[+] $msg" -ForegroundColor Green }
function Write-Err($msg)  { Write-Host "[!] $msg" -ForegroundColor Red }

# CAKRA-92: seluruh output installer otomatis disimpan ke satu file log, supaya tim
# lapangan cukup mengirim file itu (bukan potongan layar). Folder log hanya untuk
# admin/SYSTEM; baris "Host Application" (bisa memuat -Token) dan nilai token/kode
# dihapus dari file setelah selesai. Disimpan 10 log terakhir.
$InstallLog = ""
function Start-InstallLog {
    $base = if ($env:ProgramData) { Join-Path $env:ProgramData "CakraDlp\logs" } else { "" }
    foreach ($dir in @($base, $env:TEMP)) {
        if (-not $dir) { continue }
        try {
            New-Item -ItemType Directory -Force -Path $dir -ErrorAction Stop | Out-Null
            if ($dir -eq $base) {
                & icacls.exe $dir /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" /Q 2>&1 | Out-Null
                Get-ChildItem -LiteralPath $dir -Filter "install-*.log" -ErrorAction SilentlyContinue |
                    Sort-Object LastWriteTime -Descending | Select-Object -Skip 9 |
                    Remove-Item -Force -ErrorAction SilentlyContinue
            }
            $path = Join-Path $dir ("install-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".log")
            Start-Transcript -LiteralPath $path -Force -ErrorAction Stop | Out-Null
            return $path
        } catch { }
    }
    return ""
}
function Stop-InstallLog {
    if (-not $InstallLog) { return }
    try { Stop-Transcript -ErrorAction Stop | Out-Null } catch { return }
    try {
        $secrets = @($Token, $RemoteToken, $EnrollCode, $UninstallCode, [string]$env:CAKRA_DLP_TOKEN,
                     [string]$env:CAKRA_REMOTE_TOKEN, [string]$env:CAKRA_ENROLL_CODE,
                     [string]$env:CAKRA_UNINSTALL_CODE) | Where-Object { $_ -and $_.Length -ge 6 }
        $lines = Get-Content -LiteralPath $InstallLog -ErrorAction Stop | ForEach-Object {
            $l = [string]$_
            if ($l -match '^\s*Host Application:') { $l = "Host Application: (disembunyikan, bisa memuat token)" }
            foreach ($sv in $secrets) { $l = $l.Replace($sv, "[disembunyikan]") }
            $l
        }
        [System.IO.File]::WriteAllLines($InstallLog, [string[]]$lines, (New-Object System.Text.UTF8Encoding($false)))
    } catch { }
    Write-Host "[i] Log lengkap instalasi: $InstallLog (kirim file ini ke tim Cakra bila ada masalah)" -ForegroundColor Yellow
}
$InstallLog = Start-InstallLog
if ($InstallLog) { Write-Host "[i] Log instalasi: $InstallLog" -ForegroundColor Yellow }
try {

function Invoke-Exe {
    param(
        [Parameter(Mandatory=$true)][string]$FilePath,
        [string]$Arguments = "",
        [switch]$Hidden
    )
    $p = @{
        FilePath = $FilePath
        ArgumentList = $Arguments
        Wait = $true
        PassThru = $true
    }
    if ($Hidden) {
        $p.WindowStyle = "Hidden"
    } else {
        $p.NoNewWindow = $true
    }
    $proc = Start-Process @p
    return $proc.ExitCode
}

# CAKRA-92: jalankan program tanpa menampilkan output; kembalikan exit code dan baris
# terakhir stderr/stdout (untuk satu baris peringatan, bukan dinding ERROR merah).
function Invoke-ExeQuiet {
    param([Parameter(Mandatory=$true)][string]$FilePath, [string]$Arguments = "")
    $o = [System.IO.Path]::GetTempFileName(); $e = [System.IO.Path]::GetTempFileName()
    try {
        $proc = Start-Process -FilePath $FilePath -ArgumentList $Arguments -Wait -PassThru -NoNewWindow `
            -RedirectStandardOutput $o -RedirectStandardError $e
        $last = @(Get-Content -LiteralPath $e -ErrorAction SilentlyContinue | Where-Object { "$_".Trim() } | Select-Object -Last 1)
        if ($last.Count -eq 0) {
            $last = @(Get-Content -LiteralPath $o -ErrorAction SilentlyContinue | Where-Object { "$_".Trim() } | Select-Object -Last 1)
        }
        return @{ Code = $proc.ExitCode; Last = [string]($last -join "") }
    } finally {
        Remove-Item -LiteralPath $o, $e -Force -ErrorAction SilentlyContinue
    }
}

# CAKRA-92/93: mesin YARA opsional, tanpa output pip di layar. yara-python dulu; bila tidak
# ada wheel untuk Python ini (3.14), YARA-X. Gagal keduanya = satu baris kuning.
function Install-YaraEngine {
    param([string]$Python)
    $pyVer = (& $Python -c "import sys;print('%d.%d' % sys.version_info[:2])" 2>$null)
    $yara = Invoke-ExeQuiet -FilePath $Python -Arguments "-m pip install --upgrade --quiet --disable-pip-version-check --only-binary=:all: `"yara-python>=4.3,<5`""
    if ($yara.Code -eq 0) { Write-Ok "yara-python terpasang (aturan YARA aktif)"; return "yara-python" }
    $yx = Invoke-ExeQuiet -FilePath $Python -Arguments "-m pip install --upgrade --quiet --disable-pip-version-check --only-binary=:all: `"yara-x>=1.0,<2`""
    if ($yx.Code -eq 0) {
        Write-Ok "yara-x terpasang untuk Python $pyVer (aturan YARA aktif lewat YARA-X)"
        return "yara-x"
    }
    Write-Host "[~] yara-python dan yara-x tidak terpasang untuk Python $pyVer ($($yx.Last)). Aturan YARA mati; deteksi malware lain tetap jalan." -ForegroundColor Yellow
    return ""
}

# CAKRA-74: sisa instalasi lama (pemilik akun lain, ACE deny, file masih dipakai
# atau delete-pending, folder dengan nama file) membuat salin/baca/tulis gagal
# dengan "Access to the path ... is denied". Pesan galat harus menyebut apa yang
# harus dijalankan, beserta hak akses file itu untuk diagnosis.
function Show-AccessHelp {
    param([string]$Path)
    if (-not $Path) { return }
    Write-Host "    Hak akses saat ini ($Path):" -ForegroundColor Yellow
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($item.PSIsContainer) { Write-Host "      (ini FOLDER, bukan file)" -ForegroundColor Yellow }
    } catch { }
    try { & icacls.exe $Path 2>&1 | ForEach-Object { Write-Host "      $_" } } catch { }
    Write-Host "    Perbaikan manual di PowerShell Administrator, lalu jalankan installer ini lagi:" -ForegroundColor Yellow
    Write-Host "      Get-ScheduledTask -TaskName 'CakraDlp*' | Stop-ScheduledTask"
    Write-Host "      takeown /F `"$Path`" /A"
    Write-Host "      icacls `"$Path`" /reset"
    Write-Host "      Remove-Item -LiteralPath `"$Path`" -Recurse -Force"
    Write-Host "    Bila masih gagal: restart PC (file masih dipakai proses lain), lalu ulangi."
}

# Jalankan $Action; bila gagal (file dipakai / delete-pending) coba lagi beberapa kali.
# Gagal terus = berhenti dengan pesan jelas dan diagnosis hak akses $Path.
function Invoke-FileStep {
    param(
        [Parameter(Mandatory=$true)][string]$What,
        [Parameter(Mandatory=$true)][scriptblock]$Action,
        [string]$Path = "",
        [int]$Tries = 5
    )
    for ($i = 1; $i -le $Tries; $i++) {
        try {
            & $Action
            return
        } catch {
            if ($i -ge $Tries) {
                Write-Err "$What gagal: $($_.Exception.Message)"
                Show-AccessHelp $Path
                exit 1
            }
            Start-Sleep -Seconds $i
        }
    }
}

# Pemilik -> Administrators (takeown memakai hak take-ownership, tidak bergantung ACL
# lama), lalu hapus semua ACE eksplisit (termasuk deny) dan warisi dari folder induk.
function Reset-ItemAccess {
    param([string]$Path)
    $c1 = Invoke-Exe -FilePath "takeown.exe" -Arguments "/F `"$Path`" /A" -Hidden
    $c0 = Invoke-Exe -FilePath "icacls.exe" -Arguments "`"$Path`" /setowner *S-1-5-32-544 /T /C /Q" -Hidden
    if ($c0 -ne 0) { $c1 = $c0 }
    # CAKRA-92: isi folder ikut (/T). Di uji lapangan native\fs_guard.py punya DACL kosong;
    # reset folder saja tidak cukup dan Remove-Item tetap ditolak.
    $c2 = Invoke-Exe -FilePath "icacls.exe" -Arguments "`"$Path`" /reset /T /C /Q" -Hidden
    return (($c1 -eq 0) -and ($c2 -eq 0))
}

# CAKRA-92: hak akses isi folder diwarisi dari folder induk (icacls /reset), tidak ditulis
# satu per satu. Di uji lapangan (Windows 11 26100) grant rekursif (inheritance:r + grant:r + T) membuat
# DACL file kosong: admin, SYSTEM dan pengguna sama-sama ditolak (Errno 13).
# Kembalikan jumlah item yang gagal direset.
function Set-ChildrenInherit {
    param([string]$Dir, [string[]]$Skip = @())
    $bad = 0
    foreach ($c in @(Get-ChildItem -LiteralPath $Dir -Force -ErrorAction SilentlyContinue |
                     Where-Object { $Skip -notcontains $_.Name })) {
        $code = Invoke-Exe -FilePath "icacls.exe" -Arguments "`"$($c.FullName)`" /reset /T /C /Q" -Hidden
        if ($code -ne 0) { $bad++ }
    }
    return $bad
}

# Hapus file/folder lama sebelum disalin ulang. Penghapusan memakai hak folder induk,
# jadi ACL file lama tidak menghalangi; bila tetap ditolak, reset pemilik + ACL dulu.
function Remove-OldItem {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $reset = $false
    for ($i = 1; $i -le 5; $i++) {
        try {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
            return
        } catch {
            if (-not $reset) {
                $reset = $true
                [void](Reset-ItemAccess $Path)
            }
            Start-Sleep -Seconds $i
        }
    }
    if (Test-Path -LiteralPath $Path) {
        Write-Err "File lama tidak bisa dihapus: $Path"
        Show-AccessHelp $Path
        exit 1
    }
}

# Folder TargetDir dari instalasi lama: pemilik -> Administrators, ACE eksplisit lama
# (deny, akun lain) dibuang, lalu kunci seperti CAKRA-37 (tanpa /T: state\ dan data\
# yang terkunci tidak ikut melonggar).
function Repair-TargetDir {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    Write-Step "Memperbaiki pemilik + hak akses folder instalasi lama"
    $c = Invoke-Exe -FilePath "takeown.exe" -Arguments "/F `"$Path`" /A" -Hidden
    if ($c -ne 0) {
        Write-Err "takeown gagal untuk $Path (exit $c)"
        Show-AccessHelp $Path
        exit 1
    }
    $c = Invoke-Exe -FilePath "icacls.exe" -Arguments "`"$Path`" /reset /Q" -Hidden
    if ($c -ne 0) { Write-Err "ACL lama $Path tidak bisa direset (icacls exit $c)"; Show-AccessHelp $Path; exit 1 }
    $c = Invoke-Exe -FilePath "icacls.exe" -Arguments "`"$Path`" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX /Q" -Hidden
    if ($c -ne 0) { Write-Err "Hak akses $Path tidak bisa dibatasi (icacls exit $c)"; Show-AccessHelp $Path; exit 1 }
}

function Stop-AgentProcesses {
    $procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object {
            $_.CommandLine -and
            $_.CommandLine -match [regex]::Escape($TargetDir) -and
            ($_.CommandLine -match "(dlp_agent|remote_agent|visibility_agent|outlook_guard|browser_guard)\.py" -or
             $_.CommandLine -match "VisibilityWatchdog\.ps1")
        }
    foreach ($proc in $procs) {
        try {
            Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
            Write-Host "[*] Proses lama dihentikan: PID $($proc.ProcessId)" -ForegroundColor DarkGray
        } catch { }
    }
    # CAKRA-74: tunggu sampai benar-benar keluar; proses yang masih memegang file
    # membuat penyalinan berikutnya ditolak.
    foreach ($proc in $procs) {
        try { Wait-Process -Id $proc.ProcessId -Timeout 10 -ErrorAction SilentlyContinue } catch { }
    }
}

function Remove-ScheduledTaskSafe {
    param([string]$Name)
    $task = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    if (-not $task) { return }
    try { Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue } catch { }
    try {
        Unregister-ScheduledTask -TaskName $Name -Confirm:$false -ErrorAction SilentlyContinue
    } catch {
        Write-Err "Gagal menghapus task $Name : $($_.Exception.Message)"
    }
}

function Remove-DLPServiceSafe {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not $svc) { return }
    Write-Step "Menghentikan service lama $ServiceName"
    $svcPid = 0
    try { $svcPid = [int](Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop).ProcessId } catch { }
    & cmd.exe /c "sc stop $ServiceName >nul 2>&1" | Out-Null
    # CAKRA-74: pythonservice.exe tidak cocok dengan pola Stop-AgentProcesses; tunggu
    # service berhenti, lalu hentikan prosesnya bila masih hidup (memegang file agent).
    try { $svc.WaitForStatus("Stopped", (New-TimeSpan -Seconds 15)) } catch { }
    if ($svcPid -gt 0 -and (Get-Process -Id $svcPid -ErrorAction SilentlyContinue)) {
        Stop-Process -Id $svcPid -Force -ErrorAction SilentlyContinue
        try { Wait-Process -Id $svcPid -Timeout 10 -ErrorAction SilentlyContinue } catch { }
    }
    & cmd.exe /c "sc delete $ServiceName >nul 2>&1" | Out-Null
    Start-Sleep -Seconds 1
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        Write-Err "Service $ServiceName masih terdaftar. Hapus manual: sc delete $ServiceName"
    }
}

function New-UserTask {
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$Exe,
        [Parameter(Mandatory=$true)][string]$Arguments,
        [Parameter(Mandatory=$true)]$Triggers,
        [string]$RunLevel = "Limited",
        [int]$RestartCount = 3,
        [int]$RestartMinutes = 1,
        [int]$TimeLimitMinutes = 0
    )
    Remove-ScheduledTaskSafe -Name $Name
    $action = New-ScheduledTaskAction -Execute $Exe -Argument $Arguments -WorkingDirectory $TargetDir
    $userId = if ($env:USERDOMAIN) { "$env:USERDOMAIN\$env:USERNAME" } else { $env:USERNAME }
    $principal = New-ScheduledTaskPrincipal -UserId $userId -LogonType Interactive -RunLevel $RunLevel
    $settingsArgs = @{
        AllowStartIfOnBatteries = $true
        DontStopIfGoingOnBatteries = $true
        StartWhenAvailable = $true
        MultipleInstances = "IgnoreNew"
        RestartCount = $RestartCount
        RestartInterval = (New-TimeSpan -Minutes $RestartMinutes)
    }
    if ($TimeLimitMinutes -gt 0) {
        $settingsArgs.ExecutionTimeLimit = (New-TimeSpan -Minutes $TimeLimitMinutes)
    } else {
        $settingsArgs.ExecutionTimeLimit = ([TimeSpan]::Zero)
    }
    $settings = New-ScheduledTaskSettingsSet @settingsArgs
    Register-ScheduledTask -TaskName $Name -Action $action -Trigger $Triggers `
        -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    Write-Ok "Task $Name terdaftar dan dijalankan"
}

# CAKRA-37: task elevated / service hanya boleh menjalankan kode dari folder
# yang tidak bisa diubah pengguna biasa. Kembalikan daftar akun non-admin yang
# punya hak tulis di folder ini (kosong = aman).
function Get-NonAdminWriters {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return @() }
    $trusted = @("S-1-5-18", "S-1-5-32-544", "S-1-3-0",
                 "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
    # WriteData, AppendData, WriteEA, DeleteChild, Delete, WriteDAC, WriteOwner,
    # GENERIC_ALL, GENERIC_WRITE
    $writeMask = [int64]0x500D0056
    $found = @()
    try { $acl = Get-Acl -LiteralPath $Path } catch { return @("(ACL tidak terbaca)") }
    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne "Allow") { continue }
        if (([int64]$ace.FileSystemRights -band $writeMask) -eq 0) { continue }
        try {
            $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        } catch { $sid = [string]$ace.IdentityReference }
        if ($trusted -contains $sid) { continue }
        $found += [string]$ace.IdentityReference
    }
    return @($found | Select-Object -Unique)
}

function Get-PythonWriters {
    param([string]$PyPath)
    $dir = Split-Path -Parent $PyPath
    $found = @()
    foreach ($p in @($dir, (Join-Path $dir "Lib"), (Join-Path $dir "Lib\site-packages"),
                     (Join-Path $dir "DLLs"))) {
        foreach ($w in (Get-NonAdminWriters $p)) { $found += "$p ($w)" }
    }
    return $found
}

# --- deteksi python ---
function Get-JwtAgentId {
    param([string]$Jwt)
    try {
        $parts = $Jwt.Split(".")
        if ($parts.Count -lt 2) { return "" }
        $b64 = $parts[1].Replace("-", "+").Replace("_", "/")
        switch ($b64.Length % 4) {
            2 { $b64 += "==" }
            3 { $b64 += "=" }
        }
        $json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64))
        $payload = $json | ConvertFrom-Json
        return [string]$payload.agent_id
    } catch {
        return ""
    }
}

function Resolve-Python {
    param([string]$Hint)
    if ($Hint -and (Test-Path $Hint)) { return $Hint }
    foreach ($candidate in @("py", "python", "python3")) {
        $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
        if ($cmd) {
            if ($candidate -eq "py") {
                $real = & py -3 -c "import sys;print(sys.executable)" 2>$null
            } else {
                $real = & $candidate -c "import sys;print(sys.executable)" 2>$null
            }
            if ($real -and (Test-Path $real)) { return $real }
        }
    }
    return $null
}

# CAKRA-75: cek koneksi ke panel dengan kode agent sendiri (panel_check.py), supaya TLS,
# pin, proxy dan token diperiksa persis seperti agent nanti. Dijalankan dari folder zip
# sebelum apa pun di PC diubah. Token lewat env, tidak terlihat di daftar proses.
function Invoke-PanelCheck {
    param([string]$Python, [string]$SourceDir)
    $checkArgs = @("-E", "-s", "-B", (Join-Path $SourceDir "panel_check.py"),
                   "--panel-url", $PanelUrl, "--template", (Join-Path $SourceDir "dlp_config.json"))
    # argumen kosong hilang di PowerShell 5.1, jadi pin hanya dikirim bila diisi
    if ($TlsPin) { $checkArgs += @("--tls-pin", $TlsPin) }
    if ($PolicyKeyPin) { $checkArgs += @("--policy-key-pin", $PolicyKeyPin) }
    $oldToken = $env:CAKRA_DLP_TOKEN
    $ErrorActionPreference = "Continue"   # stderr python bukan galat PowerShell (5.1)
    try {
        $env:CAKRA_DLP_TOKEN = $Token
        & $Python @checkArgs 2>&1 | ForEach-Object {
            $line = [string]$_
            if ($line.StartsWith("[OK]")) { Write-Ok $line.Substring(4).Trim() }
            elseif ($line.StartsWith("[GAGAL]")) { Write-Err $line.Substring(7).Trim() }
            else { Write-Host $line -ForegroundColor Yellow }
        }
        return $LASTEXITCODE
    } finally {
        $env:CAKRA_DLP_TOKEN = $oldToken
    }
}

# ===== BEGIN CAKRA-91: enrollment code (mass install) =====
# Tukar kode pendaftaran dengan token PC ini lewat panel_check.py --enroll (TLS, pin
# dan proxy sama dengan agent). Kode lewat env; token ditulis ke file di folder
# khusus admin/SYSTEM, tidak pernah ke layar. Kunci instalasi acak disimpan di
# %ProgramData%\CakraDlp\enroll.key supaya installer yang diulang di PC yang sama
# tidak ditolak sebagai PC kedua.
function Invoke-PanelEnroll {
    param([string]$Python, [string]$SourceDir)
    $dir = Join-Path $env:ProgramData "CakraDlp"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $aclCode = Invoke-Exe -FilePath "icacls.exe" -Arguments "`"$dir`" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F /Q" -Hidden
    if ($aclCode -ne 0) {
        Write-Err "Folder $dir tidak bisa dikunci untuk admin/SYSTEM saja (icacls $aclCode); token tidak ditulis ke sana."
        return $null
    }
    $out = Join-Path $dir ("enroll-" + [guid]::NewGuid().ToString("N") + ".json")
    $args2 = @("-E", "-s", "-B", (Join-Path $SourceDir "panel_check.py"), "--enroll",
               "--panel-url", $PanelUrl, "--template", (Join-Path $SourceDir "dlp_config.json"),
               "--key-file", (Join-Path $dir "enroll.key"), "--out", $out)
    if ($TlsPin) { $args2 += @("--tls-pin", $TlsPin) }
    $oldCode = $env:CAKRA_ENROLL_CODE
    $ErrorActionPreference = "Continue"
    try {
        $env:CAKRA_ENROLL_CODE = $EnrollCode
        & $Python @args2 2>&1 | ForEach-Object {
            $line = [string]$_
            if ($line.StartsWith("[OK]")) { Write-Ok $line.Substring(4).Trim() }
            elseif ($line.StartsWith("[GAGAL]")) { Write-Err $line.Substring(7).Trim() }
            else { Write-Host $line -ForegroundColor Yellow }
        }
        $rc = $LASTEXITCODE
    } finally {
        $env:CAKRA_ENROLL_CODE = $oldCode
    }
    $result = $null
    if ($rc -eq 0 -and (Test-Path -LiteralPath $out)) {
        $result = Get-Content -LiteralPath $out -Raw | ConvertFrom-Json
    }
    Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue
    return $result
}
# ===== END CAKRA-91 =====

function Show-PerUserWarning {
    param([string]$PyPath)
    Write-Host ""
    Write-Host "############################################################" -ForegroundColor Red
    Write-Host "#  PERHATIAN: agent di PC ini TANPA hak admin              #" -ForegroundColor Red
    Write-Host "############################################################" -ForegroundColor Red
    Write-Host "  Yang TIDAK jalan:" -ForegroundColor Yellow
    Write-Host "    - Blokir USB dari panel (USB tetap bisa ditulis)" -ForegroundColor Yellow
    Write-Host "    - Aktivitas PC (file, USB, proses) beserta pengawasnya" -ForegroundColor Yellow
    Write-Host "    - Perlindungan agent: pengguna bisa menghentikan agent dan mengubah pengaturannya" -ForegroundColor Yellow
    Write-Host "    - Scan folder yang hanya bisa dibuka admin" -ForegroundColor Yellow
    if (-not $PyPath) {
        Write-Host "  Penyebab: folder agent $TargetDir bisa diubah pengguna biasa." -ForegroundColor Yellow
        Write-Host "  Cara memperbaiki: jalankan lagi dengan -TargetDir di bawah C:\Program Files." -ForegroundColor Yellow
        Write-Host ""
        return
    }
    Write-Host "  Penyebab: Python bisa diubah pengguna biasa: $PyPath" -ForegroundColor Yellow
    Write-Host "  Cara memperbaiki:" -ForegroundColor Yellow
    Write-Host "    1. Unduh Python dari python.org, jalankan sebagai Administrator." -ForegroundColor Yellow
    Write-Host "    2. Pilih Customize installation, centang 'Install Python for all users'" -ForegroundColor Yellow
    Write-Host "       (lokasinya menjadi C:\Program Files\Python3xx)." -ForegroundColor Yellow
    Write-Host "    3. Jalankan installer ini lagi dengan tambahan:" -ForegroundColor Yellow
    Write-Host "       -PythonExe `"C:\Program Files\Python3xx\python.exe`"" -ForegroundColor Yellow
    Write-Host ""
}

# Isi state\panel_status.json: hasil config pull terakhir, ditulis agent (2.8.3).
function Get-PanelStatus {
    param([string]$StateDir)
    $p = Join-Path $StateDir "panel_status.json"
    if (-not (Test-Path -LiteralPath $p)) { return $null }   # CAKRA-92: tanpa galat berulang di log
    try {
        return (Get-Content -LiteralPath $p -Raw -ErrorAction Stop | ConvertFrom-Json)
    } catch { return $null }
}

function Test-AgentProcess {
    param([string]$Script)
    if ($serviceMode -and $Script -eq "dlp_agent.py") {
        # service: prosesnya pythonservice.exe, tanpa dlp_agent.py di command line
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        return [bool]($svc -and $svc.Status -eq "Running")
    }
    $found = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.CommandLine -and $_.CommandLine -match [regex]::Escape($TargetDir) -and
        $_.CommandLine -match [regex]::Escape($Script) -and
        # task clipboard juga memakai dlp_agent.py, tetapi bukan daemon
        ($Script -ne "dlp_agent.py" -or $_.CommandLine -match "--daemon")
    }
    return [bool]$found
}

function Show-AgentLog {
    param([string]$Path)
    Write-Host "    File log: $Path" -ForegroundColor Yellow
    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Host "    (file log belum ada: proses ini belum sempat berjalan)" -ForegroundColor Yellow
        return
    }
    Write-Host "    Baris terakhir (kirim ke tim Cakra bila perlu bantuan):" -ForegroundColor Yellow
    try { Get-Content -LiteralPath $Path -Tail 15 -ErrorAction Stop | ForEach-Object { Write-Host "      $_" } }
    catch { Write-Host "      (log tidak terbaca: $($_.Exception.Message))" }
}

# Tunggu proses muncul dan config pull pertama berhasil. Kembalikan $true bila semua beres.
function Wait-AgentReady {
    param([object[]]$Parts, [string]$StateDir, [bool]$NeedPanel = $true, [int]$Seconds = 60)
    Write-Step "Menunggu agent berjalan dan terhubung ke panel (paling lama $Seconds detik)"
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ($true) {
        $missing = @($Parts | Where-Object { -not (Test-AgentProcess $_.Script) })
        $status = Get-PanelStatus $StateDir
        $panelOk = (-not $NeedPanel) -or ($status -and $status.ok)
        if (($missing.Count -eq 0 -and $panelOk) -or (Get-Date) -ge $deadline) { break }
        Start-Sleep -Seconds 2
    }
    $missingScripts = @($missing | ForEach-Object { $_.Script })
    foreach ($p in $Parts) {
        if ($missingScripts -contains $p.Script) {
            Write-Err "$($p.Label) TIDAK berjalan setelah $Seconds detik."
            Show-AgentLog $p.Log
        } else { Write-Ok "$($p.Label) berjalan" }
    }
    if (-not $NeedPanel) {
        Write-Host "[i] Koneksi ke panel tidak dicek (-SkipPanelCheck)." -ForegroundColor Yellow
    } elseif ($panelOk) {
        Write-Ok "Agent sudah mengambil pengaturan dari panel"
    } else {
        if ($status) { Write-Err "Agent belum terhubung ke panel: $($status.message)" }
        else { Write-Err "Agent belum mengambil pengaturan dari panel setelah $Seconds detik." }
        if ($missingScripts -notcontains "dlp_agent.py") { Show-AgentLog (Join-Path $StateDir "logs\dlp-startup.log") }
    }
    return [bool]($missing.Count -eq 0 -and $panelOk)
}

# =============================================================================
# CAKRA-76: pemasangan service gagal (contoh nyata: "can't open file
# ...dlp_service_windows.py: [Errno 13] Permission denied") tidak boleh membuat
# PC tanpa agent. Penyebab ditampilkan, service setengah jadi dihapus, lalu
# installer lanjut dengan scheduled task admin (kecuali -UseService).
# =============================================================================
# Proses milik service agent: PID DLPAgentService, proses dengan dlp_service_windows.py di
# command line, atau pythonservice.exe yatim (tidak milik service pywin32 lain di PC ini).
function Get-OldServiceProcesses {
    $ours = @(); $others = @()
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
        if (-not $s.ProcessId) { continue }
        if ($s.Name -eq $ServiceName) { $ours += [int]$s.ProcessId } else { $others += [int]$s.ProcessId }
    }
    @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        ($ours -contains [int]$_.ProcessId) -or
        ($_.CommandLine -and $_.CommandLine -match "dlp_service_windows\.py") -or
        ($_.Name -eq "pythonservice.exe" -and $others -notcontains [int]$_.ProcessId)
    })
}

# Hentikan service lama dan proses pythonservice.exe yang masih memegang file agent.
# Kembalikan daftar proses yang tetap hidup setelah beberapa kali coba.
function Stop-OldServiceProcesses {
    param([int]$Tries = 3)
    $left = @()
    for ($i = 1; $i -le $Tries; $i++) {
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne "Stopped") { & cmd.exe /c "sc stop $ServiceName >nul 2>&1" | Out-Null }
        $left = @(Get-OldServiceProcesses)
        if ($left.Count -eq 0) { return @() }
        foreach ($p in $left) {
            try { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue } catch { }
            try { Wait-Process -Id $p.ProcessId -Timeout 10 -ErrorAction SilentlyContinue } catch { }
        }
        Start-Sleep -Seconds 2
    }
    return @(Get-OldServiceProcesses)
}

# Bisakah Python admin membuka file ini? $null = bisa; selain itu pesan galat Python.
function Test-PythonCanRead {
    param([string]$Python, [string]$Path, [int]$Tries = 5)
    $msg = ""
    for ($i = 1; $i -le $Tries; $i++) {
        $prev = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $out = & $Python -E -s -c "import sys; open(sys.argv[1], 'rb').read(1)" $Path 2>&1
            $code = $LASTEXITCODE
        } catch {
            $out = $_.Exception.Message; $code = 1
        } finally { $ErrorActionPreference = $prev }
        if ($code -eq 0) { return $null }
        $msg = (@($out) | ForEach-Object { "$_" } | Where-Object { $_.Trim() } | Select-Object -Last 1)
        if (-not $msg) { $msg = "exit $code" }
        if ($i -lt $Tries) { Start-Sleep -Seconds 2 }
    }
    return [string]$msg
}

function Show-ServiceDiagnostics {
    param([string]$Reason, [string]$File, [string]$Dir)
    Write-Err "Windows service $ServiceName tidak bisa dipasang: $Reason"
    Write-Host "    Diagnosis (kirim ke tim Cakra bila perlu bantuan):" -ForegroundColor Yellow
    if (Test-Path -LiteralPath $File) {
        try {
            $item = Get-Item -LiteralPath $File -Force -ErrorAction Stop
            $kind = if ($item.PSIsContainer) { "FOLDER (seharusnya file)" } else { "file, $($item.Length) byte" }
            Write-Host "      $File : $kind, atribut $($item.Attributes)"
        } catch { Write-Host "      $File : tidak bisa dibaca ($($_.Exception.Message))" }
    } else {
        Write-Host "      $File : TIDAK ADA (mungkin dihapus/karantina antivirus)"
    }
    foreach ($p in @($File, $Dir)) {
        Write-Host "      icacls $p" -ForegroundColor Yellow
        try { & icacls.exe $p 2>&1 | ForEach-Object { Write-Host "        $_" } } catch { Write-Host "        (icacls gagal: $($_.Exception.Message))" }
    }
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc) { Write-Host "      Service $ServiceName masih terdaftar, status $($svc.Status)" }
    else { Write-Host "      Service $ServiceName tidak terdaftar" }
    $procs = @(Get-OldServiceProcesses)
    if ($procs.Count -gt 0) {
        foreach ($p in $procs) { Write-Host "      Proses lama masih hidup: PID $($p.ProcessId) $($p.Name)" }
    } else {
        Write-Host "      Tidak ada proses DLPAgentService / pythonservice.exe yang masih hidup"
    }
    Show-ReadDiagnostics -File $File
    Write-Host "    Kemungkinan: file masih dipegang proses lama (restart PC), antivirus mengunci/mengkarantina file, atau hak akses folder rusak." -ForegroundColor Yellow
}

# CAKRA-92: Errno 13 di uji lapangan 2.13.0 bertahan >50 detik (bukan sesaat seperti
# CAKRA-76). Bedakan: apakah PowerShell admin sendiri bisa membaca file (masalah khusus
# Python) atau tidak (file/antivirus), Python mana yang dipakai, dan antivirus apa yang aktif.
function Show-ReadDiagnostics {
    param([string]$File)
    try {
        $fs = [System.IO.File]::Open($File, "Open", "Read", "ReadWrite")
        $fs.Close()
        Write-Host "      PowerShell admin bisa membaca file ini: masalahnya khusus Python ($py)"
    } catch {
        Write-Host "      PowerShell admin JUGA tidak bisa membaca file ini: $($_.Exception.Message)"
    }
    try {
        $owner = (Get-Acl -LiteralPath $File -ErrorAction Stop).Owner
        Write-Host "      Pemilik file: $owner"
    } catch { }
    try {
        if (Get-Item -LiteralPath $File -Stream "Zone.Identifier" -ErrorAction Stop) {
            Write-Host "      File bertanda unduhan internet (Zone.Identifier)"
        }
    } catch { }
    if ($py) {
        $pyVer = ""
        try { $pyVer = (& $py -c "import sys;print(sys.version.split()[0])" 2>$null) } catch { }
        Write-Host "      Python admin: $py (versi $pyVer)"
        if ($py -match "WindowsApps") {
            Write-Host "      Python ini dari Microsoft Store/WindowsApps: pakai Python dari python.org untuk semua pengguna." -ForegroundColor Yellow
        }
    }
    try {
        $av = @(Get-CimInstance -Namespace "root/SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction Stop |
                ForEach-Object { $_.displayName })
        if ($av.Count -gt 0) { Write-Host "      Antivirus terdaftar: $($av -join ', ')" }
    } catch { }
    try {
        $cfa = (Get-MpPreference -ErrorAction Stop).EnableControlledFolderAccess
        if ($cfa) { Write-Host "      Defender Controlled Folder Access: $cfa" }
        $hits = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object {
            ($_.Resources -join " ") -match "CakraDlp" } | Select-Object -First 3)
        foreach ($h in $hits) { Write-Host "      Deteksi Defender: $($h.InitialDetectionTime) $($h.Resources -join ' ')" }
    } catch { }
}

# Pasang + jalankan service. $null = berhasil dan service Running; selain itu alasan gagal.
function Install-DLPService {
    param([string]$Python, [string]$Dir, [int]$StartWaitSeconds = 20, [int]$InstallAttempts = 5)
    $svcFile = Join-Path $Dir "dlp_service_windows.py"
    Write-Step "Mengecek file service sebelum dipasang"
    $left = @(Stop-OldServiceProcesses)
    if ($left.Count -gt 0) {
        return "proses lama masih hidup dan tidak bisa dihentikan (PID $(@($left | ForEach-Object { $_.ProcessId }) -join ', '))"
    }
    # CAKRA-76: Errno 13 di uji nyata hanya sesaat (file baru disalin/diberi ACL, dipindai antivirus
    # atau file lama delete-pending); beberapa kali coba dengan jeda pendek biasanya cukup.
    $installCode = 1
    for ($attempt = 1; $attempt -le $InstallAttempts; $attempt++) {
        $readErr = Test-PythonCanRead -Python $Python -Path $svcFile -Tries $InstallAttempts
        if ($readErr) { return "Python admin tidak bisa membuka $svcFile ($readErr)" }
        Write-Step "Memasang Windows service (auto-start)$(if ($attempt -gt 1) { ", percobaan $attempt dari $InstallAttempts" })"
        $installCode = Invoke-Exe -FilePath $Python -Arguments "`"$svcFile`" --startup=auto install"
        if ($installCode -eq 0) { break }
        if ($attempt -lt $InstallAttempts) {
            Write-Host "    Install service gagal (exit $installCode), file mungkin sesaat terkunci. Coba lagi dalam 2 detik." -ForegroundColor Yellow
            Start-Sleep -Seconds 2
        }
    }
    if ($installCode -ne 0) { return "perintah install service gagal (exit $installCode) setelah $InstallAttempts percobaan" }
    & cmd.exe /c "sc stop $ServiceName >nul 2>&1" | Out-Null
    Start-Sleep -Seconds 1
    [Environment]::SetEnvironmentVariable("CAKRA_DLP_INTERVAL", "$Interval", "Machine")
    [Environment]::SetEnvironmentVariable("CAKRA_DLP_CONFIG_REFRESH", "$ConfigRefresh", "Machine")
    [Environment]::SetEnvironmentVariable("CAKRA_DLP_PREVENT", $(if ($EnablePrevent) { "1" } else { "0" }), "Machine")
    Invoke-Exe -FilePath "sc.exe" -Arguments "start $ServiceName" -Hidden | Out-Null
    $deadline = (Get-Date).AddSeconds($StartWaitSeconds)
    while ($true) {
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq "Running") { Write-Ok "Service berjalan: $ServiceName"; return $null }
        if ((Get-Date) -ge $deadline) { break }
        Start-Sleep -Seconds 2
    }
    $state = if ($svc) { "$($svc.Status)" } else { "tidak terdaftar" }
    return "service terpasang tetapi tidak mau berjalan (status: $state). Cek Event Viewer > Application, sumber Python/DLPAgentService"
}

# Service gagal: tampilkan diagnosis, bersihkan, lalu kembalikan $true bila boleh lanjut
# dengan scheduled task admin. -UseService = berhenti (exit 1).
function Resolve-ServiceFailure {
    param([string]$Reason, [string]$Dir)
    Show-ServiceDiagnostics -Reason $Reason -File (Join-Path $Dir "dlp_service_windows.py") -Dir $Dir
    Write-Step "Menghapus service yang setengah terpasang"
    Remove-DLPServiceSafe
    foreach ($n in @("CAKRA_DLP_INTERVAL", "CAKRA_DLP_CONFIG_REFRESH", "CAKRA_DLP_PREVENT")) {
        try { [Environment]::SetEnvironmentVariable($n, $null, "Machine") } catch { }
    }
    if ($UseService) {
        Write-Err "Instalasi service gagal dan -UseService dipilih: BERHENTI."
        Write-Host "    Jalankan ulang tanpa -UseService untuk memakai scheduled task admin (blokir USB tetap jalan)." -ForegroundColor Yellow
        exit 1
    }
    Write-Host "[i] Lanjut dengan scheduled task admin ($TaskNameSystem): blokir USB tetap jalan." -ForegroundColor Yellow
    return $true
}

# CAKRA-66: uninstall hanya dengan kode dari panel. $true = boleh dicopot.
function Test-UninstallCode {
    $cfgSys = Join-Path $TargetDir "dlp_config.json"
    $cfgUser = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA "CakraDlp\config-user.json" } else { "" }
    $configs = @(@($cfgSys, $cfgUser) | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
    if ($configs.Count -eq 0) {
        Write-Host "[i] Config agen tidak ada di $TargetDir (agen tidak terpasang): sisa task/folder dibersihkan tanpa kode." -ForegroundColor Yellow
        return $true
    }
    $code = $UninstallCode
    if (-not $code) { $code = [string]$env:CAKRA_UNINSTALL_CODE }
    if (-not $code) {
        Write-Err "Uninstall butuh kode dari panel."
        Write-Host "    Minta admin membuat kode di panel: Pengaturan > Koneksi > token PC ini > Kode uninstall." -ForegroundColor Yellow
        Write-Host "    Lalu: .\Install-PythonAgent.ps1 -Uninstall -UninstallCode XXXX-XXXX-XXXX-XXXX" -ForegroundColor Yellow
        return $false
    }
    $guard = Join-Path $TargetDir "uninstall_guard.py"
    if (-not (Test-Path -LiteralPath $guard)) {
        # agen lama (sebelum CAKRA-66): pakai pemeriksa dari folder zip ini
        $guard = Join-Path $PSScriptRoot "uninstall_guard.py"
    }
    $pyU = Resolve-Python $PythonExe
    if (-not $pyU -or -not (Test-Path -LiteralPath $guard)) {
        Write-Err "Kode tidak bisa diperiksa (Python atau uninstall_guard.py tidak ada). Tidak ada yang dihapus."
        return $false
    }
    $cfgArgs = ($configs | ForEach-Object { "--config `"$_`"" }) -join " "
    Write-Step "Memeriksa kode uninstall"
    # Kode lewat env, bukan command line (tidak tercatat di log proses 4688).
    $env:CAKRA_UNINSTALL_CODE = $code
    try {
        $rc = Invoke-Exe -FilePath $pyU -Arguments "-E -s `"$guard`" $cfgArgs --user `"$env:USERNAME`""
    } finally {
        Remove-Item Env:CAKRA_UNINSTALL_CODE -ErrorAction SilentlyContinue
    }
    if ($rc -eq 0) { Write-Ok "Kode uninstall diterima"; return $true }
    if ($rc -eq 3) {
        Write-Err "Kode uninstall DITOLAK. Agen tetap terpasang; percobaan ini dilaporkan ke panel."
    } else {
        Write-Err "Kode uninstall tidak bisa diperiksa (kode $rc). Agen tetap terpasang."
    }
    return $false
}

# CAKRA-66: task agen hanya bisa diubah, dimatikan atau dihapus SYSTEM dan
# Administrators; pengguna lain hanya membaca/menjalankan. Admin lokal tetap bisa.
function Protect-AgentTasks {
    param([string[]]$Names)
    $sddl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;AU)"
    try {
        $sch = New-Object -ComObject Schedule.Service
        $sch.Connect()
        $root = $sch.GetFolder("\")
    } catch {
        Write-Host "[~] Task Scheduler tidak bisa dibuka untuk mengunci task: $($_.Exception.Message)" -ForegroundColor Yellow
        return
    }
    $locked = 0
    foreach ($n in $Names) {
        $t = $null
        try { $t = $root.GetTask($n) } catch { continue }
        try { $t.SetSecurityDescriptor($sddl, 0); $locked++ }
        catch { Write-Host "[~] Task $n tidak bisa dikunci: $($_.Exception.Message)" -ForegroundColor Yellow }
    }
    if ($locked -gt 0) { Write-Ok "$locked task agen dikunci: hanya admin yang bisa mengubah atau menghapus" }
}

# CAKRA-90: task update otomatis (SYSTEM, saat boot + dijalankan agen dengan schtasks /Run).
# Hanya untuk Python dan folder agen yang cuma bisa diubah admin. Hanya SYSTEM dan
# Administrators yang boleh membaca / menjalankan / mengubahnya.
function Register-UpdateTask {
    param([string]$Python)
    $updArgs = "-E -s -B `"$TargetDir\cakra_updater.py`" --config `"$(Join-Path $TargetDir 'dlp_config.json')`" --run"
    $action = New-ScheduledTaskAction -Execute $Python -Argument $updArgs -WorkingDirectory $TargetDir
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 1)
    Register-ScheduledTask -TaskName $TaskNameUpdate -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) `
        -Principal $principal -Settings $settings -Force | Out-Null
    try {
        $sch = New-Object -ComObject Schedule.Service
        $sch.Connect()
        $sch.GetFolder("\").GetTask($TaskNameUpdate).SetSecurityDescriptor("D:P(A;;FA;;;SY)(A;;FA;;;BA)", 0)
    } catch {
        Write-Host "[~] Task $TaskNameUpdate tidak bisa dikunci: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    Write-Ok "Task $TaskNameUpdate (update agen otomatis) terdaftar"
}

# =============================================================================
# CAKRA-90: MODE UPGRADE (update agen otomatis). Blok terpisah dari pemasangan baru.
#   - butuh agent yang sudah terpasang di -TargetDir; config, token, pin, state, data,
#     config-user dan scheduled task / service TIDAK disentuh (hanya agent_version)
#   - hanya mengganti file program, lalu menjalankan ulang service / task agen
#   - tidak pernah menghapus agent, config atau state: tidak ada jalan pintas di
#     sekitar kode uninstall (CAKRA-66)
# Exit bukan 0 = task update memulihkan versi lama.
# =============================================================================
if ($Upgrade) {
    if ($Uninstall) { Write-Err "-Upgrade tidak bisa digabung dengan -Uninstall."; exit 2 }
    if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Err "Jalankan sebagai Administrator / SYSTEM."
        exit 1
    }
    $cfgPath = Join-Path $TargetDir "dlp_config.json"
    if (-not (Test-Path -LiteralPath $cfgPath)) { Write-Err "-Upgrade butuh agent yang sudah terpasang ($cfgPath)."; exit 4 }
    $src = $PSScriptRoot
    foreach ($f in @("dlp_agent.py","uninstall_guard.py","cakra_updater.py","cakra_integrity.py","dlp_config.json","Install-PythonAgent.ps1")) {
        $fp = Join-Path $src $f
        if (-not (Test-Path -LiteralPath $fp -PathType Leaf)) { Write-Err "Paket upgrade tidak lengkap: $f"; exit 4 }
    }
    $newVer = [string]((Get-Content -LiteralPath (Join-Path $src "dlp_config.json") -Raw | ConvertFrom-Json).agent_version)
    if ($newVer -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') { Write-Err "Versi paket tidak valid: $newVer"; exit 4 }
    $py = Resolve-Python $PythonExe
    if (-not $py) { Write-Err "Python tidak ditemukan."; exit 4 }
    Write-Step "Upgrade agent DLP Cakra ke $newVer ($TargetDir)"
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    $tasks = @(Get-ScheduledTask -TaskName "CakraDlp*" -ErrorAction SilentlyContinue |
               Where-Object { $_.TaskName -ne $TaskNameUpdate })
    if ($svc) { & cmd.exe /c "sc stop $ServiceName >nul 2>&1" | Out-Null; try { $svc.WaitForStatus("Stopped", (New-TimeSpan -Seconds 20)) } catch { } }
    foreach ($t in $tasks) { try { Stop-ScheduledTask -InputObject $t -ErrorAction SilentlyContinue } catch { } }
    Stop-AgentProcesses
    Start-Sleep -Seconds 1
    # File program diganti; config, state, data, update dan file runtime tetap.
    $keep = @("state","data","update","logs","venv","dlp_config.json","config-user.json")
    try {
        Get-ChildItem -LiteralPath $TargetDir -Force | Where-Object {
            ($keep -notcontains $_.Name) -and ($_.Name -notmatch '\.(db|db-wal|db-shm|jsonl|log|key)$')
        } | ForEach-Object { Remove-OldItem $_.FullName }
        Get-ChildItem -LiteralPath $src -Force | Where-Object {
            @("dlp_config.json","integrity.json","state","data","update") -notcontains $_.Name
        } | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $TargetDir $_.Name) -Recurse -Force -ErrorAction Stop
        }
    } catch {
        Write-Err "File program tidak bisa diganti: $($_.Exception.Message)"
        exit 5
    }
    $rc = Invoke-Exe -FilePath $py -Arguments "-E -s -B `"$TargetDir\cakra_updater.py`" --config `"$cfgPath`" --set-version $newVer" -Hidden
    if ($rc -ne 0) { Write-Err "agent_version di config tidak bisa diganti (kode $rc)."; exit 5 }
    $rc = Invoke-Exe -FilePath $py -Arguments "-E -s -B -c `"import os, sys; sys.path.insert(0, sys.argv[1]); import cakra_integrity as c; c.write_manifest(os.path.join(sys.argv[1], 'integrity.json'), c.build_manifest(sys.argv[1]))`" `"$TargetDir`"" -Hidden
    if ($rc -ne 0) { Write-Err "integrity.json tidak bisa ditulis (kode $rc)."; exit 5 }
    # CAKRA-93: agen tanpa mesin YARA (mis. Python 3.14 tanpa yara-python) mendapat YARA-X.
    $hasYara = Invoke-Exe -FilePath $py -Arguments "-E -s -c `"import importlib.util as u, sys; sys.exit(0 if (u.find_spec('yara') or u.find_spec('yara_x')) else 1)`"" -Hidden
    if ($hasYara -ne 0 -and -not (Test-Path (Join-Path $src "requirements-hashes.txt"))) { [void](Install-YaraEngine -Python $py) }
    if (-not (Get-ScheduledTask -TaskName $TaskNameUpdate -ErrorAction SilentlyContinue)) { Register-UpdateTask -Python $py }
    if ($svc) {
        & cmd.exe /c "sc start $ServiceName >nul 2>&1" | Out-Null
        try { (Get-Service -Name $ServiceName).WaitForStatus("Running", (New-TimeSpan -Seconds 30)) } catch {
            Write-Err "Service $ServiceName tidak mau jalan setelah upgrade."
            exit 6
        }
    }
    foreach ($t in $tasks) { try { Start-ScheduledTask -InputObject $t -ErrorAction SilentlyContinue } catch { } }
    Write-Ok "Upgrade ke $newVer selesai; config dan state tidak diubah."
    exit 0
}

# =============================================================================
# UNINSTALL
# =============================================================================
if ($Uninstall) {
    Write-Step "Uninstalling agent DLP Python"
    if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Err "Jalankan PowerShell sebagai Administrator."
        exit 1
    }
    if (-not (Test-UninstallCode)) {
        Write-Err "BATAL: agen DLP tidak dicopot."
        exit 3
    }
    foreach ($name in @($TaskNameSystem, $TaskNameClipboard, $TaskNameClipboardWatch, $TaskNameWatermark, $TaskNameRemote, $TaskNameVisibility, $TaskNameVisibilityWatchdog, $TaskNameOutlook, $TaskNameUpdate) + $LegacyTaskNames) {
        Remove-ScheduledTaskSafe -Name $name
    }
    Write-Ok "Scheduled task dihapus"
    Remove-DLPServiceSafe
    Write-Ok "Service dihapus"
    Stop-AgentProcesses
    Start-Sleep -Seconds 1
    if (Test-Path $TargetDir) {
        Remove-Item $TargetDir -Recurse -Force
        Write-Ok "Folder $TargetDir dihapus"
    }
    # CAKRA-91: kunci instalasi ikut dihapus, jadi PC yang dipasang ulang setelah uninstall
    # resmi diperlakukan seperti PC baru (daftar ulang butuh izin admin di panel).
    $enrollDir = if ($env:ProgramData) { Join-Path $env:ProgramData "CakraDlp" } else { "" }
    if ($enrollDir -and (Test-Path -LiteralPath (Join-Path $enrollDir "enroll.key"))) {
        Get-ChildItem -LiteralPath $enrollDir -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -eq "enroll.key" -or $_.Name -like "enroll-*.json" } |
            Remove-Item -Force -ErrorAction SilentlyContinue
        Write-Ok "Kunci pendaftaran dihapus dari $enrollDir"
    }
    # Tanda versi kebijakan tertinggi (CAKRA-40 M4): pasang ulang bersih mulai dari 0.
    try {
        Remove-ItemProperty -Path "HKLM:\SOFTWARE\CakraDlp" -Name "PolicyHighWater" -ErrorAction Stop
        Write-Ok "Tanda versi kebijakan dihapus (HKLM\SOFTWARE\CakraDlp)"
    } catch { }
    # Config user berisi token panel dan token remote.
    if ($env:LOCALAPPDATA) {
        $userCfg = Join-Path $env:LOCALAPPDATA "CakraDlp\config-user.json"
        if (Test-Path $userCfg) {
            Remove-Item $userCfg -Force
            Write-Ok "Config user dihapus: $userCfg"
        }
    }
    exit 0
}

# =============================================================================
# VALIDASI
# =============================================================================
if (-not $PanelUrl) { Write-Err "PanelUrl wajib diisi."; exit 1 }
# CAKRA-71: token boleh lewat env (tidak terlihat di command line proses / log 4688).
if (-not $Token) { $Token = [string]$env:CAKRA_DLP_TOKEN }
if (-not $RemoteToken) { $RemoteToken = [string]$env:CAKRA_REMOTE_TOKEN }
# ===== BEGIN CAKRA-91: enrollment code (mass install) =====
if (-not $EnrollCode) { $EnrollCode = [string]$env:CAKRA_ENROLL_CODE }
if ($Uninstall) { $EnrollCode = "" }
if ($EnrollCode -and $Token) { Write-Err "Pilih salah satu: -Token atau -EnrollCode."; exit 1 }
if ($EnrollCode -and $SkipPanelCheck) {
    Write-Err "-EnrollCode butuh koneksi ke panel; tidak bisa dipakai dengan -SkipPanelCheck."; exit 1
}
if ($EnrollCode -notmatch "^[A-Za-z0-9 -]{0,64}$") { Write-Err "Kode pendaftaran tidak valid."; exit 1 }
# ===== END CAKRA-91 =====
if (-not $Token -and -not $EnrollCode) {
    Write-Err "Token wajib diisi (-Token atau env CAKRA_DLP_TOKEN), atau -EnrollCode (env CAKRA_ENROLL_CODE)."; exit 1
}
if ($PanelUrl -notmatch "^(?i)https?://") { Write-Err "PanelUrl harus diawali https://"; exit 1 }
if ($PanelUrl -match "^(?i)http://" -and -not $AllowInsecure) {
    Write-Err "PanelUrl http:// ditolak: token dan data DLP akan terkirim tanpa enkripsi. Pakai https://, atau -AllowInsecure untuk uji lokal."
    exit 1
}
$TlsPin = $TlsPin -replace "[\s:-]", ""
if ($TlsPin -and $TlsPin -notmatch "^[0-9A-Fa-f]{64}$") {
    Write-Err "TlsPin harus 64 digit hex (SHA-256 sertifikat panel)."
    exit 1
}
$PolicyKeyPin = $PolicyKeyPin -replace "[\s:-]", ""
if ($PolicyKeyPin -and $PolicyKeyPin -notmatch "^[0-9A-Fa-f]{64}$") {
    Write-Err "PolicyKeyPin harus 64 digit hex (Pengaturan > Kebijakan di panel)."
    exit 1
}
if (-not $PolicyKeyPin -and -not $Uninstall) {
    Write-Host ""
    Write-Host "PERINGATAN: -PolicyKeyPin tidak diisi." -ForegroundColor Yellow
    Write-Host "    Agent akan mempercayai kunci tanda tangan kebijakan dari respons panel yang PERTAMA" -ForegroundColor Yellow
    Write-Host "    (trust on first use). Panel palsu atau penyerang di jaringan pada saat itu bisa" -ForegroundColor Yellow
    Write-Host "    memasang kunci sendiri. Untuk produksi ambil pin di panel (Pengaturan > Kebijakan)" -ForegroundColor Yellow
    Write-Host "    dan pasang ulang dengan -PolicyKeyPin <64 hex>." -ForegroundColor Yellow
    Write-Host ""
}
if ($PanelUrl -match "^(?i)http://") {
    Write-Err "PERINGATAN: panel memakai http tanpa enkripsi."
    Write-Host "    Token, screenshot dan data DLP bisa dibaca dan diubah siapa pun di jaringan." -ForegroundColor Yellow
    Write-Host "    Pakai https untuk pemakaian nyata." -ForegroundColor Yellow
}
if ($UseTask -and $UseService) {
    Write-Err "Pilih salah satu: -UseTask atau -UseService."
    exit 1
}
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Err "Jalankan PowerShell sebagai Administrator."
    exit 1
}
if (-not (Get-Command Register-ScheduledTask -ErrorAction SilentlyContinue)) {
    Write-Err "Cmdlet ScheduledTasks tidak tersedia. Windows 10/11 diperlukan."
    exit 1
}

$py = Resolve-Python $PythonExe
if (-not $py) { Write-Err "Python 3 tidak ditemukan. Install Python 3.10+ lalu ulangi."; exit 1 }
$pythonw = Join-Path (Split-Path -Parent $py) "pythonw.exe"
if (-not (Test-Path $pythonw)) { $pythonw = $py }
Write-Ok "Python: $py"

$userLocalPython = $false
if ($env:USERPROFILE) {
    $userLocalPython = $py.TrimEnd('\').StartsWith(
        $env:USERPROFILE.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)
}
# CAKRA-37: Python yang bisa diubah pengguna biasa tidak boleh dijalankan
# sebagai admin/SYSTEM; malware milik pengguna itu bisa menjadi administrator.
$pyWriters = @(Get-PythonWriters $py)
$pyAdminOnly = (-not $userLocalPython) -and ($pyWriters.Count -eq 0)
$serviceMode = $false
if ($UseService) {
    if (-not $pyAdminOnly) {
        Write-Err "Service berjalan sebagai SYSTEM dan butuh Python yang hanya bisa diubah admin."
        Write-Host "    Gunakan -UseTask, atau install Python system-wide di C:\Program Files."
        exit 1
    }
    $serviceMode = $true
} elseif (-not $UseTask) {
    $serviceMode = $pyAdminOnly
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$required = @("dlp_agent.py","dlp_document.py","endpoint_visibility.py","visibility_agent.py",
              "cakra_shipper.py","cakra_crypto.py","cakra_scoring.py","cakra_integrity.py",
              "cakra_canary.py","cakra_chain.py",
              "endpoint_vectors.py","evidence_mask.py","data_flow.py",
              "agent_policy.py","scan_limits.py","dlp_detect.py",
              "dlp_service_windows.py","remote_agent.py","consent_ui.py","panel_tls.py",
              "policy_engine.py","browser_guard.py","outlook_guard.py",
              "dlp_discovery.py","dlp_fingerprint.py","usb_policy.py","usb_block_events.py","activity_shipper.py","panel_check.py",
              "cakra_encrypt.py","user_notice.py","cakra_watermark.py","uninstall_guard.py",
              "cakra_platform.py","safe_fs.py","agent_health.py","linux_desktop.py",
              "cakra_updater.py",
              "VisibilityWatchdog.ps1","dlp_config.json")
# 2.7.0 subfolders: native helpers, browser extension + native host, Outlook add-in.
# CAKRA-79: malware detection (USB scan, quarantine)
$requiredDirs = @("native","extension","outlook-addin","malware")
foreach ($d in $requiredDirs) {
    if (-not (Test-Path -LiteralPath (Join-Path $scriptDir $d))) {
        Write-Err "Folder agent tidak ditemukan: $d (jalankan installer dari folder hasil ekstrak zip)"
        exit 1
    }
}
foreach ($f in $required) {
    if (-not (Test-Path (Join-Path $scriptDir $f))) {
        Write-Err "File agent tidak ditemukan: $f (jalankan installer dari folder hasil ekstrak zip)"
        exit 1
    }
}

# =============================================================================
# CEK SEBELUM MENGUBAH PC (CAKRA-75)
# =============================================================================
# Semua masalah ditampilkan sekaligus, lalu berhenti. Instalasi lama tidak tersentuh.
$blocked = $false
if (-not $pyAdminOnly) {
    Show-PerUserWarning $py
    foreach ($w in $pyWriters) { Write-Host "    Bisa ditulis: $w" -ForegroundColor Yellow }
    if (-not $AllowPerUser) {
        Write-Err "Dihentikan. Perbaiki Python seperti di atas (disarankan), atau tambahkan -AllowPerUser bila memang mau tanpa blokir USB."
        $blocked = $true
    }
}
# ===== BEGIN CAKRA-91: enrollment code (mass install) =====
if ($EnrollCode -and -not $blocked) {
    Write-Step "Mendaftarkan PC ini ke panel dengan kode pendaftaran"
    $enrolled = Invoke-PanelEnroll -Python $py -SourceDir $scriptDir
    if ($enrolled -and ([string]$enrolled.dlp_token).StartsWith("cakra_dlp_")) {
        $Token = [string]$enrolled.dlp_token
        if (-not $RemoteToken -and $enrolled.remote_token) { $RemoteToken = [string]$enrolled.remote_token }
    } else {
        Write-Err "Pendaftaran PC gagal. Cek kode di panel (Pengaturan > Koneksi > Kode pendaftaran)."
        $blocked = $true
    }
}
# ===== END CAKRA-91 =====
if ($SkipPanelCheck) {
    Write-Host "[i] -SkipPanelCheck: koneksi ke panel, token dan kunci kebijakan TIDAK dicek." -ForegroundColor Yellow
} else {
    Write-Step "Mengecek koneksi ke panel $PanelUrl"
    $checkCode = Invoke-PanelCheck -Python $py -SourceDir $scriptDir
    if ($checkCode -ne 0) {
        Write-Err "Dihentikan: agent tidak akan bisa bekerja dengan pengaturan ini (kode $checkCode)."
        Write-Host "    Memang belum ada jaringan di PC ini? Tambahkan -SkipPanelCheck." -ForegroundColor Yellow
        $blocked = $true
    }
}
if ($blocked) {
    Write-Err "BELUM TERPASANG. Tidak ada yang diubah di PC ini."
    exit 1
}

if ($serviceMode) {
    Write-Step "Mode: Windows service (Python system-wide)"
    Remove-ScheduledTaskSafe -Name $TaskNameSystem
    # CAKRA-76: service lama (pythonservice.exe) dihentikan dan dihapus sebelum file disalin;
    # file yang masih dipegang proses lama membuat install service gagal (Errno 13).
    Remove-DLPServiceSafe
} else {
    Write-Step "Mode: scheduled task per-user (Python di $py)"
    Remove-DLPServiceSafe
}
Stop-AgentProcesses
Start-Sleep -Seconds 1

# =============================================================================
# COPY
# =============================================================================
# CAKRA-74: file dari instalasi lama tidak ditimpa di tempat (Copy-Item -Force mempertahankan
# DACL/pemilik/ACE deny file lama), tetapi dihapus dulu lalu dibuat baru dengan ACL warisan
# folder. dlp_config.json tidak disalin: dibuat baru di bagian CONFIG dari template zip.
Repair-TargetDir $TargetDir
Write-Step "Menyalin agent ke $TargetDir"
Invoke-FileStep -What "Membuat folder $TargetDir" -Path $TargetDir -Action {
    New-Item -ItemType Directory -Path $TargetDir -Force -ErrorAction Stop | Out-Null
}
foreach ($f in @($required) + @($requiredDirs) + @("dlp_config.json", "integrity.json", "browser_guard.cmd")) {
    Remove-OldItem (Join-Path $TargetDir $f)
}
foreach ($f in $required) {
    if ($f -eq "dlp_config.json") { continue }
    $src = Join-Path $scriptDir $f
    $dst = Join-Path $TargetDir $f
    Invoke-FileStep -What "Menyalin $f" -Path $dst -Action {
        Copy-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop
    }
}
foreach ($d in $requiredDirs) {
    $src = Join-Path $scriptDir $d
    $dst = Join-Path $TargetDir $d
    Invoke-FileStep -What "Menyalin folder $d" -Path $dst -Action {
        if (Test-Path -LiteralPath $dst) { Remove-Item -LiteralPath $dst -Recurse -Force -ErrorAction Stop }
        Copy-Item -LiteralPath $src -Destination $dst -Recurse -Force -ErrorAction Stop
    }
}
# Baseline integritas: dibandingkan oleh `dlp_agent.py --verify-integrity`.
$tracked = @("dlp_agent.py","dlp_document.py","cakra_shipper.py","cakra_crypto.py",
             "cakra_scoring.py","cakra_integrity.py","cakra_canary.py",
             "cakra_chain.py","endpoint_vectors.py","evidence_mask.py","data_flow.py",
             "agent_policy.py","scan_limits.py","dlp_detect.py","consent_ui.py",
             "panel_tls.py","endpoint_visibility.py","visibility_agent.py",
             "dlp_service_windows.py","remote_agent.py",
             "policy_engine.py","browser_guard.py","outlook_guard.py",
             "dlp_discovery.py","dlp_fingerprint.py","usb_policy.py","usb_block_events.py","activity_shipper.py","panel_check.py",
             "cakra_encrypt.py","user_notice.py","cakra_watermark.py","uninstall_guard.py",
             "cakra_platform.py","safe_fs.py","agent_health.py","linux_desktop.py",
             "cakra_updater.py",
             "native/usb_devices.py","native/print_guard.py",
             "native/fs_guard.py","native/screen_guard.py",
             "malware/contract.py",
             "malware/hash_detector.py",
             "malware/defender.py",
             "malware/clamav.py",
             "malware/script_detector.py",
             "malware/archive_detector.py",
             "malware/pe_static.py",
             "malware/aggregator.py",
             "malware/quarantine.py",
             "malware/hashlist.py",
             "malware/notify.py",
             "malware/scanner.py",
             "malware/yara_detector.py",
             "malware/yara_default.yar",
             "malware/macro_detector.py",
             "malware/amsi.py",
             "malware/folders.py")
$integrity = [ordered]@{
    created = (Get-Date).ToString("s")
    root = $TargetDir
    files = [ordered]@{}
}
foreach ($f in $tracked) {
    $fp = Join-Path $TargetDir $f
    if (Test-Path -LiteralPath $fp) {
        $integrity.files[$f] = [ordered]@{
            sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $fp).Hash.ToLower()
            size = (Get-Item -LiteralPath $fp).Length
        }
    }
}
$integrityJson = $integrity | ConvertTo-Json -Depth 5
$integrityPath = Join-Path $TargetDir "integrity.json"
Invoke-FileStep -What "Menulis $integrityPath" -Path $integrityPath -Action {
    [System.IO.File]::WriteAllText($integrityPath, $integrityJson, (New-Object System.Text.UTF8Encoding($false)))
}
foreach ($d in @("state", "data")) {
    $dp = Join-Path $TargetDir $d
    Invoke-FileStep -What "Membuat folder $dp" -Path $dp -Action {
        New-Item -ItemType Directory -Path $dp -Force -ErrorAction Stop | Out-Null
    }
}
# CAKRA-71: state mesin (heartbeat visibility) ada di folder admin-only.
$systemDir = Join-Path $TargetDir "state"
Write-Ok "File agent tersalin"
# CAKRA-71: folder yang dibuat pengguna sebelum instalasi tetap miliknya, dan pemilik
# bisa mengubah ACL lagi. Pindahkan kepemilikan ke Administrators sebelum ACL dikunci.
$ownCode = Invoke-Exe -FilePath "icacls.exe" -Arguments "`"$TargetDir`" /setowner *S-1-5-32-544 /T /C /Q"
if ($ownCode -ne 0) {
    Write-Err "Pemilik sebagian file di $TargetDir tidak bisa diganti ke Administrators (icacls exit $ownCode)"
    Write-Host "    Lihat baris galat icacls di atas; perbaikan: takeown /F `"$TargetDir`" /A /R lalu ulangi installer." -ForegroundColor Yellow
}
# CAKRA-37: kode agent hanya bisa diubah admin; state/ dan data/ (antrean,
# log, karantina) tidak bisa dibaca pengguna lain.
# CAKRA-92: hanya folder yang diberi ACL (tanpa /T); isinya mewarisi. Config lama (berisi
# token) dikunci dulu supaya tidak sempat terbuka untuk Users selama instalasi.
$aclCode = Invoke-Exe -FilePath "icacls.exe" -Arguments "`"$TargetDir`" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX /Q"
if ($aclCode -ne 0) {
    Write-Err "Hak akses $TargetDir tidak bisa dibatasi (icacls exit $aclCode)"
    Show-AccessHelp $TargetDir
}
$oldCfg = Join-Path $TargetDir "dlp_config.json"
if (Test-Path -LiteralPath $oldCfg) {
    $cfgCode = Invoke-Exe -FilePath "icacls.exe" -Arguments "`"$oldCfg`" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F /Q" -Hidden
    if ($cfgCode -ne 0) { Write-Err "Config lama $oldCfg tidak bisa dikunci (icacls exit $cfgCode)"; Show-AccessHelp $oldCfg }
}
$badKids = Set-ChildrenInherit -Dir $TargetDir -Skip @("state", "data", "dlp_config.json")
if ($badKids -gt 0) {
    Write-Err "$badKids file/folder di $TargetDir tidak bisa direset ke hak akses folder (icacls /reset)"
    Show-AccessHelp $TargetDir
}
foreach ($d in @("state", "data")) {
    $dp = Join-Path $TargetDir $d
    $code = Invoke-Exe -FilePath "icacls.exe" -Arguments "`"$dp`" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F /Q"
    if ($code -ne 0) { $bad = 1 } else { $bad = 0 }
    $bad += Set-ChildrenInherit -Dir $dp
    if ($bad -gt 0) {
        Write-Err "Hak akses $d tidak bisa dibatasi (icacls exit $code, $bad item gagal direset)"
        Show-AccessHelp $dp
    }
}
# CAKRA-92: bukti, bukan tebakan: Python admin harus bisa membaca file agent sekarang.
$aclReadErr = Test-PythonCanRead -Python $py -Path (Join-Path $TargetDir "dlp_agent.py") -Tries 3
if ($aclReadErr) {
    Write-Err "Python admin tidak bisa membaca file agent setelah hak akses dipasang ($aclReadErr)"
    Show-AccessHelp (Join-Path $TargetDir "dlp_agent.py")
} else {
    Write-Ok "Hak akses folder agent terpasang dan file agent terbaca"
}
$targetWriters = @(Get-NonAdminWriters $TargetDir)
try {
    $ownerSid = (Get-Acl -LiteralPath $TargetDir).GetOwner([Security.Principal.SecurityIdentifier]).Value
} catch { $ownerSid = "" }
if (@("S-1-5-18", "S-1-5-32-544") -notcontains $ownerSid) {
    $targetWriters += "pemilik folder ($ownerSid)"
}
$elevatedOk = $pyAdminOnly -and ($targetWriters.Count -eq 0)
if ($targetWriters.Count -gt 0) {
    Write-Err "Folder agent masih bisa ditulis oleh: $($targetWriters -join ', '). Agent DLP tidak dijalankan sebagai admin."
    if ($serviceMode) { Write-Err "Service dibatalkan: pakai -TargetDir di bawah C:\Program Files."; exit 1 }
    if (-not $AllowPerUser) { Write-Err "Dihentikan: pakai -TargetDir di bawah C:\Program Files, atau -AllowPerUser (tanpa blokir USB)."; exit 1 }
}

# =============================================================================
# DEPENDENCY
# =============================================================================
Write-Step "Memasang dependency (pywin32, pyperclip, watchdog, pembaca xlsx/docx/pdf, websocket-client, mss, Pillow, psutil)"
# Versi dibatasi ke rentang mayor yang diuji. Bila requirements-hashes.txt ada di samping
# installer (dibuat dengan pip-compile --generate-hashes), HANYA paket dengan hash itu yang
# dipasang (--require-hashes).
$hashFile = Join-Path $scriptDir "requirements-hashes.txt"
if (Test-Path $hashFile) {
    Write-Ok "requirements-hashes.txt ditemukan: pip --require-hashes"
    $pipCode = Invoke-Exe -FilePath $py -Arguments "-m pip install --quiet --require-hashes -r `"$hashFile`""
} else {
    Write-Host "    Peringatan: tanpa requirements-hashes.txt, paket diambil dari PyPI tanpa verifikasi hash." -ForegroundColor Yellow
    $pipCode = Invoke-Exe -FilePath $py -Arguments "-m pip install --upgrade --quiet `"cryptography>=41,<47`" `"pywin32>=306,<400`" `"pyperclip>=1.8,<2`" `"watchdog>=3,<8`" `"openpyxl>=3.1,<4`" `"python-docx>=0.8,<2`" `"python-pptx>=0.6,<2`" `"xlrd>=2,<3`" `"pdfplumber>=0.9,<1`" `"websocket-client>=1.7,<2`" `"mss>=9,<11`" `"Pillow>=10,<14`" `"psutil>=5.9,<8`""
}
if ($pipCode -ne 0) {
    Write-Err "pip install gagal (exit $pipCode). Pastikan pip tersedia."
    exit 1
}
Write-Ok "Dependency terpasang"
# CAKRA-83: aturan YARA butuh yara-python. PyPI punya wheel resmi win_amd64/win32 untuk
# Python 3.8 sampai 3.13 (belum untuk 3.14). Opsional dan hanya wheel (tanpa compiler):
# gagal = aturan YARA mati, detektor malware lain tetap jalan, --doctor menulis WARN.
# CAKRA-93: tanpa yara-python dipasang YARA-X (yara-x, satu wheel untuk Python 3.9+).
if (-not (Test-Path $hashFile)) {
    Install-YaraEngine -Python $py
}
if ($RemoteToken) {
    $tkCode = Invoke-Exe -FilePath $py -Arguments "-c `"import tkinter`""
    if ($tkCode -ne 0) {
        Write-Err "Python ini tidak punya tkinter, jadi dialog persetujuan tidak bisa tampil."
        Write-Host "    Semua permintaan remote akan ditolak. Pasang ulang Python dengan opsi 'tcl/tk and IDLE'." -ForegroundColor Yellow
    }
}

# =============================================================================
# CONFIG
# =============================================================================
Write-Step "Menulis konfigurasi panel + token"
$cfgPath = Join-Path $TargetDir "dlp_config.json"
# CAKRA-74: template dibaca dari folder zip, bukan dari salinan di TargetDir (file lama
# di sana bisa tidak terbaca admin: ACE deny, pemilik lain, delete-pending).
$cfgTemplate = Join-Path $scriptDir "dlp_config.json"
$cfg = $null
Invoke-FileStep -What "Membaca template config $cfgTemplate" -Path $cfgTemplate -Action {
    $script:cfg = Get-Content -LiteralPath $cfgTemplate -Raw -ErrorAction Stop | ConvertFrom-Json
}
$cfg.panel_url = $PanelUrl.TrimEnd("/")
$cfg.dlp_token = $Token
$cfg.mode = "detect"
$cfg | Add-Member -NotePropertyName verify_tls -NotePropertyValue $true -Force
$cfg | Add-Member -NotePropertyName tls_pin_sha256 -NotePropertyValue $TlsPin.ToLower() -Force
$cfg | Add-Member -NotePropertyName policy_key_sha256 -NotePropertyValue $PolicyKeyPin.ToLower() -Force
# Token remote hanya ditulis ke config user di bawah, bukan ke Program Files.
if ($RemoteToken) {
    $remoteAgentId = Get-JwtAgentId $RemoteToken
    if ($remoteAgentId) {
        $cfg | Add-Member -NotePropertyName agent_host -NotePropertyValue $remoteAgentId -Force
        Write-Ok "Remote agent id: $remoteAgentId"
    } else {
        Write-Err "RemoteToken tidak memuat agent_id yang valid; remote bisa ditolak server."
    }
}
if (-not $cfg.agent_state_dir) { $cfg.agent_state_dir = "./state" }
if ($WatchPaths.Count -gt 0) {
    $cfg.watch_paths = @($WatchPaths)
} elseif (-not $cfg.watch_paths -or $cfg.watch_paths.Count -eq 0) {
    $cfg.watch_paths = @(
        "$env:USERPROFILE\Documents",
        "$env:USERPROFILE\Desktop",
        "$env:USERPROFILE\Downloads",
        "C:\DLPTest"
    ) | Where-Object { $_ }
}
if (-not $cfg.visibility) {
    $cfg | Add-Member -NotePropertyName visibility -NotePropertyValue ([pscustomobject]@{}) -Force
}
$cfg.visibility | Add-Member -NotePropertyName enabled -NotePropertyValue $true -Force
$cfg.visibility | Add-Member -NotePropertyName db_path -NotePropertyValue "visibility.db" -Force
$cfg.visibility | Add-Member -NotePropertyName watch_paths -NotePropertyValue @($cfg.watch_paths) -Force
# CAKRA-64: aktivitas dikirim ke panel dengan token PC ini; ship_to_server=false di
# dlp_config.json zip mematikannya.
if ($null -eq $cfg.visibility.ship_to_server) {
    $cfg.visibility | Add-Member -NotePropertyName ship_to_server -NotePropertyValue $true -Force
}
$cfg | Add-Member -NotePropertyName daemon_vectors -NotePropertyValue @(
    "local", "document", "removable", "cloud", "network", "print"
) -Force
$cfgExts = @($cfg.file_extensions_to_scan) + @(".docx", ".docm", ".doc", ".xlsx", ".xlsm", ".xls", ".pptx", ".pptm", ".ppt", ".pdf", ".odt", ".ods", ".odp", ".rtf", ".zip", ".eml", ".env", ".pem", ".key")
$cfg.file_extensions_to_scan = @($cfgExts | Select-Object -Unique)
$cfgJson = $cfg | ConvertTo-Json -Depth 10
# File ini berisi token DLP: hanya SYSTEM, Administrators dan pengguna ini.
# CAKRA-74: file dibuat kosong dan dikunci DULU, baru token ditulis; token tidak
# pernah ada di file dengan ACL warisan (Users baca).
Remove-OldItem $cfgPath
Invoke-FileStep -What "Membuat $cfgPath" -Path $cfgPath -Action {
    [System.IO.File]::WriteAllText($cfgPath, "{}", (New-Object System.Text.UTF8Encoding($false)))
}
$mySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$aclCode = Invoke-Exe -FilePath "icacls.exe" -Arguments "`"$cfgPath`" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F *${mySid}:R /Q"
if ($aclCode -ne 0) {
    Write-Err "Hak akses config tidak bisa dibatasi (icacls exit $aclCode): $cfgPath"
    Show-AccessHelp $cfgPath
    Write-Err "Token tidak ditulis ke file yang bisa dibaca pengguna lain. Instalasi dihentikan."
    exit 1
}
Invoke-FileStep -What "Menulis $cfgPath" -Path $cfgPath -Action {
    $cfgJson | Set-Content -LiteralPath $cfgPath -Encoding UTF8 -ErrorAction Stop
}
Write-Ok "Config: $cfgPath"

# =============================================================================
# DLP BACKGROUND
# =============================================================================
# CAKRA-75: status lama dihapus, jadi status yang muncul nanti pasti dari agent baru.
$userStateDir = Join-Path $env:LOCALAPPDATA "CakraDlp\state"
foreach ($d in @($systemDir, $userStateDir)) {
    Remove-Item -LiteralPath (Join-Path $d "panel_status.json") -Force -ErrorAction SilentlyContinue
}
$serviceFallback = $false
if ($serviceMode) {
    $svcFail = Install-DLPService -Python $py -Dir $TargetDir
    if ($svcFail) {
        Resolve-ServiceFailure -Reason $svcFail -Dir $TargetDir | Out-Null
        # Lanjut sebagai scheduled task admin: $elevatedOk sudah benar (Python dan folder admin-only).
        $serviceMode = $false
        $serviceFallback = $true
    }
}

# =============================================================================
# USER CONFIG
# =============================================================================
Write-Step "Membuat config per-user"
$userDir = Join-Path $env:LOCALAPPDATA "CakraDlp"
New-Item -ItemType Directory -Path $userDir -Force | Out-Null
$userCfgPath = Join-Path $userDir "config-user.json"
$ucfg = $cfg | ConvertTo-Json -Depth 10 | ConvertFrom-Json
$ucfg.agent_state_dir = Join-Path $userDir "state"
$ucfg.actions_config.log_db_path = Join-Path $userDir "activity.db"
$ucfg.actions_config.quarantine_dir = Join-Path $userDir "quarantine"
$ucfg.actions_config.encrypted_dir = Join-Path $userDir "encrypted"
$ucfg.actions_config.report_dir = Join-Path $userDir "reports"
if ($ucfg.visibility) {
    $ucfg.visibility.db_path = "visibility.db"
    $ucfg.visibility.watch_paths = @($ucfg.watch_paths)
    # hanya task visibility mesin (config Program Files) yang mengirim aktivitas
    $ucfg.visibility.ship_to_server = $false
}
if ($RemoteToken) {
    $ucfg | Add-Member -NotePropertyName remote_token -NotePropertyValue $RemoteToken -Force
    $ucfg | Add-Member -NotePropertyName remote_consent -NotePropertyValue "prompt" -Force
    $ucfg | Add-Member -NotePropertyName remote_alert -NotePropertyValue $true -Force
    $ucfg | Add-Member -NotePropertyName remote_heartbeat -NotePropertyValue 25 -Force
    $ucfg | Add-Member -NotePropertyName remote_quality -NotePropertyValue $RemoteQuality -Force
}
$ucfg | ConvertTo-Json -Depth 10 | Set-Content $userCfgPath -Encoding UTF8
Write-Ok "Config user: $userCfgPath"

# CAKRA-78: audit "Removable Storage" (Failure). Tulis ke USB yang ditolak
# Windows (blokir USB dari panel) masuk Security log 4656 dan dikirim agent
# sebagai event DLP. Agent juga menyalakannya sendiri saat start (admin/SYSTEM).
Write-Step "Menyalakan audit Removable Storage (tulis ke USB yang ditolak)"
try {
    $auditRc = Invoke-Exe -FilePath "auditpol.exe" `
        -Arguments '/set /subcategory:"{0CCE9245-69AE-11D9-BED3-505054503030}" /failure:enable' -Hidden
    if ($auditRc -eq 0) {
        Write-Ok "Audit Removable Storage (Failure) aktif"
    } else {
        Write-Host "[~] auditpol gagal (kode $auditRc): hanya event saat USB dicolok yang dikirim" -ForegroundColor Yellow
    }
} catch {
    Write-Host "[~] auditpol tidak bisa dijalankan: $($_.Exception.Message)" -ForegroundColor Yellow
}

# =============================================================================
# DLP TASK (tanpa service)
# =============================================================================
if (-not $serviceMode) {
    # Elevated hanya bila Python dan folder agent hanya bisa diubah admin; -E -s:
    # abaikan PYTHONPATH dan site-packages di profil pengguna.
    if ($serviceFallback) { Write-Step "Service gagal: daemon DLP dipasang sebagai scheduled task admin" }
    if ($elevatedOk) {
        Write-Step "Membuat scheduled task daemon DLP (per-user, elevated)"
        $daemonArgs = "-E -s `"$TargetDir\dlp_agent.py`" --config `"$cfgPath`" --daemon --interval $Interval --config-refresh $ConfigRefresh"
        $daemonLevel = "Highest"
    } else {
        Write-Step "Membuat scheduled task daemon DLP (per-user, TANPA hak admin)"
        $daemonArgs = "`"$TargetDir\dlp_agent.py`" --config `"$userCfgPath`" --daemon --interval $Interval --config-refresh $ConfigRefresh"
        $daemonLevel = "Limited"
    }
    if ($EnablePrevent) { $daemonArgs += " --prevent" }
    $daemonTriggers = @(
        (New-ScheduledTaskTrigger -AtLogOn -User $(if ($env:USERDOMAIN) { "$env:USERDOMAIN\$env:USERNAME" } else { $env:USERNAME })),
        (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
            -RepetitionInterval (New-TimeSpan -Minutes 10) `
            -RepetitionDuration (New-TimeSpan -Days 3650))
    )
    New-UserTask -Name $TaskNameSystem -Exe $py -Arguments $daemonArgs `
        -Triggers $daemonTriggers -RunLevel $daemonLevel -RestartCount 5 -RestartMinutes 1 -TimeLimitMinutes 0
}

# =============================================================================
# CLIPBOARD TASK
# =============================================================================
Write-Step "Membuat scheduled task cloud/jaringan per-user"
# CAKRA-81: clipboard tidak lagi di sini (tiap 5 menit tidak pernah menangkap salinan);
# task ClipboardWatch di bawah memeriksanya tiap 2 detik.
$clipArgs = "`"$TargetDir\dlp_agent.py`" --config `"$userCfgPath`" --endpoint --endpoint-vector cloud --endpoint-vector network"
$clipTriggers = @(
    (New-ScheduledTaskTrigger -AtLogOn -User $(if ($env:USERDOMAIN) { "$env:USERDOMAIN\$env:USERNAME" } else { $env:USERNAME })),
    (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes 5) `
        -RepetitionDuration (New-TimeSpan -Days 3650))
)
New-UserTask -Name $TaskNameClipboard -Exe $py -Arguments $clipArgs `
    -Triggers $clipTriggers -RunLevel "Limited" -RestartCount 1 -RestartMinutes 1 -TimeLimitMinutes 10

# CAKRA-81: clipboard hanya bisa dibaca dan dikosongkan dari sesi pengguna (service
# SYSTEM di sesi 0 tidak melihatnya). Loop ini menarik kebijakan panel sendiri; tanpa
# -EnablePrevent ia hanya melapor.
Write-Step "Membuat scheduled task clipboard watch per-user"
$clipWatchArgs = "`"$TargetDir\dlp_agent.py`" --config `"$userCfgPath`" --clipboard-watch --endpoint-interval 2 --config-refresh $ConfigRefresh"
if ($EnablePrevent) { $clipWatchArgs += " --prevent" }
$clipWatchTriggers = @(
    (New-ScheduledTaskTrigger -AtLogOn -User $(if ($env:USERDOMAIN) { "$env:USERDOMAIN\$env:USERNAME" } else { $env:USERNAME })),
    (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes 10) `
        -RepetitionDuration (New-TimeSpan -Days 3650))
)
New-UserTask -Name $TaskNameClipboardWatch -Exe $pythonw -Arguments $clipWatchArgs `
    -Triggers $clipWatchTriggers -RunLevel "Limited" -RestartCount 5 -RestartMinutes 1 -TimeLimitMinutes 0

# CAKRA-68: watermark layar. Jendela harus dibuat di sesi pengguna. Task selalu
# dipasang; watermark hanya tampil bila dinyalakan di Pengaturan > Kebijakan.
# Pengulangan tiap 1 menit (IgnoreNew): proses yang dimatikan pengguna jalan lagi.
Write-Step "Membuat scheduled task watermark layar per-user"
$wmArgs = "`"$TargetDir\cakra_watermark.py`" --config `"$userCfgPath`""
$wmTriggers = @(
    (New-ScheduledTaskTrigger -AtLogOn -User $(if ($env:USERDOMAIN) { "$env:USERDOMAIN\$env:USERNAME" } else { $env:USERNAME })),
    (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes 1) `
        -RepetitionDuration (New-TimeSpan -Days 3650))
)
New-UserTask -Name $TaskNameWatermark -Exe $pythonw -Arguments $wmArgs `
    -Triggers $wmTriggers -RunLevel "Limited" -RestartCount 5 -RestartMinutes 1 -TimeLimitMinutes 0

# =============================================================================
# VISIBILITY TASK
# =============================================================================
# 2.7.0: visibility, browser guard and Outlook guard are off in the shipped config;
# their tasks/registrations are only created when the config turns them on.
$visOn = [bool]($cfg.visibility -and $cfg.visibility.enabled)
$browserOn = [bool]($cfg.browser_guard -and $cfg.browser_guard.enabled)
$outlookOn = [bool]($cfg.outlook_guard -and $cfg.outlook_guard.enabled)
if ($visOn) {
Write-Step "Membuat scheduled task visibility (file/USB/clipboard/process/user)"
$visArgs = "`"$TargetDir\visibility_agent.py`" --config `"$cfgPath`""
# CAKRA-71: task elevated mengabaikan PYTHONPATH dan site-packages profil pengguna.
if ($elevatedOk) { $visArgs = "-E -s " + $visArgs }
$visTriggers = @(
    (New-ScheduledTaskTrigger -AtLogOn -User $(if ($env:USERDOMAIN) { "$env:USERDOMAIN\$env:USERNAME" } else { $env:USERNAME })),
    (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes 10) `
        -RepetitionDuration (New-TimeSpan -Days 3650))
)
$visLevel = if ($elevatedOk) { "Highest" } else { "Limited" }
New-UserTask -Name $TaskNameVisibility -Exe $pythonw -Arguments $visArgs `
    -Triggers $visTriggers -RunLevel $visLevel -RestartCount 5 -RestartMinutes 1 -TimeLimitMinutes 0
} else {
    Remove-ScheduledTaskSafe -Name $TaskNameVisibility
    Write-Host "[i] visibility.enabled=false: task visibility tidak dipasang." -ForegroundColor Yellow
}

# =============================================================================
# VISIBILITY WATCHDOG (SYSTEM)
# =============================================================================
$watchdogScript = Join-Path $TargetDir "VisibilityWatchdog.ps1"
if ($visOn -and $elevatedOk -and (Test-Path -LiteralPath $watchdogScript)) {
    Write-Step "Membuat watchdog visibility (SYSTEM, heartbeat + process check)"
    Remove-ScheduledTaskSafe -Name $TaskNameVisibilityWatchdog
    $heartbeatPath = Join-Path $systemDir "visibility.heartbeat"
    # CAKRA-71: log watchdog SYSTEM di data\ (admin-only), bukan ProgramData yang
    # foldernya bisa dibuat lebih dulu oleh pengguna biasa.
    $watchdogLog = Join-Path $TargetDir "data\logs\visibility-watchdog.log"
    $ps = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
    $watchdogArgs = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$watchdogScript`" -TaskName `"$TaskNameVisibility`" -HeartbeatPath `"$heartbeatPath`" -LogPath `"$watchdogLog`" -TargetDir `"$TargetDir`" -MaxAgeSeconds 180 -GraceSeconds 120"
    $watchdogAction = New-ScheduledTaskAction -Execute $ps -Argument $watchdogArgs -WorkingDirectory $TargetDir
    $watchdogPrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $watchdogUser = if ($env:USERDOMAIN) { "$env:USERDOMAIN\$env:USERNAME" } else { $env:USERNAME }
    $watchdogTriggers = @(
        (New-ScheduledTaskTrigger -AtStartup),
        (New-ScheduledTaskTrigger -AtLogOn -User $watchdogUser),
        (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) `
            -RepetitionInterval (New-TimeSpan -Minutes 5) `
            -RepetitionDuration (New-TimeSpan -Days 3650))
    )
    $watchdogSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
    Register-ScheduledTask -TaskName $TaskNameVisibilityWatchdog -Action $watchdogAction `
        -Trigger $watchdogTriggers -Principal $watchdogPrincipal -Settings $watchdogSettings -Force | Out-Null
    Start-ScheduledTask -TaskName $TaskNameVisibilityWatchdog -ErrorAction SilentlyContinue
    Write-Ok "Task $TaskNameVisibilityWatchdog terdaftar"
} else {
    Remove-ScheduledTaskSafe -Name $TaskNameVisibilityWatchdog
}

# =============================================================================
# BROWSER GUARD (2.7.0): native messaging host + extension, only when enabled
# =============================================================================
$nmhKeys = @("HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.cakra.dlp",
             "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\com.cakra.dlp",
             "HKCU:\Software\Mozilla\NativeMessagingHosts\com.cakra.dlp")
if ($browserOn) {
    Write-Step "Memasang browser guard (native host + extension manifest)"
    try {
        $hostManifest = Join-Path $TargetDir "extension\com.cakra.dlp.json"
        $hm = Get-Content -LiteralPath $hostManifest -Raw | ConvertFrom-Json
        $wrapper = Join-Path $TargetDir "browser_guard.cmd"
        $wrapperContent = "@echo off`r`n`"$pythonw`" `"$TargetDir\browser_guard.py`" --config `"$userCfgPath`" %*"
        [System.IO.File]::WriteAllText($wrapper, $wrapperContent, (New-Object System.Text.UTF8Encoding($false)))
        $hm.path = $wrapper
        $hmJson = $hm | ConvertTo-Json -Depth 5
        [System.IO.File]::WriteAllText($hostManifest, $hmJson, (New-Object System.Text.UTF8Encoding($false)))
        foreach ($root in $nmhKeys) {
            New-Item -Path $root -Force | Out-Null
            Set-ItemProperty -Path $root -Name "(default)" -Value $hostManifest
        }
        Write-Ok "Native messaging host terdaftar (Chrome/Edge/Firefox)"
        Write-Host "  -> Extension: Load unpacked -> $TargetDir\extension"
    } catch {
        Write-Err "browser guard install gagal: $($_.Exception.Message)"
    }
} else {
    foreach ($root in $nmhKeys) { Remove-Item -Path $root -Force -ErrorAction SilentlyContinue }
}

# =============================================================================
# OUTLOOK GUARD (2.7.0): named-pipe bridge task for the add-in, only when enabled
# =============================================================================
if ($outlookOn) {
    Write-Step "Memasang outlook guard bridge"
    try {
        $ogArgs = "`"$TargetDir\outlook_guard.py`" --config `"$userCfgPath`""
        $ogTriggers = @(
            (New-ScheduledTaskTrigger -AtLogOn -User $(if ($env:USERDOMAIN) { "$env:USERDOMAIN\$env:USERNAME" } else { $env:USERNAME })),
            (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
                -RepetitionInterval (New-TimeSpan -Minutes 10) `
                -RepetitionDuration (New-TimeSpan -Days 3650))
        )
        New-UserTask -Name $TaskNameOutlook -Exe $pythonw -Arguments $ogArgs `
            -Triggers $ogTriggers -RunLevel "Limited" -RestartCount 5 -RestartMinutes 1 -TimeLimitMinutes 0
        Write-Ok "Outlook guard bridge task terpasang"
        Write-Host "  -> Add-in: build outlook-addin\CakraOutlookAddin.cs lalu register di Outlook"
    } catch {
        Write-Err "outlook guard install gagal: $($_.Exception.Message)"
    }
} else {
    Remove-ScheduledTaskSafe -Name $TaskNameOutlook
}

# =============================================================================
# REMOTE TASK
# =============================================================================
if ($RemoteToken) {
    Write-Step "Membuat scheduled task remote-assist per-user"
    $pythonw = Join-Path (Split-Path -Parent $py) "pythonw.exe"
    if (-not (Test-Path $pythonw)) { $pythonw = $py }
    $remoteArgs = "`"$TargetDir\remote_agent.py`" --config `"$userCfgPath`""
    $remoteTriggers = @(
        (New-ScheduledTaskTrigger -AtLogOn -User $(if ($env:USERDOMAIN) { "$env:USERDOMAIN\$env:USERNAME" } else { $env:USERNAME })),
        (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
            -RepetitionInterval (New-TimeSpan -Minutes 10) `
            -RepetitionDuration (New-TimeSpan -Days 3650))
    )
    New-UserTask -Name $TaskNameRemote -Exe $pythonw -Arguments $remoteArgs `
        -Triggers $remoteTriggers -RunLevel "Limited" -RestartCount 5 -RestartMinutes 1 -TimeLimitMinutes 0
} else {
    Remove-ScheduledTaskSafe -Name $TaskNameRemote
    Write-Host "[i] RemoteToken kosong: remote-assist tidak dipasang." -ForegroundColor Yellow
}

Protect-AgentTasks @($TaskNameSystem, $TaskNameClipboard, $TaskNameClipboardWatch, $TaskNameWatermark, $TaskNameRemote,
                    $TaskNameVisibility, $TaskNameVisibilityWatchdog, $TaskNameOutlook)
# CAKRA-90: update otomatis hanya bila agen berjalan sebagai admin dari folder + Python admin-only
if ($serviceMode -or $elevatedOk) {
    Register-UpdateTask -Python $py
} else {
    Remove-ScheduledTaskSafe -Name $TaskNameUpdate
    Write-Host "[i] Agen tanpa hak admin: update otomatis tidak tersedia; update dengan installer ini." -ForegroundColor Yellow
}

# =============================================================================
# VERIFY
# =============================================================================
# CAKRA-75: tunggu bukti nyata (proses hidup + config pull berhasil), bukan tebakan 3 detik.
$daemonAdmin = $serviceMode -or $elevatedOk
$daemonState = if ($daemonAdmin) { $systemDir } else { $userStateDir }
$parts = @(@{ Script = "dlp_agent.py"; Label = "Agent DLP"; Log = (Join-Path $daemonState "logs\dlp-startup.log") })
# Tanpa admin, visibility tidak bisa menulis state\ (admin-only): sudah disebut di peringatan.
if ($visOn -and $elevatedOk) {
    $parts += @{ Script = "visibility_agent.py"; Label = "Aktivitas PC (visibility)"; Log = (Join-Path $systemDir "logs\visibility.log") }
}
if ($RemoteToken) {
    $parts += @{ Script = "remote_agent.py"; Label = "Remote assist"; Log = (Join-Path $userStateDir "remote_agent.log") }
}
$ready = Wait-AgentReady -Parts $parts -StateDir $daemonState -NeedPanel (-not $SkipPanelCheck) -Seconds 90
# CAKRA-92: di uji lapangan 2.13.0 Python admin tidak bisa membaca file agen selama
# lebih dari satu menit setelah disalin, jadi task admin mati sebelum file terbaca
# (RestartCount habis). Tunggu file terbaca (maks ~3 menit), lalu jalankan ulang task.
if (-not $ready -and -not $serviceMode) {
    $missingNow = @($parts | Where-Object { -not (Test-AgentProcess $_.Script) })
    if ($missingNow.Count -gt 0) {
        Write-Step "Menunggu file agent bisa dibaca Python, lalu menjalankan ulang task yang belum berjalan"
        $readErr = Test-PythonCanRead -Python $py -Path (Join-Path $TargetDir "dlp_agent.py") -Tries 90
        if ($readErr) {
            Write-Err "Python masih tidak bisa membaca $TargetDir\dlp_agent.py setelah ~3 menit ($readErr)"
            Show-ReadDiagnostics -File (Join-Path $TargetDir "dlp_agent.py")
        } else {
            $taskFor = @{ "dlp_agent.py" = $TaskNameSystem;
                          "visibility_agent.py" = $TaskNameVisibility; "remote_agent.py" = $TaskNameRemote }
            foreach ($m in $missingNow) {
                $tn = $taskFor[$m.Script]
                if ($tn) {
                    try { Stop-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue } catch { }
                    try { Start-ScheduledTask -TaskName $tn -ErrorAction Stop; Write-Ok "Task $tn dijalankan ulang" }
                    catch { Write-Err "Task $tn tidak bisa dijalankan: $($_.Exception.Message)" }
                }
            }
            $ready = Wait-AgentReady -Parts $parts -StateDir $daemonState -NeedPanel (-not $SkipPanelCheck) -Seconds 90
        }
    }
}

Write-Host ""
if ($ready) { Write-Host "=== SELESAI ===" -ForegroundColor Green }
else { Write-Host "=== TERPASANG, TETAPI BELUM BERJALAN DENGAN BENAR ===" -ForegroundColor Red }
Write-Host "  Panel   : $($cfg.panel_url)"
Write-Host "  Mode    : $(if ($serviceMode) { "Windows service" } elseif ($serviceFallback) { "scheduled task (admin) - service gagal, lihat pesan di atas" } elseif ($elevatedOk) { "scheduled task per-user (admin)" } else { "scheduled task per-user (TANPA admin, blokir USB tidak jalan)" })"
Write-Host "  Config  : $cfgPath"
Write-Host "  User cfg: $userCfgPath"
if ($RemoteToken) {
    Write-Host "  Remote  : $TaskNameRemote (on-logon, pythonw). Panel menentukan per peran operator:"
    Write-Host "            tanya dulu (dialog) atau langsung (bar merah + pemberitahuan, tanpa dialog)."
} else {
    Write-Host "  Remote  : tidak aktif"
}
Write-Host ""
Write-Host "Verifikasi task:"
# CAKRA-92: pola nama, bukan daftar: task yang tidak dipasang (mis. OutlookGuard) tidak memunculkan galat merah.
Write-Host "  Get-ScheduledTask -TaskName 'CakraDlp*' | Get-ScheduledTaskInfo | Format-Table TaskName,LastRunTime,LastTaskResult -AutoSize"
Write-Host "  Get-WinEvent -FilterHashtable @{LogName='Application'; StartTime=(Get-Date).AddMinutes(-10)} | Where-Object { `$_.Message -match 'DLPAgentService|Python' } | Format-List"
if (-not $daemonAdmin) { Show-PerUserWarning $(if ($pyAdminOnly) { "" } else { $py }) }
if (-not $ready) {
    Write-Err "Agent belum berjalan dengan benar. Lihat baris merah dan isi log di atas."
    Write-Host "    Cek koneksi lagi: & `"$py`" `"$TargetDir\dlp_agent.py`" --config `"$(if ($daemonAdmin) { $cfgPath } else { $userCfgPath })`" --check-panel"
    exit 2
}
exit 0
} finally {
    Stop-InstallLog
}
