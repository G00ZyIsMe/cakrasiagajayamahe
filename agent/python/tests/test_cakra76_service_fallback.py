#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAKRA-76: on a real PC the Windows service install failed with
"can't open file ...dlp_service_windows.py: [Errno 13] Permission denied" and the
installer exited after the old agent was already stopped, leaving no daemon.

Static checks on Install-PythonAgent.ps1, plus runs of its service functions and of
the service/task part of the main script with Windows cmdlets mocked, when pwsh is
available (CAKRA_PWSH or pwsh on PATH)."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALLER = os.path.join(ROOT, "Install-PythonAgent.ps1")


def _ps():
    with open(INSTALLER, encoding="utf-8") as fh:
        return fh.read()


class InstallerText(unittest.TestCase):
    ps = _ps()

    def test_ascii_only(self):
        # Windows PowerShell 5.1 reads a BOM-less script as ANSI.
        self.assertTrue(self.ps.isascii())

    def test_service_failure_does_not_exit(self):
        block = self.ps[self.ps.index("$serviceFallback = $false\nif ($serviceMode)"):
                        self.ps.index("# USER CONFIG")]
        self.assertNotIn("exit", block)
        self.assertIn("Install-DLPService -Python $py -Dir $TargetDir", block)
        self.assertIn("Resolve-ServiceFailure", block)
        self.assertIn("$serviceMode = $false", block)
        self.assertIn("$serviceFallback = $true", block)
        # the old hard exit at the install step is gone
        self.assertNotRegex(self.ps, r'Instalasi service gagal \(exit \$installCode\)\."\s*\n\s*exit 1')

    def test_task_created_after_fallback(self):
        svc = self.ps.index("$serviceFallback = $false\nif ($serviceMode)")
        task = self.ps.index("if (-not $serviceMode) {\n    # Elevated hanya bila")
        verify = self.ps.index("$ready = Wait-AgentReady")
        self.assertLess(svc, task)
        self.assertLess(task, verify)
        self.assertIn('elseif ($serviceFallback) { "scheduled task (admin) - service gagal, lihat pesan di atas" }',
                      self.ps)

    def test_use_service_still_hard_fails(self):
        fn = self.ps[self.ps.index("function Resolve-ServiceFailure"):]
        fn = fn[:fn.index("\n}\n")]
        self.assertRegex(fn, r"if \(\$UseService\) \{[^}]*exit 1")
        self.assertLess(fn.index("Show-ServiceDiagnostics"), fn.index("exit 1"))
        self.assertLess(fn.index("Remove-DLPServiceSafe"), fn.index("exit 1"))

    def test_old_service_stopped_in_service_mode_before_copy(self):
        mode = self.ps[self.ps.index('Write-Step "Mode: Windows service'):self.ps.index("# COPY")]
        self.assertIn("Remove-DLPServiceSafe", mode)

    def test_precheck_before_install(self):
        fn = self.ps[self.ps.index("function Install-DLPService"):]
        fn = fn[:fn.index("\n}\n")]
        self.assertLess(fn.index("Stop-OldServiceProcesses"), fn.index("--startup=auto install"))
        self.assertLess(fn.index("Test-PythonCanRead"), fn.index("--startup=auto install"))
        self.assertIn('-eq "Running"', fn)
        self.assertRegex(fn, r"for \(\$attempt = 1; \$attempt -le \$InstallAttempts")

    def test_unrelated_pythonservice_not_killed(self):
        fn = self.ps[self.ps.index("function Get-OldServiceProcesses"):]
        fn = fn[:fn.index("\n}\n")]
        self.assertIn("$others -notcontains", fn)


def _pwsh():
    exe = os.environ.get("CAKRA_PWSH") or shutil.which("pwsh")
    return exe if exe and os.path.exists(exe) else None


MOCKS = r'''
$ErrorActionPreference = "Stop"
$src = Get-Content -LiteralPath $args[0] -Raw
$work = $args[1]
$ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
$skip = @("Remove-DLPServiceSafe", "New-UserTask", "Invoke-Exe")
foreach ($f in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    if ($skip -notcontains $f.Name) { . ([scriptblock]::Create($f.Extent.Text)) }
}
$ServiceName = "DLPAgentService"; $TaskNameSystem = "CakraDlpAgentSystem"
$Interval = 60; $ConfigRefresh = 300; $EnablePrevent = $false
$UseService = ($env:TEST_USESERVICE -eq "1")
$script:svc = $null          # $null = not registered, else status string
$script:procs = @()          # leftover service processes
$script:sticky = $false      # processes survive Stop-Process
$script:installCode = 0
$script:failsLeft = 0
$script:startOk = $true
$script:calls = @()
function Start-Sleep { param([int]$Seconds) }
function Wait-Process { param($Id, $Timeout, $ErrorAction) }
function Stop-Process { param($Id, [switch]$Force, $ErrorAction)
    $script:calls += "kill:$Id"; if (-not $script:sticky) { $script:procs = @() } }
function Get-Service { param($Name, $ErrorAction)
    if ($script:svc) { [pscustomobject]@{ Name = $Name; Status = $script:svc } } }
function Get-CimInstance { param($ClassName, $Filter, $ErrorAction)
    if ($ClassName -eq "Win32_Process") { $script:procs } else { @() } }
function cmd.exe { $script:calls += "cmd:$($args -join ' ')" }
function icacls.exe { "ICACLS-DIAG $($args[0])" }
function Invoke-Exe { param($FilePath, $Arguments, [switch]$Hidden)
    $script:calls += "exe:$Arguments"
    if ($Arguments -match "--startup=auto install") {
        if ($script:failsLeft -gt 0) { $script:failsLeft -= 1; if ($script:failsLeft -eq 0) { $script:installCode = 0 }; return 2 }
        if ($script:installCode -eq 0) { $script:svc = "Stopped" }; return $script:installCode }
    if ($Arguments -match "^start ") { if ($script:startOk) { $script:svc = "Running" } }
    return 0 }
function Remove-DLPServiceSafe { $script:calls += "remove-service"; $script:svc = $null }
'''

UNITS = MOCKS + r'''
$good = Join-Path $work "good"; New-Item -ItemType Directory -Path $good | Out-Null
Set-Content -LiteralPath (Join-Path $good "dlp_service_windows.py") -Value "x"
$bad = Join-Path $work "bad"
New-Item -ItemType Directory -Path (Join-Path $bad "dlp_service_windows.py") -Force | Out-Null

"read_ok=" + ($null -eq (Test-PythonCanRead -Python $env:TEST_PY -Path (Join-Path $good "dlp_service_windows.py")))
"read_bad=" + (Test-PythonCanRead -Python $env:TEST_PY -Path (Join-Path $bad "dlp_service_windows.py") -Tries 2)

# 1. pre-check: python cannot open the file -> no install attempted
$script:calls = @()
"r1=" + (Install-DLPService -Python $env:TEST_PY -Dir $bad -StartWaitSeconds 0)
"r1_install=" + [bool]($script:calls -match "install")

# 2. old pythonservice.exe still alive: killed, then install succeeds and service runs
$script:calls = @(); $script:procs = @([pscustomobject]@{ ProcessId = 4242; Name = "pythonservice.exe"; CommandLine = "" })
"r2=" + ($null -eq (Install-DLPService -Python $env:TEST_PY -Dir $good -StartWaitSeconds 0))
"r2_killed=" + [bool]($script:calls -contains "kill:4242")

# 3. old process cannot be stopped
$script:svc = $null; $script:sticky = $true
$script:procs = @([pscustomobject]@{ ProcessId = 77; Name = "pythonservice.exe"; CommandLine = "" })
"r3=" + (Install-DLPService -Python $env:TEST_PY -Dir $good -StartWaitSeconds 0)
$script:sticky = $false; $script:procs = @()

# 4. install command fails (the field case: exit 2)
$script:svc = $null; $script:installCode = 2
"r4=" + (Install-DLPService -Python $env:TEST_PY -Dir $good -StartWaitSeconds 0)
$script:installCode = 0

# 5. installed but does not start
$script:svc = $null; $script:startOk = $false
"r5=" + (Install-DLPService -Python $env:TEST_PY -Dir $good -StartWaitSeconds 0)
$script:startOk = $true

# 7. transient failure (the field case): install fails twice with exit 2, third attempt works
$script:calls = @(); $script:svc = $null; $script:failsLeft = 2; $script:installCode = 2
"r7=" + ($null -eq (Install-DLPService -Python $env:TEST_PY -Dir $good -StartWaitSeconds 0))
"r7_installs=" + @($script:calls | Where-Object { $_ -match "--startup=auto install" }).Count
$script:installCode = 0

# 6. diagnostics + cleanup + continue
$script:calls = @(); $script:svc = "Stopped"
$script:procs = @([pscustomobject]@{ ProcessId = 99; Name = "pythonservice.exe"; CommandLine = "" })
"r6=" + (Resolve-ServiceFailure -Reason "perintah install service gagal (exit 2)" -Dir $bad)
"r6_removed=" + [bool]($script:calls -contains "remove-service")
'''

MAIN = MOCKS + r'''
# The service + user config + daemon task part of the real main script, run as is.
$start = $src.IndexOf('$serviceFallback = $false')
$end = $src.IndexOf("# CLIPBOARD TASK")
$main = $src.Substring($start, $end - $start)
$env:LOCALAPPDATA = Join-Path $work "appdata"
$TargetDir = Join-Path $work "target"
New-Item -ItemType Directory -Path $TargetDir | Out-Null
Set-Content -LiteralPath (Join-Path $TargetDir "dlp_service_windows.py") -Value "x"
$py = $env:TEST_PY; $cfgPath = Join-Path $TargetDir "dlp_config.json"
$cfg = '{"watch_paths":[],"agent_state_dir":"state","actions_config":{"log_db_path":"","quarantine_dir":"","encrypted_dir":"","report_dir":""}}' | ConvertFrom-Json
$RemoteToken = ""; $serviceMode = $true; $pyAdminOnly = $true; $elevatedOk = $true
$script:installCode = [int]$env:TEST_INSTALL_CODE
$script:tasks = @()
function New-ScheduledTaskTrigger { "trigger" }
function New-UserTask { param($Name, $Exe, $Arguments, $Triggers, $RunLevel, $RestartCount, $RestartMinutes, $TimeLimitMinutes)
    $script:tasks += "$Name|$RunLevel|$Arguments" }
. ([scriptblock]::Create($main))
"serviceMode=$serviceMode"
"fallback=$serviceFallback"
foreach ($t in $script:tasks) { "task=$t" }
"removed=" + [bool]($script:calls -contains "remove-service")
# Wait-AgentReady/Test-AgentProcess must look at the task daemon now, not the service
"svcCheck=" + (Test-AgentProcess "dlp_agent.py")
'''


@unittest.skipUnless(_pwsh(), "pwsh not available (set CAKRA_PWSH)")
class ServiceFallbackBehaviour(unittest.TestCase):
    def _run(self, script, **env):
        work = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, work, True)
        path = os.path.join(work, "h.ps1")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(script)
        return subprocess.run([_pwsh(), "-NoProfile", "-NonInteractive", "-File", path, INSTALLER, work],
                              env={**os.environ, "TEST_PY": sys.executable, **env},
                              capture_output=True, text=True, timeout=180)

    def test_units(self):
        r = self._run(UNITS)
        out = r.stdout
        self.assertEqual(r.returncode, 0, out + r.stderr)
        for want in ("read_ok=True", "read_bad=", "r1=Python admin tidak bisa membuka", "r1_install=False",
                     "r2=True", "r2_killed=True",
                     "r3=proses lama masih hidup dan tidak bisa dihentikan (PID 77)",
                     "r4=perintah install service gagal (exit 2) setelah 5 percobaan",
                     "r5=service terpasang tetapi tidak mau berjalan (status: Stopped)",
                     "[!] Windows service DLPAgentService tidak bisa dipasang: perintah install service gagal (exit 2)",
                     "FOLDER (seharusnya file)", "ICACLS-DIAG", "masih terdaftar, status Stopped",
                     "Proses lama masih hidup: PID 99 pythonservice.exe",
                     "Lanjut dengan scheduled task admin (CakraDlpAgentSystem)",
                     "r7=True", "r7_installs=3", "percobaan 3 dari 5",
                     "r6=True", "r6_removed=True"):
            self.assertIn(want, out)
        # the directory case gives Python's own error, not just an exit code
        self.assertRegex(out, r"read_bad=.*(Errno|Error)")

    def test_field_case_falls_back_to_admin_task(self):
        r = self._run(MAIN, TEST_INSTALL_CODE="2")
        out = r.stdout
        self.assertEqual(r.returncode, 0, out + r.stderr)
        for want in ("perintah install service gagal (exit 2) setelah 5 percobaan", "serviceMode=False", "fallback=True",
                     "removed=True", "Service gagal: daemon DLP dipasang sebagai scheduled task admin",
                     "svcCheck=False"):
            self.assertIn(want, out)
        tasks = [l for l in out.splitlines() if l.startswith("task=")]
        self.assertEqual(len(tasks), 1, out)
        name, level, args = tasks[0][5:].split("|", 2)
        self.assertEqual((name, level), ("CakraDlpAgentSystem", "Highest"))
        self.assertTrue(args.startswith("-E -s "), args)
        self.assertIn("dlp_config.json", args)
        self.assertIn("--daemon", args)
        self.assertNotIn("config-user.json", args)

    def test_use_service_hard_fails(self):
        r = self._run(MAIN, TEST_INSTALL_CODE="2", TEST_USESERVICE="1")
        out = r.stdout
        self.assertEqual(r.returncode, 1, out + r.stderr)
        self.assertIn("ICACLS-DIAG", out)
        self.assertIn("-UseService dipilih: BERHENTI", out)
        self.assertNotIn("task=", out)
        self.assertNotIn("serviceMode=", out)

    def test_service_ok_keeps_service_mode(self):
        r = self._run(MAIN, TEST_INSTALL_CODE="0")
        out = r.stdout
        self.assertEqual(r.returncode, 0, out + r.stderr)
        for want in ("Service berjalan: DLPAgentService", "serviceMode=True", "fallback=False", "removed=False"):
            self.assertIn(want, out)
        self.assertNotIn("task=", out)


if __name__ == "__main__":
    unittest.main()
