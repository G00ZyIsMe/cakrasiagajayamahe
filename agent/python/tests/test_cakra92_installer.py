#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAKRA-92: field test of agent 2.13.0 on Windows (Python 3.14). Admin Python could not
read the agent files for more than 50 seconds, pip printed a red ERROR for yara-python,
the suggested task check named a task that was never created, and only screen snippets
of the install reached the team.

Static checks on Install-PythonAgent.ps1, plus pwsh runs of the install log (token
redaction, log kept on exit) and of Invoke-ExeQuiet when pwsh is available
(CAKRA_PWSH or pwsh on PATH)."""
from __future__ import annotations

import glob
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALLER = os.path.join(ROOT, "Install-PythonAgent.ps1")


def _ps() -> str:
    with open(INSTALLER, encoding="utf-8") as fh:
        return fh.read()


def _pwsh() -> str | None:
    p = os.environ.get("CAKRA_PWSH") or shutil.which("pwsh")
    return p if p and os.path.exists(p) else None


def _fn(ps: str, name: str) -> str:
    start = ps.index("function %s" % name)
    return ps[start:ps.index("\n}\n", start) + 3]


class InstallerText(unittest.TestCase):
    ps = _ps()

    def test_ascii_only(self):
        self.assertTrue(self.ps.isascii())

    def test_whole_script_logged(self):
        start = self.ps.index("$InstallLog = Start-InstallLog")
        self.assertLess(start, self.ps.index("if ($Upgrade) {"))
        self.assertLess(start, self.ps.index("if ($Uninstall) {\n"))
        self.assertIn("try {", self.ps[start:start + 200])
        self.assertTrue(self.ps.rstrip().endswith("} finally {\n    Stop-InstallLog\n}"))
        stop = _fn(self.ps, "Stop-InstallLog")
        for secret in ("$Token", "$RemoteToken", "$EnrollCode", "$UninstallCode"):
            self.assertIn(secret, stop)
        self.assertIn("Host Application", stop)

    def test_yara_quiet(self):
        block = self.ps[self.ps.index("# CAKRA-83: aturan YARA"):]
        block = block[:block.index("if ($RemoteToken)")]
        self.assertIn("Install-YaraEngine -Python $py", block)
        fn = _fn(self.ps, "Install-YaraEngine")
        self.assertEqual(fn.count("Invoke-ExeQuiet"), 2)       # CAKRA-93: yara-python, then yara-x
        self.assertNotIn("Invoke-Exe -FilePath", fn)
        self.assertLess(fn.index('yara-python>=4.3,<5'), fn.index('yara-x>=1.0,<2'))

    def test_task_check_uses_pattern(self):
        self.assertIn("Get-ScheduledTask -TaskName 'CakraDlp*'", self.ps)
        self.assertNotIn("'$TaskNameOutlook' | Get-ScheduledTaskInfo", self.ps)

    def test_no_recursive_grants(self):
        # field test 2.13.0: "/inheritance:r /grant:r ... /T" left every agent file with an empty DACL
        for line in self.ps.splitlines():
            if '"icacls.exe"' in line and "/grant:r" in line:
                self.assertNotIn(" /T", line, line)
        self.assertIn("Set-ChildrenInherit -Dir $TargetDir", self.ps)
        self.assertIn('Test-PythonCanRead -Python $py -Path (Join-Path $TargetDir "dlp_agent.py") -Tries 3', self.ps)

    def test_read_diagnostics(self):
        fn = _fn(self.ps, "Show-ReadDiagnostics")
        for want in ("[System.IO.File]::Open", "SecurityCenter2", "Get-MpThreatDetection",
                     "Zone.Identifier", "WindowsApps"):
            self.assertIn(want, fn)
        self.assertIn("Show-ReadDiagnostics -File $File", _fn(self.ps, "Show-ServiceDiagnostics"))

    def test_tasks_restarted_once_readable(self):
        block = self.ps[self.ps.index("$ready = Wait-AgentReady"):self.ps.index('Write-Host "=== SELESAI ==="')]
        self.assertIn("-Seconds 90", block)
        self.assertIn("Test-PythonCanRead -Python $py", block)
        self.assertIn("Start-ScheduledTask -TaskName $tn", block)
        self.assertEqual(block.count("Wait-AgentReady"), 2)


@unittest.skipUnless(_pwsh(), "pwsh not available")
class InstallLogRun(unittest.TestCase):
    def test_log_redacts_and_survives_exit(self):
        ps = _ps()
        body = ps[ps.index('$InstallLog = ""\nfunction Start-InstallLog'):ps.index("$InstallLog = Start-InstallLog")]
        work = tempfile.mkdtemp(prefix="cakra92-")
        try:
            script = os.path.join(work, "t.ps1")
            with open(script, "w", encoding="utf-8") as fh:
                fh.write('param([string]$Token="tok_SECRET_123456",[string]$RemoteToken="",'
                         '[string]$EnrollCode="CKE-ABCDEF-999",[string]$UninstallCode="")\n')
                fh.write(body)
                fh.write('$env:ProgramData=""\n$env:TEMP="%s"\n' % work)
                fh.write('$InstallLog = Start-InstallLog\ntry {\n'
                         '  Write-Host "token tok_SECRET_123456 code CKE-ABCDEF-999"\n  exit 3\n'
                         '} finally { Stop-InstallLog }\n')
            r = subprocess.run([_pwsh(), "-NoProfile", "-File", script], capture_output=True,
                               text=True, timeout=120)
            self.assertEqual(r.returncode, 3, r.stderr)
            logs = glob.glob(os.path.join(work, "install-*.log"))
            self.assertEqual(len(logs), 1)
            with open(logs[0], encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("token [disembunyikan] code [disembunyikan]", text)
            self.assertNotIn("SECRET", text)
            self.assertNotIn("ABCDEF", text)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_children_reset_skips_locked_items(self):
        ps = _ps()
        work = tempfile.mkdtemp(prefix="cakra92-")
        try:
            for d in ("state", "data", "native"):
                os.makedirs(os.path.join(work, "agent", d))
            for name in ("dlp_agent.py", "dlp_config.json"):
                open(os.path.join(work, "agent", name), "w").close()
            script = os.path.join(work, "c.ps1")
            with open(script, "w", encoding="utf-8") as fh:
                fh.write('$script:calls = @()\n'
                         'function Invoke-Exe { param($FilePath, $Arguments, [switch]$Hidden) '
                         '$script:calls += $Arguments; if ($Arguments -match "native") { return 5 }; return 0 }\n')
                fh.write(_fn(ps, "Set-ChildrenInherit"))
                fh.write('$bad = Set-ChildrenInherit -Dir "%s" -Skip @("state", "data", "dlp_config.json")\n'
                         'Write-Output "bad=$bad"\n$script:calls | ForEach-Object { Write-Output "call=$_" }\n'
                         % os.path.join(work, "agent"))
            r = subprocess.run([_pwsh(), "-NoProfile", "-File", script], capture_output=True,
                               text=True, timeout=120)
            out = r.stdout
            self.assertIn("bad=1", out, r.stderr)
            calls = [l for l in out.splitlines() if l.startswith("call=")]
            self.assertEqual(len(calls), 2, out)
            self.assertTrue(all("/reset /T /C /Q" in c for c in calls))
            self.assertTrue(any("dlp_agent.py" in c for c in calls))
            self.assertFalse(any(x in out for x in ("state\"", "data\"", "dlp_config.json")))
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_exe_quiet_returns_last_stderr_line(self):
        ps = _ps()
        work = tempfile.mkdtemp(prefix="cakra92-")
        try:
            script = os.path.join(work, "q.ps1")
            py = shutil.which("python3") or "python3"
            with open(script, "w", encoding="utf-8") as fh:
                fh.write(_fn(ps, "Invoke-ExeQuiet"))
                fh.write('$r = Invoke-ExeQuiet -FilePath "%s" -Arguments "-c `"import sys;print(1);'
                         "sys.stderr.write('ERROR: No matching distribution found for yara-python\\n');"
                         'sys.exit(1)`""\nWrite-Output "code=$($r.Code)|$($r.Last)"\n' % py)
            r = subprocess.run([_pwsh(), "-NoProfile", "-File", script], capture_output=True,
                               text=True, timeout=120)
            self.assertIn("code=1|ERROR: No matching distribution found for yara-python", r.stdout, r.stderr)
        finally:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
