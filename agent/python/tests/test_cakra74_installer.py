#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAKRA-74: reinstall over an older TargetDir failed with "Access to the path
...\\dlp_config.json is denied" while reading the installed copy of the config.

Static checks on the PowerShell text, plus a behaviour check of the file helpers
that runs only when a pwsh binary is available (CAKRA_PWSH or pwsh on PATH)."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def _read(name):
    with open(os.path.join(ROOT, name), encoding="utf-8-sig") as fh:
        return fh.read()


def _section(ps, start, end):
    return ps.split(start, 1)[1].split(end, 1)[0]


class InstallerStatic(unittest.TestCase):
    def setUp(self):
        self.ps = _read("Install-PythonAgent.ps1")
        self.copy = _section(self.ps, "# COPY\n", "# DEPENDENCY\n")
        self.config = _section(self.ps, "# CONFIG\n", "# DLP BACKGROUND\n")

    def test_config_template_read_from_zip_not_target(self):
        self.assertNotIn("Get-Content $cfgPath", self.ps)
        self.assertIn('$cfgTemplate = Join-Path $scriptDir "dlp_config.json"', self.config)
        self.assertIn("Get-Content -LiteralPath $cfgTemplate -Raw -ErrorAction Stop", self.config)
        # the template is still required in the zip, but never copied over the old file
        self.assertIn('"VisibilityWatchdog.ps1","dlp_config.json")', self.ps)
        self.assertIn('if ($f -eq "dlp_config.json") { continue }', self.copy)

    def test_old_items_removed_before_copy(self):
        repair = self.copy.index("Repair-TargetDir $TargetDir")
        remove = self.copy.index("Remove-OldItem (Join-Path $TargetDir $f)")
        first_copy = self.copy.index("Copy-Item -LiteralPath $src")
        self.assertLess(repair, remove)
        self.assertLess(remove, first_copy)
        self.assertIn('@("dlp_config.json", "integrity.json", "browser_guard.cmd")', self.copy)

    def test_every_copy_and_write_stops_on_error(self):
        for line in self.ps.splitlines():
            s = line.strip()
            if s.startswith("Copy-Item") or ("Copy-Item " in s and "Remove-Item" in s):
                self.assertIn("-ErrorAction Stop", s, s)
            if s.startswith("New-Item -ItemType Directory") and "$TargetDir" in s:
                self.assertIn("-ErrorAction Stop", s, s)
        self.assertIn("Set-Content -LiteralPath $cfgPath -Encoding UTF8 -ErrorAction Stop", self.config)
        self.assertEqual(self.copy.count("Copy-Item -LiteralPath"), 2)
        self.assertGreaterEqual(self.copy.count("Invoke-FileStep"), 5)

    def test_config_locked_before_token_written(self):
        create = self.config.index("Membuat $cfgPath")
        lock = self.config.index("/inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F *${mySid}:R")
        write = self.config.index("$cfgJson | Set-Content")
        self.assertLess(create, lock)
        self.assertLess(lock, write)
        # lock failure is fatal: no token in a file Users can read
        fail = _section(self.config, "if ($aclCode -ne 0) {", "Invoke-FileStep -What \"Menulis")
        self.assertIn("exit 1", fail)
        self.assertIn("Show-AccessHelp $cfgPath", fail)

    def test_acl_properties_kept(self):
        # CAKRA-37/71: code admin-only, Users read, state/data admin-only, owner Administrators
        self.assertIn('/setowner *S-1-5-32-544 /T /C /Q', self.copy)
        # CAKRA-92: folders get the ACL, children inherit (/reset); "/grant:r ... /T" left files
        # with an empty DACL on a real Windows 11 PC.
        self.assertIn('/inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F '
                      '*S-1-5-32-545:(OI)(CI)RX /Q"', self.copy)
        self.assertIn('/inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F /Q"',
                      self.copy)
        self.assertNotRegex(self.ps, r"/grant:r [^\n]*/T")
        self.assertIn('Set-ChildrenInherit -Dir $TargetDir -Skip @("state", "data", "dlp_config.json")', self.copy)
        self.assertIn('$bad += Set-ChildrenInherit -Dir $dp', self.copy)
        helper = _section(self.ps, "function Set-ChildrenInherit {", "\n}\n")
        self.assertIn("/reset /T /C /Q", helper)
        self.assertLess(self.copy.index("$oldCfg`\" /inheritance:r"), self.copy.index("Set-ChildrenInherit -Dir $TargetDir"))
        self.assertNotIn("S-1-1-0", self.ps)          # Everyone
        self.assertNotIn("/grant *", self.ps.replace("/grant:r *", ""))  # no additive grants
        self.assertNotRegex(self.ps, r"S-1-5-32-545:\(OI\)\(CI\)(F|M|W)")
        self.assertNotRegex(self.ps, r"\$\{mySid\}:(F|M|W)")

    def test_repair_resets_root_without_recursing_into_state(self):
        fn = _section(self.ps, "function Repair-TargetDir {", "\nfunction ")
        self.assertIn('takeown.exe" -Arguments "/F `"$Path`" /A"', fn)
        self.assertIn("/reset /Q", fn)
        self.assertNotIn("/T", fn)   # a recursive reset would loosen state\\ and data\\
        self.assertIn("(OI)(CI)RX /Q", fn)
        self.assertEqual(fn.count("exit 1"), 3)

    def test_every_icacls_result_checked(self):
        lines = self.ps.splitlines()
        for i, line in enumerate(lines):
            if '"icacls.exe"' not in line and '"takeown.exe"' not in line:
                continue
            # Reset-ItemAccess returns the combined result to its caller (CAKRA-92: 3 steps)
            if "function Reset-ItemAccess" in "\n".join(lines[max(0, i - 8):i]):
                continue
            self.assertRegex(line.strip(), r"^\$\w+ = Invoke-Exe", line)
            var = line.strip().split(" =", 1)[0]
            follow = "\n".join(lines[i + 1:i + 4])
            self.assertIn("if (%s -ne 0)" % var, follow, line)
        reset = _section(self.ps, "function Reset-ItemAccess {", "\n}\n")
        self.assertIn("return (($c1 -eq 0) -and ($c2 -eq 0))", reset)

    def test_processes_and_service_waited_for(self):
        self.assertIn("Wait-Process -Id $proc.ProcessId -Timeout 10", self.ps)
        svc = _section(self.ps, "function Remove-DLPServiceSafe {", "\nfunction ")
        self.assertIn('WaitForStatus("Stopped"', svc)
        self.assertIn("Stop-Process -Id $svcPid -Force", svc)

    def test_help_names_commands_and_prints_acl(self):
        help_fn = _section(self.ps, "function Show-AccessHelp {", "\nfunction ")
        for needle in ("& icacls.exe $Path", "takeown /F", "/reset", "Remove-Item -LiteralPath",
                       "Stop-ScheduledTask", "restart PC", "FOLDER"):
            self.assertIn(needle, help_fn)


class DeployVisibilityStatic(unittest.TestCase):
    def test_copy_and_config_write_guarded(self):
        ps = _read("Deploy-PythonVisibility.ps1")
        self.assertIn("function Show-AccessHelp", ps)
        self.assertIn("Show-AccessHelp $ConfigPath", ps)
        self.assertIn("Remove-Item -LiteralPath $dst -Force -ErrorAction Stop", ps)
        self.assertIn("Copy-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop", ps)
        self.assertIn('Invoke-FileStep -What "Menulis $ConfigPath"', ps)
        # config keeps its locked ACL: written in place, never removed or reset
        self.assertNotIn("Remove-Item -LiteralPath $ConfigPath", ps)
        self.assertNotIn("/reset", ps)


def _pwsh():
    exe = os.environ.get("CAKRA_PWSH") or shutil.which("pwsh")
    return exe if exe and os.path.exists(exe) else None


HARNESS = r'''
$ErrorActionPreference = "Stop"
$src = Get-Content -LiteralPath $args[0] -Raw
$ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
$want = @("Write-Step","Write-Ok","Write-Err","Show-AccessHelp","Invoke-FileStep","Remove-OldItem")
foreach ($f in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    if ($want -contains $f.Name) { . ([scriptblock]::Create($f.Extent.Text)) }
}
function Reset-ItemAccess { param([string]$Path) $script:resetCalls += 1; return $true }
function Start-Sleep { param([int]$Seconds) }
$script:resetCalls = 0
$work = $args[1]

# 1. retry: fails twice (file in use), then succeeds
$script:n = 0
Invoke-FileStep -What "uji" -Path $work -Action { $script:n += 1; if ($script:n -lt 3) { throw "in use" } }
"retry=$script:n"

# 2. result assigned in the action reaches script scope (installer uses $script:cfg)
$tpl = Join-Path $work "tpl.json"
Set-Content -LiteralPath $tpl -Value '{"panel_url":"","dlp_token":""}'
$cfg = $null
Invoke-FileStep -What "baca" -Path $tpl -Action { $script:cfg = Get-Content -LiteralPath $tpl -Raw -ErrorAction Stop | ConvertFrom-Json }
"cfg=" + ($null -ne $cfg -and $cfg.PSObject.Properties.Name -contains "dlp_token")

# 3. a FOLDER named dlp_config.json (Get-Content says "access denied" on a folder) is removed
$bad = Join-Path $work "dlp_config.json"
New-Item -ItemType Directory -Path (Join-Path $bad "x") -Force | Out-Null
Remove-OldItem $bad
"folder_removed=" + (-not (Test-Path -LiteralPath $bad))
"reset_calls=$script:resetCalls"
'''

FAIL_HARNESS = r'''
$ErrorActionPreference = "Stop"
$src = Get-Content -LiteralPath $args[0] -Raw
$ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
foreach ($f in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    if (@("Write-Err","Show-AccessHelp","Invoke-FileStep") -contains $f.Name) { . ([scriptblock]::Create($f.Extent.Text)) }
}
function Start-Sleep { param([int]$Seconds) }
function icacls.exe { "ACL-DIAG $($args[0])" }
Invoke-FileStep -What "Menyalin uji" -Path "/tmp/nope.json" -Action { throw "Access to the path is denied." }
"not reached"
'''


@unittest.skipUnless(_pwsh(), "pwsh not available (set CAKRA_PWSH)")
class HelpersBehaviour(unittest.TestCase):
    def _run(self, script, work):
        path = os.path.join(work, "h.ps1")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(script)
        return subprocess.run([_pwsh(), "-NoProfile", "-NonInteractive", "-File", path,
                               os.path.join(ROOT, "Install-PythonAgent.ps1"), work],
                              capture_output=True, text=True, timeout=120)

    def test_retry_scope_and_folder_cleanup(self):
        work = tempfile.mkdtemp()
        try:
            r = self._run(HARNESS, work)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            for want in ("retry=3", "cfg=True", "folder_removed=True", "reset_calls=0"):
                self.assertIn(want, r.stdout, r.stdout + r.stderr)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_permanent_failure_exits_with_help(self):
        work = tempfile.mkdtemp()
        try:
            r = self._run(FAIL_HARNESS, work)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            out = r.stdout
            self.assertIn("Menyalin uji gagal: Access to the path is denied.", out)
            self.assertIn("ACL-DIAG /tmp/nope.json", out)
            self.assertIn("takeown /F", out)
            self.assertNotIn("not reached", out)
        finally:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
