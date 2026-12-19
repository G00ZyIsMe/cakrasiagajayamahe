#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAKRA-66: the agent is removed only with an uninstall code from the panel.

- CodeStore: signed list (RS256, panel key pin, kind, tenant, version) accepted,
  forged / other-tenant / replayed list refused; codes checked offline, single use,
  expiry, wrong code;
- verify(): online OK / online refused / panel away -> offline check, refused
  tries logged and queued; the queue is sent to the panel by flush();
- dlp_agent stores the list on a config pull and sends the queue;
- installer + visibility script + service wrapper: -Uninstall stops without a
  valid code before anything is removed; tasks locked; pwsh parse/behaviour checks
  when pwsh is available (CAKRA_PWSH or pwsh on PATH).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    HAS_CRYPTO = True
except Exception:  # pragma: no cover
    HAS_CRYPTO = False

import uninstall_guard as ug

ALPHA = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def _b64int(v):
    return base64.b64encode(v.to_bytes((v.bit_length() + 7) // 8, "big")).decode()


def _txt(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _code(seed):
    h = hashlib.sha256(seed.encode()).digest()
    return "".join(ALPHA[b % 32] for b in h[:16])


class Signer:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nums = self.key.public_key().public_numbers()
        self.pub = {"n": _b64int(nums.n), "e": _b64int(nums.e)}
        self.fp = hashlib.sha256(("%s.%s" % (self.pub["n"], self.pub["e"])).encode()).hexdigest()

    def config(self, version, codes, tenant="default", token_id=7, host="PC-KEU-01", kind=None):
        body = {"schema": 1, "kind": kind or "uninstall_codes", "tenant": tenant,
                "token_id": token_id, "host": host, "version": version, "spent": 0,
                "codes": [dict({"n": n, "sha256": ug.code_hash(tenant, token_id, n, c)},
                               **({"expires_at": exp} if exp else {}))
                          for n, c, exp in codes]}
        raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        sig = self.key.sign(raw, padding.PKCS1v15(), hashes.SHA256())
        return {"uninstall_version": version, "uninstall_payload": base64.b64encode(raw).decode(),
                "uninstall_signature": base64.b64encode(sig).decode(),
                "uninstall_pubkey": dict(self.pub), "uninstall_key_sha256": self.fp}


class NormalizeTests(unittest.TestCase):
    def test_typing_variants(self):
        code = _code("a")
        pretty = "-".join(code[i:i + 4] for i in range(0, 16, 4))
        self.assertEqual(ug.normalize(pretty.lower()), code)
        self.assertEqual(ug.normalize(" %s " % pretty.replace("-", " ")), code)
        self.assertEqual(ug.normalize("O1IL"[:4] + code[4:]), "0111" + code[4:])
        for bad in ("", "abc", code + "0", "U" + code[1:]):
            self.assertEqual(ug.normalize(bad), "")


@unittest.skipUnless(HAS_CRYPTO, "cryptography tidak terpasang")
class StoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.signer = Signer()

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="c66-agent-")
        self.cfg = {"policy_key_sha256": self.signer.fp, "panel_url": "https://panel.test"}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def store(self):
        return ug.CodeStore(self.tmp, self.cfg, log_fn=lambda *a: None)

    def test_accept_check_consume_and_persist(self):
        c1, c2 = _code("one"), _code("two")
        st = self.store()
        self.assertTrue(st.offer(self.signer.config(1, [(1, c1, 0), (2, c2, 0)]), "default"))
        ok, n, why = st.check(c1)
        self.assertTrue(ok, why)
        self.assertEqual(n, 1)
        st.consume(n)
        self.assertEqual(st.check(c1)[2], "kode sudah dipakai")
        again = self.store()                      # read back from state/ after restart
        self.assertEqual(again.version, 1)
        self.assertTrue(again.check(c2)[0])
        self.assertEqual(again.check(_code("nope"))[2], "kode uninstall salah")
        self.assertEqual(again.check("xx")[2], "format kode salah")
        raw = _txt(os.path.join(self.tmp, "uninstall_codes.json"))
        self.assertNotIn(c1, raw)                 # only hashes are stored

    def test_expiry(self):
        c = _code("exp")
        st = self.store()
        st.offer(self.signer.config(1, [(1, c, time.time() - 10)]), "default")
        self.assertEqual(st.check(c)[2], "kode kedaluwarsa")

    def test_refused_lists(self):
        c = _code("x")
        st = self.store()
        good = self.signer.config(3, [(1, c, 0)])
        self.assertTrue(st.offer(good, "default"))
        # older version of the same PC (replay)
        self.assertFalse(st.offer(self.signer.config(2, [(1, c, 0)]), "default"))
        # other tenant
        self.assertFalse(st.offer(self.signer.config(4, [(1, c, 0)], tenant="acme"), "default"))
        # wrong kind (a signed agent policy replayed as a list)
        self.assertFalse(st.offer(self.signer.config(5, [(1, c, 0)], kind="agent_policy"), "default"))
        # forged payload
        forged = dict(self.signer.config(6, [(1, _code("evil"), 0)]))
        forged["uninstall_payload"] = good["uninstall_payload"]
        forged["uninstall_version"] = 9
        body = json.loads(base64.b64decode(good["uninstall_payload"]))
        body["version"] = 9
        forged["uninstall_payload"] = base64.b64encode(json.dumps(body).encode()).decode()
        self.assertFalse(st.offer(forged, "default"))
        self.assertEqual(st.state, "rejected")
        # another panel key than the pin
        other = Signer()
        self.assertFalse(st.offer(other.config(7, [(1, c, 0)]), "default"))
        self.assertEqual(st.version, 3)
        # a reinstall with a new PC token starts again at version 1
        self.assertTrue(st.offer(self.signer.config(1, [(1, c, 0)], token_id=8), "default"))
        # panel without the feature: nothing changes
        self.assertFalse(st.offer({"mode": "detect"}, "default"))
        self.assertEqual(st.version, 1)


class FakeShipper:
    calls = []
    answer = (True, 200, '{"ok": true}')

    def __init__(self, cfg, state_dir, log_fn=print):
        self.cfg = cfg

    def _request(self, method, path, payload=None, timeout=None, extra_headers=None):
        FakeShipper.calls.append((method, path, payload))
        return FakeShipper.answer


@unittest.skipUnless(HAS_CRYPTO, "cryptography tidak terpasang")
class VerifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.signer = Signer()

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="c66-verify-")
        self.cfg_path = os.path.join(self.tmp, "dlp_config.json")
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            json.dump({"panel_url": "https://panel.test", "dlp_token": "cakra_dlp_x",
                       "agent_state_dir": "./state",
                       "policy_key_sha256": self.signer.fp}, fh)
        self.state = os.path.join(self.tmp, "state")
        FakeShipper.calls = []
        self.code = _code("live")
        st = ug.CodeStore(self.state, {"policy_key_sha256": self.signer.fp}, log_fn=lambda *a: None)
        st.offer(self.signer.config(1, [(4, self.code, 0)]), "default")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_verify(self, code):
        return ug.verify([self.cfg_path], code, "budi", shipper_cls=FakeShipper,
                         log_fn=lambda *a: None)

    def log(self):
        p = os.path.join(self.state, "logs", "uninstall.log")
        return _txt(p) if os.path.exists(p) else ""

    def pending(self):
        p = os.path.join(self.state, "uninstall_pending.jsonl")
        if not os.path.exists(p):
            return []
        return [json.loads(x) for x in _txt(p).splitlines() if x]

    def test_state_dir_relative_to_config(self):
        self.assertEqual(ug.state_dir_of(self.cfg_path, {"agent_state_dir": "./state"}), self.state)
        self.assertEqual(ug.state_dir_of(self.cfg_path, {}), self.state)

    def test_online_ok(self):
        FakeShipper.answer = (True, 200, '{"ok": true, "n": 4}')
        rc, _ = self.run_verify(self.code)
        self.assertEqual(rc, ug.EXIT_OK)
        self.assertEqual(FakeShipper.calls[0][1], "/api/dlp/agent/uninstall")
        self.assertEqual(FakeShipper.calls[0][2]["code"], self.code)
        self.assertIn("DIIZINKAN (online)", self.log())

    def test_online_refused_no_offline_fallback(self):
        FakeShipper.answer = (False, 403, '{"ok": false, "refused": true, "detail": "kode sudah dipakai"}')
        rc, msg = self.run_verify(self.code)   # valid offline, but the panel said no
        self.assertEqual((rc, msg), (ug.EXIT_REFUSED, "kode sudah dipakai"))
        self.assertIn("DITOLAK (online)", self.log())
        self.assertEqual(self.pending(), [])   # the panel recorded it already

    def test_offline_ok_single_use(self):
        FakeShipper.answer = (False, 0, "timed out")
        rc, _ = self.run_verify(self.code.lower())
        self.assertEqual(rc, ug.EXIT_OK)
        self.assertEqual(self.pending()[-1]["result"], "ok")
        self.assertEqual(self.pending()[-1]["n"], 4)
        rc, msg = self.run_verify(self.code)
        self.assertEqual((rc, msg), (ug.EXIT_REFUSED, "kode sudah dipakai"))

    def test_offline_refused_is_logged_and_queued(self):
        FakeShipper.answer = (False, 502, "bad gateway")
        rc, msg = self.run_verify(_code("salah"))
        self.assertEqual((rc, msg), (ug.EXIT_REFUSED, "kode uninstall salah"))
        self.assertEqual(self.pending()[-1]["result"], "refused")
        self.assertEqual(self.pending()[-1]["user"], "budi")
        self.assertIn("DITOLAK (offline)", self.log())
        # the daemon sends the queue on its next config pull
        st = ug.CodeStore(self.state, {}, log_fn=lambda *a: None)
        FakeShipper.answer = (True, 200, '{"ok": true}')
        sh = FakeShipper({}, self.state)
        self.assertEqual(st.flush(sh), 1)
        self.assertEqual(FakeShipper.calls[-1][1], "/api/dlp/agent/uninstall/report")
        self.assertEqual(self.pending(), [])

    def test_flush_keeps_queue_while_panel_away(self):
        FakeShipper.answer = (False, 0, "down")
        self.run_verify(_code("salah"))
        st = ug.CodeStore(self.state, {}, log_fn=lambda *a: None)
        self.assertEqual(st.flush(FakeShipper({}, self.state)), 0)
        self.assertEqual(len(self.pending()), 1)

    def test_empty_code_and_no_list(self):
        FakeShipper.answer = (False, 0, "down")
        self.assertEqual(self.run_verify(""), (ug.EXIT_REFUSED, "kode uninstall kosong"))
        shutil.rmtree(self.state)
        rc, msg = self.run_verify(self.code)
        self.assertEqual(rc, ug.EXIT_REFUSED)
        self.assertIn("belum ada", msg)
        self.assertEqual(ug.verify([os.path.join(self.tmp, "nope.json")], self.code)[0],
                         ug.EXIT_ERROR)

    # ── CAKRA-84 ──
    def test_offline_ok_report_carries_proof_not_code(self):
        FakeShipper.answer = (False, 0, "timed out")
        rc, _ = self.run_verify(self.code)
        self.assertEqual(rc, ug.EXIT_OK)
        item = self.pending()[-1]
        self.assertEqual(item["proof"], ug.report_proof("default", 7, 4, self.code))
        self.assertNotIn(self.code, json.dumps(item))

    def test_online_ok_marks_code_used_locally(self):
        FakeShipper.answer = (True, 200, '{"ok": true, "n": 4}')
        self.assertEqual(self.run_verify(self.code)[0], ug.EXIT_OK)
        FakeShipper.answer = (False, 0, "down")
        self.assertEqual(self.run_verify(self.code), (ug.EXIT_REFUSED, "kode sudah dipakai"))

    def _user_install(self, signer, user_cfg_extra):
        """config-user.json + its state dir with a list signed by `signer`."""
        udir = os.path.join(self.tmp, "user")
        os.makedirs(udir)
        ucfg = os.path.join(udir, "config-user.json")
        with open(ucfg, "w", encoding="utf-8") as fh:
            json.dump(dict({"panel_url": "https://panel.test", "dlp_token": "cakra_dlp_x",
                            "agent_state_dir": os.path.join(udir, "state")}, **user_cfg_extra), fh)
        mine = _code("buatan-sendiri")
        st = ug.CodeStore(os.path.join(udir, "state"), {"policy_key_sha256": signer.fp},
                          log_fn=lambda *a: None)
        self.assertTrue(st.offer(signer.config(1, [(9, mine, 0)]), "default"))
        return ucfg, mine

    def test_n16_user_config_cannot_unpin_the_offline_list(self):
        """User removes the pin from config-user.json and plants a list signed by
        his own key: the machine pin still decides, the code is refused."""
        evil = Signer()
        ucfg, mine = self._user_install(evil, {})
        FakeShipper.answer = (False, 0, "down")
        rc, _msg = ug.verify([self.cfg_path, ucfg], mine, "budi", shipper_cls=FakeShipper,
                             log_fn=lambda *a: None)
        self.assertEqual(rc, ug.EXIT_REFUSED)
        # a list in the user folder signed by the real key is still accepted
        shutil.rmtree(os.path.join(self.tmp, "user"))
        ucfg, mine = self._user_install(self.signer, {"policy_key_sha256": ""})
        rc, _msg = ug.verify([self.cfg_path, ucfg], mine, "budi", shipper_cls=FakeShipper,
                             log_fn=lambda *a: None)
        self.assertEqual(rc, ug.EXIT_OK)

    def test_n16_no_machine_pin_user_list_not_trusted(self):
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            json.dump({"panel_url": "https://panel.test", "dlp_token": "cakra_dlp_x",
                       "agent_state_dir": "./nostate"}, fh)
        ucfg, mine = self._user_install(Signer(), {})
        FakeShipper.answer = (False, 0, "down")
        rc, _msg = ug.verify([self.cfg_path, ucfg], mine, "budi", shipper_cls=FakeShipper,
                             log_fn=lambda *a: None)
        self.assertEqual(rc, ug.EXIT_REFUSED)

    def test_cli_reads_code_from_env(self):
        env = dict(os.environ, CAKRA_UNINSTALL_CODE="", PYTHONPATH=ROOT)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "uninstall_guard.py"),
                            "--config", self.cfg_path], capture_output=True, text=True,
                           env=env, timeout=60)
        self.assertEqual(r.returncode, ug.EXIT_REFUSED, r.stdout + r.stderr)
        self.assertIn("DITOLAK", r.stdout)


@unittest.skipUnless(HAS_CRYPTO, "cryptography tidak terpasang")
class AgentWiringTests(unittest.TestCase):
    def setUp(self):
        import dlp_agent
        self.signer = Signer()
        self.tmp = tempfile.mkdtemp(prefix="c66-wire-")
        with open(os.path.join(ROOT, "dlp_config.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)
        cfg["chain"]["enabled"] = False
        cfg["agent_state_dir"] = os.path.join(self.tmp, "state")
        for k, v in (("log_db_path", "a.db"), ("quarantine_dir", "q"),
                     ("encrypted_dir", "enc"), ("report_dir", "rep")):
            cfg["actions_config"][k] = os.path.join(self.tmp, v)
        cfg["panel_url"] = "https://panel.test"
        cfg["dlp_token"] = "dlp_x"
        cfg["policy_key_sha256"] = self.signer.fp
        self.cfg_path = os.path.join(self.tmp, "cfg.json")
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)
        self.agent = dlp_agent.DLPAgent(self.cfg_path)

    def tearDown(self):
        self.agent.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_config_pull_stores_list_and_sends_queue(self):
        a = self.agent
        self.assertIsNotNone(a.uninstall)
        code = _code("wire")
        resp = {"mode": "detect", "tenant": "default"}
        resp.update(self.signer.config(2, [(1, code, 0)]))
        a.shipper.fetch_playbooks = lambda headers=None: {"config": dict(resp), "verified": False,
                                                          "playbooks": []}
        a.uninstall.queue({"result": "refused", "reason": "x", "ts": time.time(), "user": "u"})
        posted = []
        a.shipper._request = lambda m, p, payload=None, timeout=None, extra_headers=None: (
            posted.append((p, payload)) or (True, 200, "{}"))
        a.apply_server_config()
        self.assertEqual(a.uninstall.version, 2)
        self.assertTrue(a.uninstall.check(code)[0])
        self.assertEqual(posted[-1][0], "/api/dlp/agent/uninstall/report")


def _read(name):
    with open(os.path.join(ROOT, name), encoding="utf-8-sig") as fh:
        return fh.read()


class ScriptStatic(unittest.TestCase):
    def setUp(self):
        self.ps = _read("Install-PythonAgent.ps1")
        self.un = self.ps.split("# UNINSTALL\n", 1)[1].split("# VALIDASI\n", 1)[0]

    def test_code_checked_before_anything_is_removed(self):
        first_removal = min(self.un.index(x) for x in ("Remove-ScheduledTaskSafe", "Remove-DLPServiceSafe",
                                                       "Remove-Item", "Stop-AgentProcesses"))
        self.assertLess(self.un.index("Test-UninstallCode"), first_removal)
        self.assertLess(self.un.index("IsInRole"), self.un.index("Test-UninstallCode"))
        self.assertIn("exit 3", self.un[:first_removal])

    def test_code_passed_by_env_not_command_line(self):
        fn = self.ps.split("function Test-UninstallCode", 1)[1].split("\nfunction ", 1)[0]
        self.assertIn("$env:CAKRA_UNINSTALL_CODE = $code", fn)
        self.assertIn("Remove-Item Env:CAKRA_UNINSTALL_CODE", fn)
        self.assertNotIn("--code", fn)
        self.assertIn("[string]$UninstallCode", self.ps)

    def test_guard_shipped_and_tracked(self):
        req = self.ps.split("$required = @(", 1)[1].split(")", 1)[0]
        tracked = self.ps.split("$tracked = @(", 1)[1].split(")", 1)[0]
        self.assertIn('"uninstall_guard.py"', req)
        self.assertIn('"uninstall_guard.py"', tracked)
        # the zip builder and the integrity baseline ship/track it too
        with open(os.path.join(ROOT, "..", "..", "deploy", "build-python-agent-bundle.py"),
                  encoding="utf-8") as fh:
            self.assertIn('"uninstall_guard.py"', fh.read())
        import cakra_integrity
        self.assertIn("uninstall_guard.py", _txt(cakra_integrity.__file__))

    def test_tasks_locked_after_install(self):
        self.assertIn("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;AU)", self.ps)
        tail = self.ps.split("# REMOTE TASK\n", 1)[1]
        self.assertIn("Protect-AgentTasks", tail.split("# VERIFY\n", 1)[0])

    def test_visibility_script_and_service_need_code(self):
        vis = _read("Deploy-PythonVisibility.ps1")
        block = vis.split("if ($Uninstall) {", 1)[1]
        self.assertLess(block.index("uninstall_guard.py"), block.index("Stop-Visibility"))
        svc = _read("dlp_service_windows.py")
        self.assertIn("_remove_allowed(sys.argv)", svc)
        self.assertLess(svc.index("_remove_allowed(sys.argv)"), svc.index("HandleCommandLine(DLPAgentService)\n", svc.index("_remove_allowed(sys.argv)")))


def _pwsh():
    exe = os.environ.get("CAKRA_PWSH") or shutil.which("pwsh")
    return exe if exe and os.path.exists(exe) else None


PARSE = r'''
$bad = 0
foreach ($p in $args) {
    $errs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$errs)
    foreach ($e in $errs) { "PARSE $p : $($e.Message) @ $($e.Extent.StartLineNumber)"; $bad++ }
}
"parse_errors=$bad"
'''

HARNESS = r'''
$ErrorActionPreference = "Stop"
$src = Get-Content -LiteralPath $args[0] -Raw
$ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
foreach ($f in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    if (@("Write-Step","Write-Ok","Write-Err","Test-UninstallCode") -contains $f.Name) { . ([scriptblock]::Create($f.Extent.Text)) }
}
$TargetDir = $args[1]
$PythonExe = ""
function Resolve-Python { param($x) return "fakepy" }
function Invoke-Exe { param($FilePath, $Arguments, [switch]$Hidden)
    $script:seen = "$Arguments|$env:CAKRA_UNINSTALL_CODE"; return $script:rc }
$env:LOCALAPPDATA = Join-Path $TargetDir "nolocal"

# 1. no config = nothing installed: allowed without code
$UninstallCode = ""
"none=" + (Test-UninstallCode)
Set-Content -LiteralPath (Join-Path $TargetDir "dlp_config.json") -Value "{}"
Set-Content -LiteralPath (Join-Path $TargetDir "uninstall_guard.py") -Value "#"
# 2. installed, no code: refused, python not called
$script:seen = ""
"nocode=" + (Test-UninstallCode) + ";called=" + [bool]$script:seen
# 3. code refused by the guard (exit 3)
$UninstallCode = "AAAA-BBBB-CCCC-DDDD"; $script:rc = 3
"refused=" + (Test-UninstallCode)
"envleft=" + [bool]$env:CAKRA_UNINSTALL_CODE
"argcode=" + ($script:seen.Split("|")[0] -match "AAAA")
"envcode=" + ($script:seen.Split("|")[1] -eq "AAAA-BBBB-CCCC-DDDD")
# 4. accepted (exit 0)
$script:rc = 0
"ok=" + (Test-UninstallCode)
'''


@unittest.skipUnless(_pwsh(), "pwsh not available (set CAKRA_PWSH)")
class PwshChecks(unittest.TestCase):
    def _run(self, script, *args):
        work = tempfile.mkdtemp(prefix="c66-ps-")
        try:
            path = os.path.join(work, "h.ps1")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(script)
            return subprocess.run([_pwsh(), "-NoProfile", "-NonInteractive", "-File", path]
                                  + [a.replace("{work}", work) for a in args],
                                  capture_output=True, text=True, timeout=120)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_scripts_parse(self):
        r = self._run(PARSE, os.path.join(ROOT, "Install-PythonAgent.ps1"),
                      os.path.join(ROOT, "Deploy-PythonVisibility.ps1"))
        self.assertIn("parse_errors=0", r.stdout, r.stdout + r.stderr)

    def test_uninstall_code_function(self):
        target = tempfile.mkdtemp(prefix="c66-target-")
        try:
            r = self._run(HARNESS, os.path.join(ROOT, "Install-PythonAgent.ps1"), target)
            out = r.stdout
            for want in ("none=True", "nocode=False;called=False", "refused=False", "envleft=False",
                         "argcode=False", "envcode=True", "ok=True"):
                self.assertIn(want, out, out + r.stderr)
        finally:
            shutil.rmtree(target, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
