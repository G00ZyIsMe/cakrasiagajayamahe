#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAKRA-75: the installer finished although the agent could not reach the panel
(https:// on a plain http port) and ran without admin rights.

panel_check.py against real local servers, static checks on the installer, and a
run of its helper functions when pwsh is available (CAKRA_PWSH or on PATH)."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import http.server
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import agent_policy  # noqa: E402
import panel_check  # noqa: E402

TOKEN = "cakra_dlp_" + "t" * 8
PUB = {"n": base64.b64encode(b"\x01" * 256).decode(), "e": base64.b64encode(b"\x01\x00\x01").decode()}
KEY = agent_policy.key_fingerprint(PUB)


class Panel(http.server.BaseHTTPRequestHandler):
    mode = "ok"
    seen = []

    def _answer(self, code, body, ctype="application/json"):
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        if 300 <= code < 400:
            self.send_header("Location", "/login")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def do_GET(self):
        token = self.headers.get("X-DLP-Token")
        type(self).seen.append((self.command, self.path, token))
        mode = type(self).mode
        if self.path != "/api/dlp/agent/config":
            return self._answer(404, "{}")
        if isinstance(mode, int):
            return self._answer(mode, json.dumps({"detail": "kata server\r\n\x1b[31m"}))
        if mode == "html":
            return self._answer(200, "<html>router</html>", "text/html")
        if token != TOKEN:
            return self._answer(401, '{"detail":"DLP token tidak valid atau sudah dicabut"}')
        conf = {"ok": True, "mode": "detect", "policy_version": 0}
        if mode != "nokey":
            conf["playbook_pubkey"] = PUB
        if mode == "liar":      # claims the pinned key, signs with another one
            conf["playbook_pubkey"] = {**PUB, "e": base64.b64encode(b"\x03").decode()}
            conf["policy_key_sha256"] = KEY
        self._answer(200, json.dumps(conf))

    do_HEAD = do_GET

    def log_message(self, *a):
        pass


class Server(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass        # failed handshakes are the point of these tests


def serve(ctx=None):
    srv = Server(("127.0.0.1", 0), Panel)
    if ctx:
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class _Servers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        crt, key = os.path.join(cls.tmp, "c.pem"), os.path.join(cls.tmp, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", key, "-out", crt], check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        with open(crt) as fh:
            cls.pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(fh.read())).hexdigest()
        cls.crt = crt
        cls.tls, cls.plain = serve(ctx), serve()
        cls.https = "https://127.0.0.1:%d" % cls.tls.server_address[1]
        cls.http_port = cls.plain.server_address[1]

    @classmethod
    def tearDownClass(cls):
        for srv in (cls.tls, cls.plain):
            srv.shutdown()
            srv.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        Panel.mode, Panel.seen = "ok", []


class PanelCheck(_Servers):
    def check(self, **over):
        cfg = {"panel_url": self.https, "dlp_token": TOKEN, "tls_pin_sha256": self.pin,
               "verify_tls": True}
        cfg.update(over)
        res = panel_check.check(cfg)
        self.assertNotIn(TOKEN, " ".join([res.message] + res.hints))
        return res

    def test_good_tls_with_pin(self):
        res = self.check()
        self.assertEqual((res.kind, res.exit_code), ("ok", 0), res.message)

    def test_good_tls_with_trust_store(self):
        old = os.environ.get("SSL_CERT_FILE")
        os.environ["SSL_CERT_FILE"] = self.crt
        try:
            self.assertTrue(self.check(tls_pin_sha256="").ok)
        finally:
            os.environ.pop("SSL_CERT_FILE") if old is None else os.environ.update(SSL_CERT_FILE=old)

    def test_https_on_http_only_port(self):
        for pin in ("", self.pin):
            Panel.seen = []
            res = self.check(panel_url="https://127.0.0.1:%d" % self.http_port, tls_pin_sha256=pin)
            self.assertEqual(res.kind, "tls", res.message)
            self.assertIn("Port %d di panel ini bukan https" % self.http_port, res.message)
            self.assertIn("port 8080 di panel demo bukan https", res.hints[0])
            self.assertTrue(Panel.seen)         # the plain http probe ...
            self.assertTrue(all(t is None for _, _, t in Panel.seen))   # ... without the token

    def test_http_on_https_port(self):
        res = self.check(panel_url=self.https.replace("https", "http"))
        self.assertFalse(res.ok)
        self.assertIn("https://", " ".join(res.hints))

    def test_wrong_token(self):
        res = self.check(dlp_token="cakra_dlp_wrong")
        self.assertEqual(res.kind, "token")
        self.assertIn("salah atau sudah dicabut (HTTP 401)", res.message)

    def test_cert_and_pin_mismatch(self):
        res = self.check(tls_pin_sha256="ab" * 32)
        self.assertEqual(res.kind, "cert")
        self.assertIn("TIDAK COCOK dengan -TlsPin", res.message)
        res = self.check(tls_pin_sha256="")
        self.assertEqual(res.kind, "cert")
        self.assertIn("tidak dipercaya", res.message)
        self.assertEqual(Panel.seen, [])        # no request, so no token, was sent

    def test_network_failures(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        res = self.check(panel_url="https://127.0.0.1:%d" % port)
        self.assertEqual(res.kind, "network")
        self.assertIn("Koneksi ditolak", res.message)
        res = panel_check._explain_exception("https://x.invalid", socket.gaierror(-2, "x"), False)
        self.assertIn("DNS", res.message)
        res = panel_check._explain_exception("https://x.invalid", TimeoutError("timed out"), False)
        self.assertIn("timeout", res.message)

    def test_http_statuses(self):
        for status, kind in ((403, "token"), (302, "http"), (404, "not_panel"), (429, "http"),
                             (502, "http"), ("html", "not_panel")):
            Panel.mode = status
            res = self.check()
            self.assertEqual(res.kind, kind, status)
            if status == 403:
                self.assertIn("kata server", res.hints[0])
                self.assertNotIn("\x1b", res.hints[0])

    def test_policy_key_pin(self):
        self.assertTrue(self.check(policy_key_sha256=KEY).ok)
        res = self.check(policy_key_sha256="cd" * 32)
        self.assertEqual((res.kind, res.exit_code), ("policy_key", 17))
        Panel.mode = "liar"
        self.assertEqual(self.check(policy_key_sha256=KEY).kind, "policy_key")
        Panel.mode = "nokey"
        res = self.check(policy_key_sha256=KEY)
        self.assertTrue(res.ok)
        self.assertIn("belum bisa dicek", res.hints[0])

    def test_invalid_config(self):
        for over in ({"tls_pin_sha256": "zz"}, {"panel_url": ""}, {"dlp_token": ""},
                     {"panel_url": "https://h:notaport"}):
            self.assertEqual(self.check(**over).kind, "config", over)

    def test_command_line(self):
        env = {**os.environ, "CAKRA_DLP_TOKEN": TOKEN}
        cmd = [sys.executable, "-E", "-s", "-B", os.path.join(ROOT, "panel_check.py"), "--template",
               os.path.join(ROOT, "dlp_config.json"), "--tls-pin", self.pin.upper(), "--panel-url"]
        r = subprocess.run(cmd + [self.https + "/"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual((r.returncode, r.stdout.splitlines()[0]),
                         (0, "[OK] Panel terhubung dan token DLP diterima."), r.stderr)
        r = subprocess.run(cmd + ["https://127.0.0.1:%d" % self.http_port], env=env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 12)
        self.assertTrue(r.stdout.startswith("[GAGAL] Port"))
        self.assertNotIn(TOKEN, r.stdout + r.stderr)

    def agent(self, **over):
        import dlp_agent
        work = tempfile.mkdtemp(dir=self.tmp)
        with open(os.path.join(ROOT, "dlp_config.json"), encoding="utf-8-sig") as fh:
            cfg = json.load(fh)
        cfg.update(panel_url=self.https, dlp_token=TOKEN, tls_pin_sha256=self.pin,
                   agent_state_dir=os.path.join(work, "state"), watch_paths=[work])
        cfg.update(over)
        for k in ("quarantine_dir", "encrypted_dir", "report_dir"):
            cfg["actions_config"][k] = os.path.join(work, k)
        cfg["actions_config"]["log_db_path"] = os.path.join(work, "activity.db")
        path = os.path.join(work, "cfg.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)
        with contextlib.redirect_stdout(io.StringIO()):
            a = dlp_agent.DLPAgent(config_path=path)
        self.addCleanup(a.close)
        return a, path

    def status(self, a):
        with open(os.path.join(a.state_dir, "panel_status.json"), encoding="utf-8") as fh:
            return json.load(fh)

    def test_agent_records_config_pull(self):
        a, _ = self.agent()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(a.apply_server_config())
            self.assertTrue(self.status(a)["ok"])
            Panel.mode = 401
            self.assertIsNone(a.apply_server_config())
            a.apply_server_config()
        st = self.status(a)
        self.assertEqual((st["ok"], st["kind"]), (False, "token"))
        with open(os.path.join(a.state_dir, "logs", "dlp-startup.log"), encoding="utf-8") as fh:
            log = fh.read()
        self.assertEqual(log.count("config pull OK"), 1)
        self.assertEqual(log.count("config pull GAGAL: Token DLP salah"), 1)  # once per change
        self.assertNotIn(TOKEN, log + json.dumps(st))

    def test_dlp_agent_check_panel(self):
        _, path = self.agent()
        r = subprocess.run([sys.executable, os.path.join(ROOT, "dlp_agent.py"), "--config", path,
                            "--check-panel"], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("[OK]", r.stdout)


class InstallerStatic(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "Install-PythonAgent.ps1"), encoding="utf-8-sig") as fh:
            self.ps = fh.read()

    def test_checks_run_before_anything_changes(self):
        body = self.ps.split("# VALIDASI\n", 1)[1]
        check = body.index("Invoke-PanelCheck -Python $py")
        stop = body.index('Write-Err "BELUM TERPASANG.')
        self.assertLess(check, stop)
        for change in ("Remove-DLPServiceSafe", "Remove-ScheduledTaskSafe", "Stop-AgentProcesses",
                       "Repair-TargetDir $TargetDir", "pip install"):
            self.assertLess(stop, body.index(change), change)
        self.assertIn("exit 1", body[stop:stop + 100])

    def test_switches_and_files(self):
        for name in ("AllowPerUser", "SkipPanelCheck"):
            self.assertIn("[switch]$%s" % name, self.ps)
            with open(os.path.join(ROOT, "Setup-CakraDlp.ps1"), encoding="utf-8-sig") as fh:
                self.assertIn("$installArgs += '-%s'" % name, fh.read())
        self.assertEqual(self.ps.count('"panel_check.py"'), 4)   # check, CAKRA-91 enroll, copy list, integrity list

    def test_token_not_on_command_line(self):
        fn = self.ps.split("function Invoke-PanelCheck {", 1)[1].split("\nfunction ", 1)[0]
        self.assertIn("$env:CAKRA_DLP_TOKEN = $Token", fn)
        self.assertEqual(fn.count("$Token"), 1)

    def test_vague_message_gone(self):
        self.assertNotIn("belum terlihat", self.ps)
        self.assertIn("TERPASANG, TETAPI BELUM BERJALAN DENGAN BENAR", self.ps)


def _pwsh():
    exe = os.environ.get("CAKRA_PWSH") or shutil.which("pwsh")
    return exe if exe and os.path.exists(exe) else None


HARNESS = r'''
$ErrorActionPreference = "Stop"
$src = Get-Content -LiteralPath $args[0] -Raw
$work = $args[1]
$ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
foreach ($f in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($f.Extent.Text))
}
$Token = $env:TEST_TOKEN; $TlsPin = $env:TEST_PIN; $PolicyKeyPin = ""
$env:CAKRA_DLP_TOKEN = "before"
foreach ($u in $env:TEST_URLS.Split(" ")) {
    $PanelUrl = $u
    $code = Invoke-PanelCheck -Python $env:TEST_PY -SourceDir (Split-Path -Parent $args[0])
    "code=$code"
}
"env=$env:CAKRA_DLP_TOKEN"
Show-PerUserWarning "C:\Users\x\python.exe"

function Start-Sleep { param([int]$Seconds) }
$script:alive = @("dlp_agent.py")
function Test-AgentProcess { param([string]$Script) return $alive -contains $Script }
$log = Join-Path $work "a.log"
Set-Content -LiteralPath $log -Value (1..30 | ForEach-Object { "baris $_" })
$parts = @(@{ Script = "dlp_agent.py"; Label = "Agent DLP"; Log = $log },
           @{ Script = "visibility_agent.py"; Label = "Aktivitas PC"; Log = $log })
"ready1=" + (Wait-AgentReady -Parts $parts -StateDir $work -Seconds 0)
Set-Content -LiteralPath (Join-Path $work "panel_status.json") -Value '{"ok":false,"message":"Token DLP salah"}'
"ready2=" + (Wait-AgentReady -Parts @($parts[0]) -StateDir $work -Seconds 0)
"skip=" + (Wait-AgentReady -Parts @($parts[0]) -StateDir $work -NeedPanel $false -Seconds 0)
Set-Content -LiteralPath (Join-Path $work "panel_status.json") -Value '{"ok":true,"message":""}'
"ready3=" + (Wait-AgentReady -Parts @($parts[0]) -StateDir $work -Seconds 0)
'''


@unittest.skipUnless(_pwsh(), "pwsh not available (set CAKRA_PWSH)")
class HelpersBehaviour(_Servers):
    def test_helpers(self):
        path = os.path.join(self.tmp, "h.ps1")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(HARNESS)
        work = tempfile.mkdtemp(dir=self.tmp)
        env = {**os.environ, "TEST_TOKEN": TOKEN, "TEST_PIN": self.pin, "TEST_PY": sys.executable,
               "TEST_URLS": "%s https://127.0.0.1:%d" % (self.https, self.http_port)}
        r = subprocess.run([_pwsh(), "-NoProfile", "-NonInteractive", "-File", path,
                            os.path.join(ROOT, "Install-PythonAgent.ps1"), work],
                           env=env, capture_output=True, text=True, timeout=120)
        out = r.stdout
        self.assertEqual(r.returncode, 0, out + r.stderr)
        for want in ("[+] Panel terhubung", "code=0", "code=12", "[!] Port %d" % self.http_port,
                     "env=before", "Blokir USB dari panel", "ready1=False", "baris 30",
                     "Aktivitas PC TIDAK berjalan", "belum mengambil pengaturan",
                     "ready2=False", "belum terhubung ke panel: Token DLP salah",
                     "skip=True", "ready3=True"):
            self.assertIn(want, out)
        self.assertNotIn("baris 15\n", out)
        self.assertNotIn(TOKEN, out)


if __name__ == "__main__":
    unittest.main()
