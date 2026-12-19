"""CAKRA-36: the Python endpoint agent asks the employee before a remote session.

Run from the project root:
    python3 -m server.core.tests.test_python_agent
The full flow needs websocket-client, the dialog tests need tkinter and a
display (xvfb-run works). They print SKIP when that is missing.
"""
from __future__ import annotations

import base64
import io
import json
import os
import re
import sys
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import threading
import time
import traceback
import zipfile
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-py-agent-test-")
os.environ["ENABLE_REMOTE_ASSIST"] = "true"
os.environ.setdefault("GARUDA_DEMO_MODE", "1")

ROOT = Path(__file__).resolve().parents[3]
AGENT = ROOT / "agent" / "python"
sys.path.insert(0, str(AGENT))

import consent_ui  # noqa: E402
import panel_tls  # noqa: E402
import remote_agent  # noqa: E402
from server.core import auth, events, remote_assist, secure_audit  # noqa: E402

JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 64
CID = "a" * 32
CAPTURES: list = []


def _fake_capture(quality):
    CAPTURES.append(quality)
    return JPEG


remote_agent._capture_jpeg = _fake_capture
remote_agent._process_rows = lambda: [{"pid": 1, "name": "x.exe"}]
remote_agent._connection_rows = lambda: []


class Skip(Exception):
    pass


class FakeUi:
    """Stands in for the desktop. `decide(answer)` plays the employee."""

    def __init__(self, decide=None, bar_ok=True, log=None):
        self.decide, self.bar_ok = decide, bar_ok
        self.asked, self.bars, self.chats, self.cancelled = [], {}, [], []
        self.shown = []
        self.log = log if log is not None else []   # order of bar and messages

    def ask(self, key, info, seconds, answer, on_end):
        self.asked.append((key, info, seconds, answer, on_end))
        if self.decide:
            self.decide(self, key, answer, on_end)

    def show(self, key, info, seconds, answer, on_end):
        """Direct mode: the bar goes up without a question."""
        self.shown.append((key, info, seconds, answer, on_end))
        if self.bar_ok:
            self.bars[key] = on_end
            self.log.append(("bar", key))
            answer(True, "indikator tampil")
        else:
            answer(False, "indikator tidak tampil")

    def click_yes(self, key, answer, on_end):
        self.bars[key] = on_end
        answer(True, "diklik")

    def cancel(self, key):
        self.cancelled.append(key)

    def hide(self, key):
        self.bars.pop(key, None)

    def indicator_ok(self, key):
        return key in self.bars

    def set_left(self, key, seconds):
        pass

    def chat(self, key, actor, text, done):
        self.chats.append((actor, text))
        done(True)

    def run(self, worker):
        worker()


class FakeWs:
    def __init__(self, fail=False, log=None):
        self.sent, self.fail = [], fail
        self.log = log if log is not None else []

    def settimeout(self, seconds):
        pass

    def send(self, text):
        if self.fail:
            raise OSError("down")
        self.sent.append(json.loads(text))
        self.log.append(("sent", self.sent[-1].get("type"), self.sent[-1].get("decision")))

    def decisions(self):
        return [m["decision"] for m in self.sent if m["type"] == "consent"]


def _agent(ui, **cfg):
    base = tmpdir(prefix="py-agent-")
    agent = remote_agent.RemoteAgent(
        {"_base_dir": base, "panel_url": "http://127.0.0.1:1", "remote_token": "t", **cfg}, ui)
    agent.screen = "ok"   # fake UI = a desktop that can be seen (CAKRA-87 checks Linux)
    return agent


def _ask(agent, ws, sid="s1", **kw):
    agent._message(ws, {"type": "consent_request", "session_id": sid, "actor": "op",
                        "purpose": "cek", "consent_seconds": 60, "session_seconds": 600, **kw})
    agent._housekeeping(ws)


def _cmd(agent, ws, cmd, sid="s1"):
    agent._message(ws, {"type": "command", "session_id": sid, "cmd": cmd, "cmd_id": CID,
                        "text": "halo"})
    agent._housekeeping(ws)
    return [m for m in ws.sent if m["type"] == "result"][-1]


# ── consent ─────────────────────────────────────────────────────────────────
def test_accept_only_after_yes() -> None:
    ui, ws = FakeUi(), FakeWs()
    agent = _agent(ui)
    _ask(agent, ws)
    time.sleep(0.05)
    agent._housekeeping(ws)
    assert ws.sent == [] and not agent.accepted, ws.sent
    key, info, seconds, answer, on_end = ui.asked[0]
    assert info == {"actor": "op", "purpose": "cek", "session_seconds": 600, "mode": "ask"} \
        and seconds == 60 and not ui.shown
    ui.click_yes(key, answer, on_end)
    agent._housekeeping(ws)
    assert ws.decisions() == ["accept"] and "s1" in agent.accepted
    assert {"mode": "ask", "indicator": True}.items() <= ws.sent[-1].items(), ws.sent[-1]
    assert ws.sent[-1].get("recording_notice") is True, ws.sent[-1]  # CAKRA-30


def test_everything_else_declines() -> None:
    def boom(ui, key, answer, on_end):
        raise RuntimeError("no display")
    cases = {
        "no": lambda ui, key, answer, on_end: answer(False, "ditolak"),
        "closed": lambda ui, key, answer, on_end: answer(False, "ditutup"),
        "timeout": lambda ui, key, answer, on_end: answer(False, "waktu habis"),
        "error": boom,
        "yes without bar": lambda ui, key, answer, on_end: answer(True, ""),
        "truthy but not True": lambda ui, key, answer, on_end: (
            ui.bars.__setitem__(key, on_end), answer(1, "")),
    }
    for name, decide in cases.items():
        ws, ui = FakeWs(), FakeUi(decide)
        agent = _agent(ui)
        _ask(agent, ws)
        assert ws.decisions() == ["deny"] and not agent.accepted and not ui.bars, (name, ws.sent)


def test_no_gui_declines() -> None:
    ws = FakeWs()
    agent = _agent(consent_ui.NoUi("tidak ada desktop"))
    _ask(agent, ws)
    assert ws.decisions() == ["deny"] and not agent.accepted
    saved = sys.modules.get("tkinter")
    sys.modules["tkinter"] = None  # import tkinter raises ImportError
    try:
        assert isinstance(consent_ui.create(), consent_ui.NoUi)
    finally:
        sys.modules.pop("tkinter")
        if saved:
            sys.modules["tkinter"] = saved


def test_hung_dialog_declines_and_late_yes_is_ignored() -> None:
    ui, ws = FakeUi(), FakeWs()
    agent = _agent(ui)
    _ask(agent, ws)
    agent.asks["s1"].until = time.monotonic() - 3
    agent._housekeeping(ws)
    assert ws.decisions() == ["deny"]
    key, _, _, answer, on_end = ui.asked[0]
    ui.click_yes(key, answer, on_end)
    agent._housekeeping(ws)
    assert ws.decisions() == ["deny"] and not agent.accepted and not ui.bars
    _ask(agent, ws)  # the server asks again: not a second dialog, the same no
    assert ws.decisions() == ["deny", "deny"] and len(ui.asked) == 1


def test_hello_asks_and_dialog_does_not_block() -> None:
    ui, ws = FakeUi(), FakeWs()
    agent = _agent(ui)
    t0 = time.monotonic()
    agent._message(ws, {"type": "hello", "pending": [
        {"id": "s%d" % i, "actor": "op", "purpose": "x", "consent_seconds": 50} for i in range(4)]})
    assert time.monotonic() - t0 < 1 and len(ui.asked) == 3  # at most three dialogs
    assert ws.decisions() == ["deny"]
    agent._message(ws, {"type": "hello", "pending": [{"id": "s0"}]})
    assert len(ui.asked) == 3


def test_nothing_in_config_or_code_skips_the_question() -> None:
    ui, ws = FakeUi(), FakeWs()
    agent = _agent(ui, auto_accept=True, silent=True, consent="accept", remote_consent="auto",
                   unattended=True)
    _ask(agent, ws)
    assert ws.sent == [] and len(ui.asked) == 1
    src = (AGENT / "remote_agent.py").read_text("utf-8")
    assert src.count('"accept"') == 1, "accept must be sent from one place only"
    # yes comes from two places only: the click (ask) and the visible bar (direct),
    # both after _when_visible() saw the bar on screen
    ui_src = (AGENT / "consent_ui.py").read_text("utf-8")
    assert re.findall(r"(?:answer|finish|once)\(True,", ui_src) == ["once(True,", "finish(True,"]
    assert ui_src.count("_when_visible(key") == 2
    assert "remote_consent" not in src and "auto" not in src.lower().replace("automatic", "")
    assert set(re.findall(r'add_argument\("(--[\w-]+)"', src)) == {"--config", "--check"}
    assert set(re.findall(r'environ(?:\.get)?[\[(]"(\w+)"', src)) <= {"USERNAME", "USER"}


# ── active session ──────────────────────────────────────────────────────────
def test_commands_without_local_accept_are_refused() -> None:
    ui, ws = FakeUi(), FakeWs()
    agent = _agent(ui)
    agent._message(ws, {"type": "hello", "pending": []})
    CAPTURES.clear()
    for cmd in ("snapshot", "frame", "processes", "connections", "chat"):
        agent._message(ws, {"type": "session_active", "session_id": "s1"})  # server says so
        res = _cmd(agent, ws, cmd)
        assert res["error"] == remote_agent.REFUSED and "data" not in res \
            and "data_b64" not in res, res
    assert not CAPTURES and not ui.chats
    assert {"type": "end", "session_id": "s1"}.items() <= ws.sent[-1].items(), ws.sent[-1]


def _active(**cfg):
    ui, ws = FakeUi(FakeUi.click_yes), FakeWs()
    agent = _agent(ui, **cfg)
    agent._message(ws, {"type": "hello", "pending": []})
    _ask(agent, ws)
    agent._message(ws, {"type": "session_active", "session_id": "s1", "seconds": 600})
    assert ws.decisions() == ["accept"] and len(ui.bars) == 1
    return agent, ui, ws


def test_commands_chat_and_end_button() -> None:
    agent, ui, ws = _active()
    assert base64.b64decode(_cmd(agent, ws, "snapshot")["data_b64"]) == JPEG
    assert _cmd(agent, ws, "processes")["data"]
    assert "error" not in _cmd(agent, ws, "chat") and ui.chats == [("op", "halo")]
    assert _cmd(agent, ws, "snapshot", sid="other")["error"] == remote_agent.REFUSED
    key = next(iter(ui.bars))
    ui.bars[key]()  # the employee presses the end button
    assert not agent.accepted  # at once, not after the next loop
    assert _cmd(agent, ws, "snapshot")["error"] == remote_agent.REFUSED
    ends = [m for m in ws.sent if m["type"] == "end" and m["session_id"] == "s1"]
    assert len(ends) == 1 and "pengguna" in ends[0]["reason"], ends


def test_end_during_capture_sends_no_image() -> None:
    agent, ui, ws = _active()

    def capture(q):
        next(iter(ui.bars.values()))()
        return JPEG
    remote_agent._capture_jpeg = capture
    try:
        res = _cmd(agent, ws, "snapshot")
    finally:
        remote_agent._capture_jpeg = _fake_capture
    assert "data_b64" not in res and res["error"] == remote_agent.REFUSED


def test_bar_gone_time_up_terminate_and_disconnect_end_the_session() -> None:
    agent, ui, ws = _active()
    ui.bars.clear()
    assert _cmd(agent, ws, "snapshot")["error"] == remote_agent.REFUSED and not agent.accepted

    agent, ui, ws = _active()
    agent.accepted["s1"].until = time.monotonic() - 1
    agent._housekeeping(ws)
    assert not agent.accepted and not ui.bars and ws.sent[-1]["type"] == "end"

    agent, ui, ws = _active()
    agent._message(ws, {"type": "terminate", "session_id": "s1"})
    agent._housekeeping(ws)
    assert not agent.accepted and not ui.bars and ws.sent[-1]["type"] == "consent"

    agent, ui, ws = _active()
    agent._disconnected()
    assert not agent.accepted and not ui.bars
    ws2 = FakeWs()
    agent._housekeeping(ws2)
    assert ws2.sent == []  # not before hello
    agent._message(ws2, {"type": "hello", "pending": []})
    agent._housekeeping(ws2)
    assert [m["type"] for m in ws2.sent] == ["end"], ws2.sent


def test_extension_once_and_limited() -> None:
    agent, ui, ws = _active()
    before = agent.accepted["s1"].until
    agent._message(ws, {"type": "session_extended", "session_id": "s1", "seconds": 99999})
    once = agent.accepted["s1"].until
    assert before < once <= before + remote_agent.EXTENSION_MAX + 1
    agent._message(ws, {"type": "session_extended", "session_id": "s1", "seconds": 99999})
    assert agent.accepted["s1"].until == once


# ── consent mode from the server (CAKRA-38) ─────────────────────────────────
def test_direct_mode_bar_first_then_accept() -> None:
    log = []
    ui, ws = FakeUi(log=log), FakeWs(log=log)
    agent = _agent(ui)
    agent._message(ws, {"type": "hello", "pending": []})
    CAPTURES.clear()
    _ask(agent, ws, mode="direct")
    assert not ui.asked and len(ui.shown) == 1, "direct: no dialog, only the bar"
    key, info, _, _, _ = ui.shown[0]
    assert info["mode"] == "direct" and info["actor"] == "op" and info["purpose"] == "cek"
    consent = [m for m in ws.sent if m["type"] == "consent"]
    assert [m["decision"] for m in consent] == ["accept"]
    assert {"mode": "direct", "indicator": True}.items() <= consent[0].items(), consent
    assert consent[0].get("recording_notice") is True, consent[0]  # CAKRA-30
    assert log.index(("bar", key)) < log.index(("sent", "consent", "accept")), log
    assert not CAPTURES, "nothing is captured before the server confirms"
    agent._message(ws, {"type": "session_active", "session_id": "s1", "mode": "direct"})
    assert "data_b64" in _cmd(agent, ws, "snapshot") and CAPTURES
    ui.bars[key]()  # the end button works the same way
    agent._housekeeping(ws)
    assert ws.sent[-1]["type"] == "end" and not agent.accepted


def test_direct_mode_without_bar_declines() -> None:
    for ui in (FakeUi(bar_ok=False), consent_ui.NoUi("tidak ada desktop")):
        ws = FakeWs()
        agent = _agent(ui)
        agent._message(ws, {"type": "hello", "pending": []})
        CAPTURES.clear()
        _ask(agent, ws, mode="direct")
        assert ws.decisions() == ["deny"] and not agent.accepted, ws.sent
        agent._message(ws, {"type": "session_active", "session_id": "s1", "mode": "direct"})
        assert _cmd(agent, ws, "snapshot")["error"] == remote_agent.REFUSED and not CAPTURES


def test_direct_bar_gone_stops_commands() -> None:
    ui, ws = FakeUi(), FakeWs()
    agent = _agent(ui)
    agent._message(ws, {"type": "hello", "pending": []})
    _ask(agent, ws, mode="direct")
    agent._message(ws, {"type": "session_active", "session_id": "s1", "mode": "direct"})
    ui.bars.clear()  # hidden or closed some other way
    CAPTURES.clear()
    assert _cmd(agent, ws, "frame")["error"] == remote_agent.REFUSED and not CAPTURES


def test_unknown_or_missing_mode_asks() -> None:
    for mode in (None, "", "ask", "auto", "bypass", "silent", "yes", 1, "direct-now", "langsung"):
        ui, ws = FakeUi(), FakeWs()
        agent = _agent(ui)
        extra = {} if mode is None else {"mode": mode}
        _ask(agent, ws, **extra)
        assert len(ui.asked) == 1 and not ui.shown and ws.sent == [], (mode, ws.sent)
        assert agent.asks["s1"].mode == "ask"
    # hello with pending sessions follows the same rule
    ui, ws = FakeUi(), FakeWs()
    agent = _agent(ui)
    agent._message(ws, {"type": "hello", "pending": [
        {"id": "a", "consent_seconds": 50, "mode": "direct"},
        {"id": "b", "consent_seconds": 50, "mode": "weird"}]})
    assert [k for k, *_ in ui.shown] and len(ui.asked) == 1


def test_mode_mismatch_from_server_ends_session() -> None:
    agent, ui, ws = _active()
    assert agent.accepted["s1"].mode == "ask"
    agent._message(ws, {"type": "session_active", "session_id": "s1", "mode": "direct"})
    agent._housekeeping(ws)
    assert not agent.accepted and ws.sent[-1]["type"] == "end"


# ── evidence (CAKRA-37) ─────────────────────────────────────────────────────
NIK = "3201011501900001"
CARD = "4111 1111 1111 1111"
SECRET = "Sup3r-Rahasia-99x"


def _inspector():
    import dlp_agent
    cfg = json.loads((AGENT / "dlp_config.json").read_text("utf-8"))
    return dlp_agent.ContentInspector(cfg)


def test_evidence_is_masked() -> None:
    text = "Data pegawai NIK %s kartu %s password=%s RAHASIA budi@contoh.co.id" % (
        NIK, CARD, SECRET)
    found = _inspector().inspect_rich(text)
    ev = found["evidence"]
    assert found["verdict"] and ev, found
    for raw in (NIK, CARD.replace(" ", ""), CARD, SECRET, "budi@contoh", "pegawai"):
        assert raw not in ev, (raw, ev)
    assert "nik:3201****0001" in ev and "password:****" in ev, ev
    import evidence_mask
    assert evidence_mask.safe(ev) == ev, "own evidence passes the last check"
    for raw in ("Nama Budi NIK %s" % NIK, "password:%s" % SECRET, "nik:%s" % NIK,
                "password:Sup3****999x", "nik:BUDI", "x" * 200):
        assert raw not in evidence_mask.safe(raw) or raw == "", raw
        assert evidence_mask.safe(raw) == "redacted", (raw, evidence_mask.safe(raw))


def test_queue_and_sent_events_hold_no_raw_text() -> None:
    import cakra_shipper
    state = tmpdir(prefix="py-queue-")
    old = {"evidence": "Nama Budi NIK %s password=%s" % (NIK, SECRET), "policy": "p"}
    with open(os.path.join(state, "queue.jsonl"), "w", encoding="utf-8") as f:
        f.write(json.dumps(old) + "\n" + "not json " + NIK + "\n")
    logs = []
    shp = cakra_shipper.CakraShipper({"panel_url": "", "dlp_token": ""}, state, logs.append)
    blob = open(os.path.join(state, "queue.jsonl"), encoding="utf-8").read()
    assert NIK not in blob and SECRET not in blob and "redacted" in blob, blob
    sent = []
    shp._request = lambda method, path, payload=None, timeout=None: (
        sent.append(json.dumps(payload)), (True, 200, "{}"))[1]
    finding = {"verdict": True, "validators": ["nik"], "evidence": "NIK " + NIK,
               "data_class": "PII", "confidence": 0.97}
    shp.enqueue(shp.build_event(finding, "p", "removable", "E:\\"))
    shp.enqueue({"evidence": "raw " + NIK})  # an event built some other way
    assert NIK not in open(os.path.join(state, "queue.jsonl"), encoding="utf-8").read()
    assert shp.flush() and sent and not any(NIK in x or SECRET in x for x in sent), sent


def test_installer_runs_elevated_only_from_admin_folders() -> None:
    ps = (AGENT / "Install-PythonAgent.ps1").read_text("utf-8")
    assert "Get-NonAdminWriters" in ps and "Get-PythonWriters" in ps
    assert ps.count('-RunLevel "Highest"') == 0, "the level is chosen from the checks"
    assert '$daemonLevel = "Highest"' in ps and ps.count("$daemonLevel = ") == 2
    elevated = ps.split('$daemonLevel = "Highest"')[0].rsplit("if ($elevatedOk)", 1)[1]
    assert "-E -s" in elevated and "$cfgPath" in elevated
    assert "$elevatedOk = $pyAdminOnly -and ($targetWriters.Count -eq 0)" in ps
    assert '"evidence_mask.py"' in ps
    assert "(OI)(CI)RX" in ps and "S-1-5-32-545" in ps  # Users read only


# ── TLS ─────────────────────────────────────────────────────────────────────
def _tls_server():
    """Self-signed https server on 127.0.0.1. Returns (port, pin, requests, stop)."""
    import datetime
    import hashlib
    import http.server
    import ssl
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lain.example")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    pem = Path(tmpdir()) / "c.pem"
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption())
                    + cert.public_bytes(serialization.Encoding.PEM))
    seen = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("X-DLP-Token"),
                         self.headers.get("Authorization")))
            if self.path == "/api/dlp/agent/config":
                self.send_response(302)
                self.send_header("Location", "/lain")
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    srv.handle_error = lambda *a: None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    digest = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    return srv.server_address[1], digest, seen, srv.shutdown


def test_tls_is_verified_by_default_and_pin_works() -> None:
    import cakra_shipper
    port, digest, seen, stop = _tls_server()
    url = "https://127.0.0.1:%d" % port
    try:
        def ship(**cfg):
            s = cakra_shipper.CakraShipper(
                {"panel_url": url, "dlp_token": "rahasia", "ship_timeout_seconds": 5, **cfg},
                tmpdir(), log_fn=lambda *a: None)
            return s._request("GET", "/x")
        assert ship()[0] is False and not seen, "self-signed accepted by default"
        assert ship(tls_pin_sha256="0" * 64)[0] is False and not seen, "token sent before the pin check"
        assert ship(tls_pin_sha256=digest.upper())[0] is True and seen
        s = cakra_shipper.CakraShipper({"panel_url": url, "dlp_token": "rahasia",
                                        "tls_pin_sha256": digest}, tmpdir(),
                                       log_fn=lambda *a: None)
        assert s._request("GET", "/api/dlp/agent/config")[1] == 302
        assert seen[-1][0] == "/api/dlp/agent/config", "token followed a redirect"
        if remote_agent.websocket:
            n = len(seen)
            for cfg in ({}, {"verify_tls": False}, {"tls_pin_sha256": "0" * 64}):
                try:
                    _agent(FakeUi(), **{"panel_url": url, **cfg})._connect()
                    raise AssertionError("connected with %s" % cfg)
                except OSError as exc:
                    assert "cert" in str(exc).lower() or "sertifikat" in str(exc), exc
            assert len(seen) == n
            try:
                _agent(FakeUi(), panel_url=url, tls_pin_sha256=digest)._connect()
            except Exception as exc:  # plain https server: the handshake gets that far
                assert "200" in str(exc) or "status" in str(exc).lower(), exc
            assert len(seen) == n + 1 and seen[-1][2] == "Bearer t", seen[-1]
    finally:
        stop()
    warned = []
    assert panel_tls.context({}, "http://x", True, warned.append) is None and warned
    for bad in ("abc", "z" * 64):
        try:
            panel_tls.pin({"tls_pin_sha256": bad})
            raise AssertionError("bad pin accepted")
        except ValueError:
            pass


# ── server ──────────────────────────────────────────────────────────────────
def test_dialog_and_notice_say_live_view_is_recorded() -> None:
    """CAKRA-30: the employee is told before anything is seen."""
    src = (ROOT / "agent/python/consent_ui.py").read_text("utf-8")
    dialog = src[src.index("def _open_dialog"):src.index("def _when_visible")]
    assert "direkam dan disimpan di" in dialog
    notice = src[src.index("def _open_notice"):src.index("def _open_bar")]
    assert "direkam" in notice


def test_version_header() -> None:
    old = remote_assist.outdated_agent
    # CAKRA-38: 2.2.x is refused too (2.2.2 = team build that never asks)
    for ua in ("CakraDlpRemote/2.1", "CakraDlpRemote/2.0.0", "CakraDlpRemote/2.1.9",
               "cakradlpremote/1", "CakraDlpRemote", "CakraDlpRemote/x", "CakraDlpRemote/2.2.0",
               "CakraDlpRemote/2.2.1", "CakraDlpRemote/2.2.2", "CakraDlpRemote/2.2"):
        assert old(ua), ua
    for ua in ("", "CakraDlpRemote/2.3.0", "CakraDlpRemote/2.3", "CakraDlpRemote/2.10.1",
               "CakraDlpRemote/3", "Mozilla/5.0"):  # "" = PowerShell agent
        assert not old(ua), ua
    # The current agent is never below the minimum (2.4.0 is a DLP release).
    assert tuple(int(x) for x in remote_agent.VERSION.split(".")) >= remote_assist.PY_AGENT_MIN
    assert not old("CakraDlpRemote/%s" % remote_agent.VERSION)
    # CAKRA-30: 2.5.0 adds the recording notice; the server minimum stays 2.3.0
    assert remote_agent.VERSION == "2.13.0" and remote_assist.PY_AGENT_MIN_TEXT == "2.3.0"


def _ws(token, ua=None):
    from starlette.testclient import TestClient
    from server import app as appmod
    from server.core.tests.test_remote_assist_ws import _ws as ws
    headers = {"Authorization": "Bearer " + token, "User-Agent": ua or ""}
    return ws(TestClient(appmod.app), "/ws/dlp/remote/agent", headers=headers)


def _until(ws, *types):
    for _ in range(20):
        m = ws.receive_json()
        if m["type"] in types:
            return m
    raise AssertionError(types)


def test_server_refuses_old_python_agent() -> None:
    tok = remote_assist.provision_agent("old-py", "PC", "tester")["token"]
    sid = remote_assist.create_session("op-old", "old-py", "x")["id"]  # agent offline
    with _ws(tok, "CakraDlpRemote/2.1") as ws:
        assert _until(ws, "hello")["pending"] == []
        s = remote_assist.get_session(sid)
        assert s["status"] == "denied" and "2.3.0" in s["termination_reason"], s
        try:
            remote_assist.create_session("op-old", "old-py", "x")
            raise AssertionError("session created for an old agent")
        except ValueError as exc:
            assert "2.3.0" in str(exc)
        assert [a for a in remote_assist.list_agents() if a["agent_id"] == "old-py"][0][
            "outdated_version"] == "2.1"
        # a session that is still waiting when the old agent answers
        hub = remote_assist.hub()
        hub.agents["old-py"][0].outdated = ""
        sid = remote_assist.create_session("op-old", "old-py", "x")["id"]
        hub.agents["old-py"][0].outdated = "2.1"
        ws.send_json({"type": "consent", "session_id": sid, "decision": "accept", "user": "b"})
        assert "2.3.0" in _until(ws, "error")["error"]
        assert remote_assist.get_session(sid)["status"] == "denied"
    rows = [a for a in secure_audit.list_log(50) if a["action"] == "REMOTE_OLD_AGENT_REFUSED"
            and a["actor"] == "agent:old-py"]
    assert len(rows) == 3 and "2.1" in json.dumps(rows[0]["detail"]), rows
    assert secure_audit.verify_chain()["ok"] is True


def test_old_agent_refused_over_rest() -> None:
    from starlette.testclient import TestClient
    from server import app as appmod
    tok = remote_assist.provision_agent("old-rest", "PC", "tester")["token"]
    client = TestClient(appmod.app)
    for ua, want in (("CakraDlpRemote/2.1", 403), ("", 200)):
        sid = remote_assist.create_session("op-rest", "old-rest", "x")["id"]
        r = client.post("/api/dlp/remote/sessions/%s/consent" % sid, json={"decision": "accept"},
                        headers={"X-Remote-Token": tok, "User-Agent": ua})
        assert r.status_code == want, (ua, r.status_code, r.text[:200])


def test_powershell_agent_accepts_and_endpoint_can_end() -> None:
    """No User-Agent, like ClientWebSocket. Also: consent over the socket used to
    fail for every agent with a TypeError."""
    tok = remote_assist.provision_agent("ps", "PC", "tester")["token"]
    with _ws(tok) as ws:
        _until(ws, "hello")
        sid = remote_assist.create_session("op-ps", "ps", "x")["id"]
        req = _until(ws, "consent_request")
        assert req["consent_seconds"] > 0 and req["session_seconds"] >= 60
        ws.send_json({"type": "consent", "session_id": sid, "decision": "accept", "user": "budi"})
        _until(ws, "session_active")
        assert remote_assist.get_session(sid)["status"] == "active"
        ws.send_json({"type": "end", "session_id": sid, "user": "budi", "reason": "cukup"})
        _until(ws, "terminate")
        s = remote_assist.get_session(sid)
        assert (s["status"], s["termination_reason"]) == ("terminated", "cukup"), s
        # another agent's session cannot be ended
        remote_assist.provision_agent("ps2", "PC", "tester")
        other = remote_assist.create_session("op-ps2", "ps2", "x")["id"]
        remote_assist.consent(other, "accept", "x")
        ws.send_json({"type": "end", "session_id": other})
        _until(ws, "error")
        assert remote_assist.get_session(other)["status"] == "active"


def _wait(what, fn, seconds=10.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if fn():
            return
        time.sleep(0.05)
    raise AssertionError("timeout: " + what)


def test_full_flow_server_and_agent() -> None:
    if remote_agent.websocket is None:
        raise Skip("websocket-client is not installed")
    import uvicorn
    from server import app as appmod
    srv = uvicorn.Server(uvicorn.Config(appmod.app, host="127.0.0.1", port=0, log_level="error",
                                        lifespan="off"))
    st = threading.Thread(target=srv.run, daemon=True)
    st.start()
    _wait("server", lambda: srv.started)
    port = srv.servers[0].sockets[0].getsockname()[1]
    tok = remote_assist.provision_agent("flow", "PC", "tester")["token"]
    ui = FakeUi()
    agent = _agent(ui, panel_url="http://127.0.0.1:%d" % port, remote_token=tok)
    at = threading.Thread(target=agent.run, daemon=True)

    def status(sid):
        return remote_assist.get_session(sid)["status"]

    def kinds(sid):
        return [e["kind"] for e in remote_assist.session_view(sid)["events"]]
    try:
        waiting = remote_assist.create_session("op1", "flow", "dari hello")["id"]
        at.start()
        _wait("dialog from hello", lambda: len(ui.asked) == 1)
        time.sleep(0.8)
        assert status(waiting) == "pending_consent"
        ui.asked[0][3](False, "ditutup")
        _wait("denied", lambda: status(waiting) == "denied")

        sid = remote_assist.create_session("op1", "flow", "cek")["id"]
        _wait("second dialog", lambda: len(ui.asked) == 2)
        key, info, _, answer, on_end = ui.asked[1]
        assert info["purpose"] == "cek" and info["actor"] == "op1"
        ui.click_yes(key, answer, on_end)
        _wait("active", lambda: status(sid) == "active")
        for cmd, kind in (("snapshot", "snapshot"), ("processes", "processes"),
                          ("connections", "connections"), ("chat", "chat_delivered")):
            assert remote_assist.command(sid, cmd, "op1", {"text": "halo"})["delivered"]
            _wait(kind, lambda: kind in kinds(sid))
        assert ui.chats == [("op1", "halo")]
        on_end()
        _wait("ended by employee", lambda: status(sid) == "terminated")
        assert "pengguna" in remote_assist.get_session(sid)["termination_reason"]

        # a session the server calls active, which nobody here accepted
        sid = remote_assist.create_session("op1", "flow", "paksa")["id"]
        _wait("third dialog", lambda: len(ui.asked) == 3)
        CAPTURES.clear()
        remote_assist.consent(sid, "accept", "penyerang")
        _wait("ended by agent", lambda: status(sid) == "terminated")
        assert not CAPTURES and not agent.accepted
        # its dialog is gone, a late click changes nothing
        key, _, _, answer, on_end = ui.asked[2]
        ui.click_yes(key, answer, on_end)
        time.sleep(0.8)
        assert status(sid) == "terminated" and not agent.accepted and not ui.bars, (
            status(sid), agent.accepted, ui.bars, agent.asks)

        # CAKRA-38 direct mode, set by an admin for the role
        remote_assist.set_consent_mode("supervisor", "direct", "boss")
        try:
            ui.bar_ok = False  # the bar cannot be shown: no session, nothing captured
            CAPTURES.clear()
            sid = remote_assist.create_session("sup", "flow", "cek printer", role="supervisor")["id"]
            _wait("direct without bar denied", lambda: status(sid) == "denied")
            assert len(ui.asked) == 3 and len(ui.shown) == 1 and not CAPTURES
            ui.bar_ok = True
            sid = remote_assist.create_session("sup", "flow", "cek printer", role="supervisor")["id"]
            _wait("direct active", lambda: status(sid) == "active")
            assert len(ui.asked) == 3, "no dialog in direct mode"
            key = ui.shown[-1][0]
            assert key in ui.bars and not CAPTURES, "the bar is up before anything is taken"
            assert "indicator_confirmed" in kinds(sid)
            assert remote_assist.command(sid, "snapshot", "sup")["delivered"]
            _wait("direct snapshot", lambda: "snapshot" in kinds(sid))
            ui.bars.clear()  # bar gone: the agent refuses and ends the session
            remote_assist.command(sid, "frame", "sup")
            _wait("ended without bar", lambda: status(sid) == "terminated")
        finally:
            remote_assist.set_consent_mode("supervisor", "ask", "boss")
    finally:
        agent._stop = True
        srv.should_exit = True
        at.join(5)
        st.join(5)


# ── real dialog ─────────────────────────────────────────────────────────────
def _widgets(win, kind):
    out = []
    for w in win.winfo_children():
        if w.winfo_class() == kind:
            out.append(w)
        out += _widgets(w, kind)
    return out


def test_real_dialog() -> None:
    ui = consent_ui.create()
    if isinstance(ui, consent_ui.NoUi):
        raise Skip(ui.why)
    info = {"actor": "op‮", "purpose": "cek\nlaptop " * 200, "session_seconds": 600}
    answers, ended, errors = {}, [], []
    shot = os.environ.get("CAKRA_UI_SHOTS")

    def call(fn):
        box, done = [], threading.Event()
        ui._post(lambda: (box.append(fn()), done.set()), lambda exc: (box.append(exc), done.set()))
        assert done.wait(5)
        if isinstance(box[0], Exception):
            raise box[0]
        return box[0]

    def top(title):
        out = []
        for w in ui.root.winfo_children():
            try:  # a window closed a moment ago may still be listed
                if w.winfo_exists() and w.winfo_class() == "Toplevel" and (
                        w.title().startswith(title) if title else w.overrideredirect()):
                    out.append(w)
            except __import__("tkinter").TclError:
                pass
        return out

    def button(win, text):
        return [b for b in _widgets(win, "Button") if b["text"] == text][0]

    def picture(name):
        if shot:
            import subprocess
            time.sleep(0.4)
            subprocess.run(["import", "-window", "root", "%s/%s.png" % (shot, name)], check=False)

    def ask(key, seconds=30.0):
        before = set(call(lambda: [str(w) for w in top("Cakra Siaga - Permintaan")]))
        ui.ask(key, info, seconds, lambda yes, why: answers.__setitem__(key, (yes, why)),
               lambda: ended.append(key))
        new = lambda: [w for w in top("Cakra Siaga - Permintaan") if str(w) not in before]
        _wait("dialog", lambda: call(lambda: len(new())) == 1)
        return call(lambda: new()[0])

    def script():
        try:
            win = ask("early")
            call(lambda: button(win, "Setujui").invoke())  # still disabled
            assert "early" not in answers
            assert call(lambda: win.focus_lastfor()["text"]) == "Tolak"
            assert call(lambda: win.winfo_reqheight() < win.winfo_screenheight())
            call(lambda: (win.focus_force(), win.update(), win.event_generate("<Return>")))
            _wait("return key", lambda: "early" in answers)
            win = ask("close")
            call(lambda: win.tk.call(win.protocol("WM_DELETE_WINDOW")))
            win = ask("destroy")
            call(win.destroy)
            ask("late", 0.5)
            _wait("timeout", lambda: "late" in answers)
            win = ask("cancel")
            ui.cancel("cancel")
            _wait("cancel", lambda: "cancel" in answers)
            for key in ("early", "close", "destroy", "late", "cancel"):
                assert answers[key][0] is False, (key, answers[key])
            assert not call(lambda: top(""))  # no bar yet

            win = ask("yes")
            time.sleep(1.3)
            picture("dialog")
            call(lambda: button(win, "Setujui").invoke())
            _wait("yes", lambda: "yes" in answers)
            assert answers["yes"] == (True, "diklik") and ui.indicator_ok("yes")
            bar = call(lambda: top("")[0])
            shown = []
            ui.chat("yes", "op", "Mohon tutup aplikasi X", shown.append)
            ui.chat("nobody", "op", "x", shown.append)
            _wait("chat", lambda: len(shown) == 2)
            assert shown == [True, False]
            call(bar.withdraw)  # hidden by something: comes back
            _wait("bar back", lambda: call(bar.winfo_viewable))
            picture("session")
            call(lambda: button(bar, "Akhiri sesi").invoke())
            assert ended == ["yes"] and not ui.indicator_ok("yes")
            assert not call(lambda: top("") + top("Cakra"))
            win = ask("again")
            time.sleep(1.3)
            call(lambda: button(win, "Setujui").invoke())
            bar = call(lambda: top("")[0])
            call(bar.destroy)  # closed some other way
            assert ended == ["yes", "again"] and not ui.indicator_ok("again")
            # CAKRA-38 direct mode: no dialog, yes only once the bar is visible
            seen = []
            ui.show("direct", info, 30.0, lambda yes, why: (
                seen.append([w.winfo_viewable() for w in top("")]),  # runs in the UI thread
                answers.__setitem__("direct", (yes, why))), lambda: ended.append("direct"))
            _wait("direct", lambda: "direct" in answers)
            assert answers["direct"][0] is True and ui.indicator_ok("direct"), answers["direct"]
            assert seen == [[1]], "the bar was visible when yes was given: %s" % seen
            assert not call(lambda: top("Cakra Siaga - Permintaan")), "no dialog in direct mode"
            bar = call(lambda: top("")[0])
            text = call(lambda: [w["text"] for w in _widgets(bar, "Label")][0])
            assert "Akses langsung" in text, text
            assert call(lambda: len(top("Cakra Siaga - Akses remote langsung"))) == 1
            picture("direct")
            call(lambda: button(bar, "Akhiri sesi").invoke())
            assert ended[-1] == "direct" and not ui.indicator_ok("direct")
            assert not call(lambda: top("") + top("Cakra")), "bar and notice gone"
            ui._open_bar = lambda *a: 1 / 0  # no bar, no session
            ui.show("direct-nobar", info, 30.0,
                    lambda yes, why: answers.__setitem__("direct-nobar", (yes, why)), None)
            _wait("direct-nobar", lambda: "direct-nobar" in answers)
            assert answers["direct-nobar"][0] is False
            win = ask("nobar")
            time.sleep(1.3)
            call(lambda: button(win, "Setujui").invoke())
            _wait("nobar", lambda: "nobar" in answers)
            assert answers["nobar"][0] is False
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
    ui.run(script)
    if errors:
        raise errors[0]
    ui.ask("dead", info, 5, lambda yes, why: answers.__setitem__("dead", (yes, why)), None)
    assert answers["dead"][0] is False


# ── bundle and docs ─────────────────────────────────────────────────────────
def test_bundle_matches_sources_and_has_no_secrets() -> None:
    import hashlib
    zips = list((ROOT / "server/web/static/downloads").glob("cakra-dlp-python*.zip"))
    assert [z.name for z in zips] == ["cakra-dlp-python-%s.zip" % remote_agent.VERSION], zips
    with zipfile.ZipFile(zips[0]) as z:
        names = set(z.namelist())
        assert {"remote_agent.py", "consent_ui.py", "panel_tls.py", "cakra_shipper.py", "evidence_mask.py",
                "dlp_agent.py", "Install-PythonAgent.ps1", "README.md"} <= names, names
        for name in names:
            assert z.read(name) == (AGENT / name).read_bytes(), "outdated: " + name
        cfg = json.load(io.BytesIO(z.read("dlp_config.json")))
        blob = b"\n".join(z.read(n) for n in names).decode("utf-8")
    assert cfg["verify_tls"] is True and cfg["agent_version"] == remote_agent.VERSION
    assert not cfg["panel_url"] and not cfg["dlp_token"] and not cfg["remote_token"]
    digest = hashlib.sha256(zips[0].read_bytes()).hexdigest()
    assert Path(str(zips[0]) + ".sha256").read_text().split()[0] == digest
    found = re.findall(r"157\.20\.|sslip\.io|usik\.id|auto.accept|\bsilent\b|senyap", blob, re.I)
    assert not found, found


def main() -> int:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    remote_assist.init_db()
    failed = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print("PASS", name)
        except Skip as exc:
            print("SKIP", name, "->", exc)
        except AssertionError as exc:
            failed += 1
            print("FAIL", name, "line", traceback.extract_tb(exc.__traceback__)[-1].lineno, "->", exc)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print("ERROR", name, "->", type(exc).__name__, exc)
            traceback.print_exc()
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
