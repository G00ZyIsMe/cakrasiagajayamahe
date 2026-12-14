"""Phase 2 fixes: break-glass sessions, source tokens, stored credentials and
moving the right email.

Run from the project root:
    python3 -m server.core.tests.test_phase2_security
"""
from __future__ import annotations

import datetime
import json
import os
import re
import socketserver
import ssl
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import threading

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-phase2-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import (auth, dlp, dlp_connectors, dspm, events,  # noqa: E402
                         mail_quarantine as mq, siem, soar, sourcehealth)

client = TestClient(webapp.app)


def _boot() -> None:
    for mod in (events, siem, soar, auth, dlp, dlp_connectors, dspm):
        mod.init_db()
    auth.ensure_superadmin()


def _rows(sql: str, *args) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def _raises(exc, fn, *args, **kw) -> str:
    try:
        fn(*args, **kw)
    except exc as e:
        return str(e)
    raise AssertionError("%s tidak muncul" % exc.__name__)


# ── T1 ────────────────────────────────────────────────────────────────────
def _admin() -> dict:
    return auth.list_users()[0]


def test_break_glass_cannot_be_renewed():
    import hashlib
    user = auth.get_user_by_username(_admin()["username"])
    out = auth.create_session(user, kind="break_glass")
    assert out["token"] and not out["refresh_token"], out.keys()
    assert auth.get_token_actor(out["token"])
    for bad in ("", out["token"]):
        _raises(Exception, auth.refresh_session, bad)
    # a session from an older version still has a refresh token
    with events.db() as c:
        c.execute("UPDATE sessions SET refresh_hash=?, refresh_expires_at=? "
                  "WHERE kind='break_glass'",
                  (hashlib.sha256(b"old-refresh").hexdigest(), 9e12))
    _raises(Exception, auth.refresh_session, "old-refresh")
    normal = auth.create_session(user)
    assert auth.refresh_session(normal["refresh_token"])["token"]


def test_break_glass_cannot_chain():
    user = auth.get_user_by_username(_admin()["username"])
    out = auth.create_session(user, kind="break_glass")
    r = client.post("/pam/break-glass", headers={"Authorization": "Bearer " + out["token"]},
                    json={"reason": "perpanjang sesi darurat", "password": "TestAdmin#2026"})
    assert r.status_code == 403 and "break-glass" in r.text, (r.status_code, r.text)


# ── T2 ────────────────────────────────────────────────────────────────────
def test_source_token_is_hashed():
    made = siem.create_source("fw-1", "syslog")
    raw = made["token"]
    stored = _rows("SELECT token FROM siem_sources WHERE name LIKE '%fw-1'")[0]["token"]
    assert raw not in stored and stored.startswith("sha256:")
    assert siem.source_by_token(raw)["name"].endswith("fw-1")
    assert siem.source_by_token(stored) is None
    assert siem.source_by_token("") is None
    for view in (siem.state(), soar.state(), sourcehealth.state()):
        text = json.dumps(view, default=str)
        assert stored not in text and raw not in text
    src = next(s for s in siem.state()["sources"] if s["name"].endswith("fw-1"))
    assert src["has_token"] is True and "token" not in src


def test_old_source_tokens_migrate():
    with events.db() as c:
        c.execute("INSERT INTO siem_sources(ts,name,kind,token,enabled,note) "
                  "VALUES(1,'zeek-old','zeek','plain-old-token',1,'')")
        c.execute("INSERT INTO siem_sources(ts,name,kind,token,enabled,note) "
                  "VALUES(1,'dlp-old','dlp','internal-token',1,'DLP web connector')")
    siem.init_db()
    first = _rows("SELECT name,token FROM siem_sources ORDER BY id")
    siem.init_db()
    assert first == _rows("SELECT name,token FROM siem_sources ORDER BY id")
    assert siem.source_by_token("plain-old-token")["name"] == "zeek-old"
    assert siem.source_by_token("internal-token") is None


# ── M4 ────────────────────────────────────────────────────────────────────
def test_hub_credentials_sealed_and_masked():
    soar.create_hub("wh", "webhook", {"url": "https://hooks.example.com/T1/s3cr3t"})
    soar.create_hub("mail", "smtp", {"host": "mx", "user": "u", "password": "p4ss-w0rd"})
    raw = json.dumps(_rows("SELECT config_json FROM soar_hub"))
    shown = json.dumps(soar.state()["hubs"])
    for text in (raw, shown):
        assert "s3cr3t" not in text and "p4ss-w0rd" not in text
    assert "https://hooks.example.com/***" in shown and '"host": "mx"' in shown
    assert soar._hub_for({}, "smtp")["config"]["password"] == "p4ss-w0rd"
    assert soar._hub_for({"hub": "wh"}, "webhook")["config"]["url"].endswith("s3cr3t")


def test_old_credentials_migrate():
    with events.db() as c:
        c.execute("INSERT INTO soar_hub(ts,name,kind,config_json,enabled) VALUES(1,'old','graph',?,1)",
                  (json.dumps({"client_secret": "old-graph", "user": "a@b"}),))
        c.execute("INSERT INTO dlp_connectors(ts,name,kind,config_json,enabled) VALUES(1,'old','m365',?,1)",
                  (json.dumps({"client_secret": "old-m365", "tenant_id": "t"}),))
        c.execute("INSERT INTO dspm_repos(ts,name,path,kind,config_json) VALUES(1,'old','github://o/r','github',?)",
                  (json.dumps({"owner": "o", "repo": "r", "token": "old-ghp"}),))
    for mod in (soar, dlp_connectors, dspm, soar, dlp_connectors, dspm):
        mod.init_db()
    for table, plain in (("soar_hub", "old-graph"), ("dlp_connectors", "old-m365"),
                         ("dspm_repos", "old-ghp")):
        assert plain not in json.dumps(_rows("SELECT config_json FROM %s" % table)), table
    assert soar._hub_for({}, "graph")["config"]["client_secret"] == "old-graph"
    cid = _rows("SELECT id FROM dlp_connectors WHERE name='old'")[0]["id"]
    assert dlp_connectors.get_connector(cid)["config"]["client_secret"] == "old-m365"
    repo = next(r for r in dspm.list_repos() if r["name"] == "old")
    assert json.loads(repo["config_json"]) == {"owner": "o", "repo": "r", "token": "***"}
    from server.core import secret_config
    seen = secret_config.unseal(secret_config.loads(dspm.get_repo(repo["id"])["config_json"]),
                                dspm._SCOPE)
    assert seen["token"] == "old-ghp"


# ── fake IMAP server ──────────────────────────────────────────────────────
class FakeImap(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, caps="", tls=None, starttls=False, fail=()):
        self.caps, self.tls, self.starttls, self.fail = caps, tls, starttls, fail
        self.boxes = {"INBOX": {}, "Quarantine": {}}
        self.log: list[str] = []
        self.next = 100
        super().__init__(("127.0.0.1", 0), FakeHandler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def handle_error(self, request, client_address):
        pass  # refused handshakes are part of the test

    def add(self, box, msgid, subject, deleted=False):
        self.next += 1
        self.boxes[box][self.next] = [msgid, subject, deleted]
        return self.next

    def cfg(self, **extra):
        return {"host": "localhost", "port": self.server_address[1], "user": "u",
                "password": "pw", "ssl": False, "allow_plaintext": True, **extra}


class FakeHandler(socketserver.StreamRequestHandler):
    def out(self, text):
        self.wfile.write((text + "\r\n").encode("utf-8"))

    def handle(self):
        srv = self.server
        if srv.tls and not srv.starttls:
            self.request = srv.tls.wrap_socket(self.request, server_side=True)
            self.rfile = self.request.makefile("rb")
            self.wfile = self.request.makefile("wb", buffering=0)
        self.out("* OK fake")
        box = None
        while True:
            line = self.rfile.readline()
            if not line:
                return
            line = line.decode().rstrip("\r\n")
            lit = re.search(r" \{(\d+)\}$", line)
            text = None
            if lit:
                self.out("+ go")
                text = self.rfile.read(int(lit.group(1))).decode()
                self.rfile.readline()
            tag, _, cmd = line.partition(" ")
            srv.log.append(cmd)
            up = cmd.upper()
            msgs = srv.boxes.get(box, {})
            if any(up.startswith(f) for f in srv.fail):
                self.out(tag + " NO ditolak")
                continue
            if up == "CAPABILITY":
                self.out("* CAPABILITY IMAP4rev1 %s%s" % (
                    srv.caps, " STARTTLS" if srv.starttls else ""))
            elif up == "STARTTLS":
                self.out(tag + " OK mulai")
                self.request = srv.tls.wrap_socket(self.request, server_side=True)
                self.rfile = self.request.makefile("rb")
                self.wfile = self.request.makefile("wb", buffering=0)
                continue
            elif up.startswith("SELECT") or up.startswith("EXAMINE"):
                name = cmd.split(" ", 1)[1].strip('"')
                if name not in srv.boxes:
                    self.out(tag + " NO tidak ada")
                    continue
                box = name
                self.out("* %d EXISTS" % len(srv.boxes[box]))
            elif up.startswith("UID SEARCH"):
                if "HEADER" in up:
                    want = re.search(r'"(.*)"', cmd).group(1)
                    hit = [u for u, m in msgs.items() if want in m[0]]
                elif "DELETED" in up:
                    hit = [u for u, m in msgs.items() if m[2]]
                else:
                    hit = [u for u, m in msgs.items()
                           if text.lower() in mq.clean_subject(m[1]).lower()]
                self.out("* SEARCH " + " ".join(map(str, hit)))
            elif up.startswith("UID FETCH"):
                for u in cmd.split()[2].split(","):
                    m = msgs[int(u)]
                    head = "Message-ID: %s\r\nSubject: %s\r\n\r\n" % (m[0], m[1])
                    self.out("* 1 FETCH (UID %s BODY[HEADER.FIELDS (MESSAGE-ID SUBJECT)] {%d}"
                             % (u, len(head.encode())))
                    self.wfile.write(head.encode())
                    self.out(")")
            elif up.startswith(("UID COPY", "UID MOVE")):
                _, _, ids, target = cmd.split(" ", 3)
                for u in map(int, ids.split(",")):
                    srv.next += 1
                    srv.boxes[target.strip('"')][srv.next] = [*msgs[u][:2], False]
                    if "MOVE" in up:
                        del msgs[u]
            elif up.startswith("UID STORE"):
                for u in map(int, cmd.split()[2].split(",")):
                    msgs[u][2] = True
            elif up.startswith("UID EXPUNGE"):
                for u in map(int, cmd.split()[2].split(",")):
                    if msgs[u][2]:
                        del msgs[u]
            elif up == "EXPUNGE":
                for u in [u for u, m in msgs.items() if m[2]]:
                    del msgs[u]
            elif up == "LOGOUT":
                self.out("* BYE")
                self.out(tag + " OK")
                return
            self.out(tag + " OK selesai")


def _subjects(srv, box):
    return sorted(m[1] for m in srv.boxes[box].values())


def _move(srv, msgid="", subject="", **cfg):
    return mq.move_email(srv.cfg(**cfg), "INBOX", "Quarantine",
                         mq.clean_message_id(msgid), mq.clean_subject(subject), create=True)


def test_move_never_expunges_other_mail():
    for caps in ("MOVE UIDPLUS", "UIDPLUS", ""):
        srv = FakeImap(caps)
        srv.add("INBOX", "<a@x>", "milik user, sudah ditandai hapus", deleted=True)
        srv.add("INBOX", "<b@x>", "target")
        srv.add("INBOX", "<c@x>", "lain")
        n, note = _move(srv, "<b@x>")
        assert n == 1 and _subjects(srv, "Quarantine") == ["target"], caps
        left = _subjects(srv, "INBOX")
        assert "lain" in left and "milik user, sudah ditandai hapus" in left, (caps, left)
        assert ("target" in left) == (caps == "") and bool(note) == (caps == ""), caps
        assert "EXPUNGE" not in srv.log, caps


def test_plain_expunge_when_only_ours():
    srv = FakeImap("")
    srv.add("INBOX", "<b@x>", "target")
    srv.add("INBOX", "<c@x>", "lain")
    assert _move(srv, "b@x") == (1, "")  # brackets are added
    assert _subjects(srv, "INBOX") == ["lain"]


def test_failed_copy_keeps_the_mail():
    for caps, fail in (("UIDPLUS", "UID COPY"), ("MOVE", "UID MOVE"), ("", "UID COPY")):
        srv = FakeImap(caps, fail=(fail,))
        srv.add("INBOX", "<b@x>", "target")
        assert "ditolak" in _raises(ValueError, _move, srv, "<b@x>")
        assert _subjects(srv, "INBOX") == ["target"]
        assert not any("STORE" in x or "EXPUNGE" in x for x in srv.log)


def test_no_fallback_to_subject():
    srv = FakeImap("MOVE")
    srv.add("INBOX", "<other@x>", "Invoice")
    srv.add("INBOX", "<prefix-b@x>", "Invoice")
    _raises(mq.Skip, _move, srv, "<b@x>", "Invoice")
    assert len(srv.boxes["INBOX"]) == 2


def test_subject_must_be_exact_and_unique():
    srv = FakeImap("MOVE")
    srv.add("INBOX", "<1@x>", "Re: Laporan gaji")
    srv.add("INBOX", "<2@x>", "Laporan gaji")
    srv.add("INBOX", "<3@x>", "=?utf-8?B?UmFoYXNpYSDwn5SS?=")
    _raises(mq.Skip, _move, srv, "", "gaji")
    assert _move(srv, "", "Laporan gaji")[0] == 1
    assert _subjects(srv, "Quarantine") == ["Laporan gaji"]
    assert _move(srv, "", "Rahasia \U0001f512")[0] == 1
    srv.add("INBOX", "<4@x>", "Re: Laporan gaji")
    assert "ambigu" in _raises(mq.Skip, _move, srv, "", "Re: Laporan gaji")


def test_injection_is_refused():
    for bad in ('x" OR ALL', "<a@x>\r\nA1 DELETE INBOX", "<a b@x>", "<a\\@x>", "<>", "<a@x><b@x>"):
        _raises(mq.Skip, mq.clean_message_id, bad)
    assert mq.clean_message_id("<[a.b+c/d=]@x.y>") == "<[a.b+c/d=]@x.y>"
    srv = FakeImap("MOVE")
    srv.add("INBOX", "<1@x>", "aman")
    _raises(mq.Skip, _move, srv, "", 'x"\r\nA9 DELETE INBOX')
    assert not any("DELETE INBOX" in x for x in srv.log)
    for box in ("a\r\nb", "", "Karantína"):
        _raises(ValueError, mq.move_email, srv.cfg(), "INBOX", box, "<1@x>", "")


def test_missing_folder_is_an_error():
    srv = FakeImap("MOVE")
    _raises(ValueError, mq.move_email, srv.cfg(), "TidakAda", "Quarantine", "<1@x>", "")
    hid = soar.create_hub("im", "imap", srv.cfg(mailbox="TidakAda"))["id"]
    assert soar.test_hub(hid)["ok"] is False
    soar.delete_hub(hid)


def test_playbook_step_records_result():
    srv = FakeImap("MOVE")
    srv.add("INBOX", "<z@x>", "target")
    hid = soar.create_hub("im", "imap", srv.cfg())["id"]
    try:
        ctx = {"message_id": "<z@x>", "subject": "target", "entity": "e", "tenant": "default"}
        assert soar._quarantine_email({}, ctx).startswith("email dipindahkan")
        assert soar._quarantine_email({}, ctx).startswith("dilewati")
        assert soar._quarantine_email({}, ctx, release=True).startswith("email dikembalikan")
        assert _subjects(srv, "INBOX") == ["target"]
        rows = _rows("SELECT kind,status FROM dlp_actions ORDER BY id DESC LIMIT 3")
        assert [(r["kind"], r["status"]) for r in rows] == [
            ("release_email", "ok"), ("quarantine_email", "skipped"),
            ("quarantine_email", "ok")], rows
    finally:
        soar.delete_hub(hid)


# ── M5 ────────────────────────────────────────────────────────────────────
def _certificate(host: str):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    path = os.path.join(os.environ["DATA_DIR"], host + ".pem")
    with open(path, "wb") as f:
        f.write(pem + key.private_bytes(serialization.Encoding.PEM,
                                        serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(path)
    return ctx, pem.decode()


def test_imap_tls_is_verified():
    good, ca = _certificate("localhost")
    wrong, wrong_ca = _certificate("mail.lain.id")
    for starttls in (False, True):
        use = {"ssl": not starttls, "allow_plaintext": False}
        srv = FakeImap("MOVE", tls=good, starttls=starttls)
        srv.add("INBOX", "<b@x>", "target")
        _raises(ssl.SSLError, _move, srv, "<b@x>", **use)
        assert not any("LOGIN" in x for x in srv.log), "password terkirim"
        assert _move(srv, "<b@x>", ca_pem=ca, **use)[0] == 1
        srv = FakeImap("MOVE", tls=wrong, starttls=starttls)
        _raises(ssl.SSLError, _move, srv, "<b@x>", ca_pem=wrong_ca, **use)
        assert not any("LOGIN" in x for x in srv.log), "password terkirim"


def test_imap_refuses_plaintext():
    srv = FakeImap("MOVE")
    assert "TLS" in _raises(ValueError, _move, srv, "<b@x>", allow_plaintext=False)
    assert not any("LOGIN" in x for x in srv.log)
    _raises(ValueError, soar.create_hub, "x", "imap",
            {"host": "h", "user": "u", "ca_pem": "bukan sertifikat"})


def test_smtp_uses_verified_tls():
    import smtplib
    calls = []

    class FakeSmtp:
        def __init__(self, *a, **k): calls.append("open")
        def starttls(self, context=None): calls.append(context)
        def login(self, *a): calls.append("login")
        def close(self): calls.append("close")

    real, smtplib.SMTP = smtplib.SMTP, FakeSmtp
    try:
        soar._smtp_open({"host": "h", "user": "u"})
        assert calls[1].verify_mode == ssl.CERT_REQUIRED and calls[1].check_hostname
        calls.clear()
        _raises(ValueError, soar._smtp_open, {"host": "h", "user": "u", "tls": False})
        assert "login" not in calls and calls[-1] == "close"
    finally:
        smtplib.SMTP = real


# ── Graph / Gmail ─────────────────────────────────────────────────────────
def test_graph_and_gmail_match_exactly():
    posts, replies = [], {}

    def fake(url, token, method="GET", body=None):
        if method != "GET":
            posts.append((url, body))
            return {}
        return next(v for k, v in replies.items() if k in url)

    real = soar._json_call, soar._graph_token, soar._gmail_token
    soar._json_call, soar._graph_token, soar._gmail_token = fake, lambda c: "t", lambda c: "t"
    ctx = {"message_id": "<b@x>", "subject": "Invoice"}
    try:
        cfg = {"user": "a@b", "quarantine_folder": "q"}
        replies["graph"] = {"value": [{"id": "g1", "internetMessageId": "<other@x>",
                                       "subject": "Invoice"}]}
        _raises(mq.Skip, soar._graph_quarantine, ctx, cfg, False)
        assert not posts
        replies["graph"]["value"].append({"id": "g2", "internetMessageId": "<b@x>"})
        assert soar._graph_quarantine(ctx, cfg, False).startswith("Graph")
        assert len(posts) == 1 and "/g2/move" in posts[0][0]
        posts.clear()
        two = {"value": [{"id": "1", "subject": "Invoice"}, {"id": "2", "subject": "Invoice"}]}
        replies["graph"] = two
        _raises(mq.Skip, soar._graph_quarantine, {"subject": "Invoice"}, cfg, False)
        head = {"payload": {"headers": [{"name": "Message-Id", "value": "<b@x>"},
                                        {"name": "Subject", "value": "Invoice"}]}}
        replies.clear()
        replies.update({"/labels": {"labels": [{"id": "L", "name": "CAKRA-Quarantine"}]},
                        "/messages/m1": head, "/messages?": {"messages": [{"id": "m1"}]}})
        assert soar._gmail_quarantine(ctx, {}, False).startswith("Gmail")
        assert len(posts) == 1 and "/m1/modify" in posts[0][0]
        posts.clear()
        _raises(mq.Skip, soar._gmail_quarantine, {"message_id": "<zz@x>"}, {}, False)
        _raises(mq.Skip, soar._gmail_quarantine, {"message_id": "a OR in:inbox"}, {}, False)
        assert not posts
    finally:
        soar._json_call, soar._graph_token, soar._gmail_token = real


def main() -> int:
    _boot()
    failed = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print("PASS", name)
        except AssertionError as exc:
            failed += 1
            print("FAIL", name, "->", exc)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print("ERROR", name, "->", type(exc).__name__, exc)
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
