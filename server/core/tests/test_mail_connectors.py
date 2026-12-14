"""Mail hubs, alert connectors and the CASB webhook (CAKRA-18).

Vendor payloads follow the published schemas: Microsoft Graph alerts_v2 and
analyzedMessageEvidence, Google Alert Center v1beta1 DlpRuleViolation and
MailPhishing. They are not recordings of a real tenant.

Run from the project root:
    python3 -m server.core.tests.test_mail_connectors
"""
from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import socketserver
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import threading
import time
import urllib.error
import urllib.parse
from contextlib import contextmanager

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-mailconn-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from server.core import dlp, dlp_connectors as dc, events, mail_quarantine as mq, soar  # noqa: E402
from server.core.tests import test_phase2_security as p2  # noqa: E402  fake IMAP server

client = p2.client


@contextmanager
def patched(obj, **values):
    old = {k: getattr(obj, k) for k in values}
    try:
        for k, v in values.items():
            setattr(obj, k, v)
        yield
    finally:
        for k, v in old.items():
            setattr(obj, k, v)


def _clear_hubs():
    with events.db() as c:
        c.execute("DELETE FROM soar_hub")


def _disable(hid):
    with events.db() as c:
        c.execute("UPDATE soar_hub SET enabled=0 WHERE id=?", (hid,))


def _ctx(**extra):
    return {"message_id": "b@x", "subject": "Invoice", "entity": "e",
            "tenant": "default", **extra}


# ── M6 ────────────────────────────────────────────────────────────────────
class FakeSmtps(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True

    def __init__(self, tls):
        self.tls, self.log, self.mails = tls, [], []
        super().__init__(("127.0.0.1", 0), FakeSmtpsHandler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def handle_error(self, request, client_address):
        pass


class FakeSmtpsHandler(socketserver.StreamRequestHandler):
    def handle(self):
        sock = self.server.tls.wrap_socket(self.request, server_side=True)
        rf, say = sock.makefile("rb"), lambda t: sock.sendall((t + "\r\n").encode())
        say("220 fake")
        while True:
            line = rf.readline().decode().strip()
            if not line:
                return
            self.server.log.append(line.split()[0].upper())
            if line.upper().startswith("EHLO"):
                say("250-fake\r\n250 AUTH PLAIN")
            elif line.upper().startswith("AUTH"):
                say("235 ok")
            elif line.upper() == "DATA":
                say("354 go")
                body = b""
                while not body.endswith(b"\r\n.\r\n"):
                    body += rf.readline()
                self.server.mails.append(body.decode())
                say("250 ok")
            elif line.upper() == "QUIT":
                say("221 bye")
                return
            else:
                say("250 ok")


def test_smtp_implicit_tls():
    import smtplib
    _clear_hubs()
    good, ca = p2._certificate("localhost")
    srv = FakeSmtps(good)
    cfg = {"host": "localhost", "port": srv.server_address[1], "user": "u@corp.id",
           "password": "pw", "ssl": True, "tls": False}
    try:
        soar._smtp_open(cfg)
        raise AssertionError("sertifikat asing diterima")
    except smtplib.ssl.SSLError:
        assert "AUTH" not in srv.log
    soar.create_hub("s", "smtp", {**cfg, "ca_pem": ca})
    assert soar._notify_email({"to": "soc@corp.id"}, _ctx()).startswith("email terkirim")
    assert "AUTH" in srv.log and "STARTTLS" not in srv.log and len(srv.mails) == 1

    class Opened(Exception):
        pass

    def ssl_only(*a, **k):
        raise Opened

    with patched(smtplib, SMTP_SSL=ssl_only, SMTP=lambda *a, **k: 1 / 0):
        p2._raises(Opened, soar._smtp_open, {"host": "h", "port": 465, "user": "u"})


# ── M8 / M10 ──────────────────────────────────────────────────────────────
def test_subject_alone_moves_nothing():
    _clear_hubs()
    srv = p2.FakeImap("MOVE")
    srv.add("INBOX", "<lain@x>", "Invoice")
    soar.create_hub("im", "imap", srv.cfg())
    for release in (False, True):
        out = soar._quarantine_email({}, _ctx(message_id=""), release)
        assert out.startswith("dilewati") and "message_id" in out, out
    assert not srv.log and len(srv.boxes["INBOX"]) == 1
    assert p2._rows("SELECT status FROM dlp_actions ORDER BY id DESC")[0]["status"] == "skipped"


def test_disabled_hub_is_never_used():
    _clear_hubs()
    srv = p2.FakeImap("MOVE")
    srv.add("INBOX", "<b@x>", "Invoice")
    ids = {k: soar.create_hub("h-" + k, k, v)["id"] for k, v in {
        "imap": srv.cfg(), "smtp": {"host": "mx", "user": "u"},
        "webhook": {"url": "http://1.1.1.1:9/x"}, "syslog": {"host": "1.1.1.1"},
        "graph": {**GCFG}}.items()}
    for hid in ids.values():
        _disable(hid)

    def boom(*a, **k):
        raise AssertionError("hub nonaktif dipakai")

    with patched(soar, _smtp_open=boom, _notify_webhook=boom, _send_syslog=boom,
                 _json_call=boom, _form_post=boom):
        for step in ({"kind": "quarantine_email"}, {"kind": "release_email"},
                     {"kind": "quarantine_email", "hub": "h-imap"},
                     {"kind": "quarantine_email", "hub_id": ids["graph"]},
                     {"kind": "notify_email", "to": "a@corp.id"},
                     {"kind": "notify_webhook", "hub_id": ids["webhook"]},
                     {"kind": "syslog", "hub_id": ids["syslog"]}):
            out = soar._run_step(step["kind"], step, {}, _ctx())
            assert out.startswith("dilewati") and "dinonaktifkan" in out, (step, out)
        out = soar._run_step("apply_label", {"label": "PII"}, {}, _ctx())
        assert "dinonaktifkan" in out, out
    assert not srv.log
    dlp.set_mode("prevent", actor="test")
    try:
        assert "dinonaktifkan" in p2._raises(ValueError, soar._quarantine_email, {}, _ctx())
    finally:
        dlp.set_mode("detect", actor="test")
    # an older hub that is still on takes over
    soar.create_hub("on", "imap", srv.cfg())
    newest = soar.create_hub("off", "imap", srv.cfg(port=1))["id"]
    _disable(newest)
    assert soar._quarantine_email({}, _ctx()).startswith("email dipindahkan")


# ── M14 ───────────────────────────────────────────────────────────────────
GCFG = {"tenant_id": "t", "client_id": "c", "client_secret": "s", "user": "soc@corp.id",
        "quarantine_folder": "qid-soc"}


class FakeGraph:
    """Mailboxes with folders {id: name} and messages."""

    def __init__(self, *users):
        self.boxes = {u: {"folders": {"inbox": "Inbox", "sentitems": "Sent"}, "mails": {}}
                      for u in users}
        self.boxes["soc@corp.id"]["folders"]["qid-soc"] = "Karantina SOC"
        self.denied, self.n = set(), 0

    def add(self, user, msgid, folder="inbox", author="x@luar.id"):
        self.n += 1
        self.boxes[user]["mails"]["m%d" % self.n] = {
            "internetMessageId": msgid, "subject": "Invoice", "folder": folder,
            "from": {"emailAddress": {"address": author}}}

    def where(self, user):
        box = self.boxes[user]
        return [box["folders"][m["folder"]] for m in box["mails"].values()]

    def call(self, url, token, method="GET", body=None):
        def fail(code):
            raise urllib.error.HTTPError(url, code, "x", {}, None)
        parts = urllib.parse.urlsplit(url)
        path = [urllib.parse.unquote(p) for p in parts.path.split("/")[3:]]
        query = dict(urllib.parse.parse_qsl(parts.query))
        user = path[0]
        if user in self.denied:
            fail(403)
        if user not in self.boxes:
            fail(404)
        box, rest = self.boxes[user], path[1:]
        want = query.get("$filter", "").partition(" eq ")[2].strip("'")
        if rest == ["mailFolders"] and method == "POST":
            fid = "new-%s" % user
            box["folders"][fid] = body["displayName"]
            return {"id": fid}
        if rest == ["mailFolders"]:
            return {"value": [{"id": k, "displayName": v} for k, v in box["folders"].items()
                              if v == want]}
        if rest[0] == "mailFolders" and len(rest) == 2:
            if rest[1] not in box["folders"]:
                fail(404)
            return {"displayName": box["folders"][rest[1]]}
        if rest[-1] == "messages":
            folder = rest[1] if rest[0] == "mailFolders" else None
            return {"value": [{"id": k, **m} for k, m in box["mails"].items()
                              if m["internetMessageId"] == want
                              and folder in (None, m["folder"])]}
        if rest[-1] == "move":
            if body["destinationId"] not in box["folders"]:
                fail(400)
            box["mails"][rest[1]]["folder"] = body["destinationId"]
            return {}
        fail(400)


def test_graph_reaches_every_internal_mailbox():
    _clear_hubs()
    g = FakeGraph("soc@corp.id", "budi@corp.id", "ani@corp.id", "lain@corp.id", "x@luar.id")
    g.add("budi@corp.id", "<b@x>", "sentitems", author="budi@corp.id")
    g.add("ani@corp.id", "<b@x>")
    g.add("ani@corp.id", "<other@x>")  # same subject
    g.add("lain@corp.id", "<b@x>")     # not named in the alert
    g.add("x@luar.id", "<b@x>")        # outside
    soar.create_hub("g", "graph", GCFG)
    ctx = _ctx(sender="Budi@corp.id", recipient="ani@corp.id, x@luar.id,grup@corp.id")
    with patched(soar, _json_call=g.call, _graph_token=lambda cfg: "t"):
        out = soar._quarantine_email({}, ctx)
        assert "budi@corp.id" in out and "ani@corp.id" in out, out
        assert g.where("budi@corp.id") == ["Karantina SOC"]
        assert g.where("ani@corp.id") == ["Karantina SOC", "Inbox"]
        assert g.where("lain@corp.id") == g.where("x@luar.id") == ["Inbox"]
        g.add("ani@corp.id", "<b@x>", "sentitems")  # never quarantined
        out = soar._quarantine_email({}, ctx, release=True)
        assert out.startswith("Graph: pesan dikembalikan"), out
        assert g.where("budi@corp.id") == ["Sent"]
        assert g.where("ani@corp.id") == ["Inbox", "Inbox", "Sent"]
        assert soar._quarantine_email({}, ctx, release=True).startswith("dilewati")


def test_graph_reports_a_mailbox_it_could_not_open():
    _clear_hubs()
    g = FakeGraph("soc@corp.id", "ani@corp.id", "budi@corp.id")
    g.add("ani@corp.id", "<b@x>")
    g.add("budi@corp.id", "<b@x>")
    g.denied.add("budi@corp.id")
    soar.create_hub("g", "graph", GCFG)
    with patched(soar, _json_call=g.call, _graph_token=lambda cfg: "t"):
        text = p2._raises(Exception, soar._quarantine_email, {},
                          _ctx(sender="budi@corp.id", recipient="ani@corp.id"))
    assert "gagal di budi@corp.id" in text and "berhasil di ani@corp.id" in text, text
    assert g.where("ani@corp.id") == ["Karantina SOC"]
    assert p2._rows("SELECT status FROM dlp_actions ORDER BY id DESC")[0]["status"] == "error"


def test_every_imap_hub_is_searched():
    _clear_hubs()
    one, two = p2.FakeImap("MOVE"), p2.FakeImap("MOVE")
    one.add("INBOX", "<b@x>", "Invoice")
    two.add("INBOX", "<other@x>", "Invoice")
    soar.create_hub("satu", "imap", one.cfg())
    soar.create_hub("dua", "imap", two.cfg())
    assert soar._quarantine_email({"hub": "dua"}, _ctx()).startswith("dilewati")
    assert not one.log
    assert soar._quarantine_email({}, _ctx()).startswith("email dipindahkan")
    assert len(one.boxes["Quarantine"]) == 1 and len(two.boxes["INBOX"]) == 1


def test_gmail_release_needs_the_label():
    calls = []

    def fake(url, token, method="GET", body=None):
        if method == "POST":
            calls.append(url)
            return {}
        if "/labels" in url:
            return {"labels": [{"id": "Q", "name": "CAKRA-Quarantine"}]}
        if "/messages?" in url:
            return {"messages": [{"id": "in"}, {"id": "sent"}]}
        return {"labelIds": ["Q"] if "/in?" in url else ["SENT"],
                "payload": {"headers": [{"name": "Message-ID", "value": "<b@x>"}]}}

    with patched(soar, _json_call=fake, _gmail_token=lambda cfg: "t"):
        soar._gmail_quarantine(_ctx(), {}, True)
    assert len(calls) == 1 and "/in/modify" in calls[0], calls


# ── fake vendor API ───────────────────────────────────────────────────────
class FakeVendor(http.server.ThreadingHTTPServer):
    """alerts_v2 and alerts.list: time filter, pages, newest first."""
    daemon_threads = True

    def __init__(self):
        self.alerts, self.page, self.fail_at, self.requests = [], 3, 0, 0
        super().__init__(("127.0.0.1", 0), FakeVendorHandler)
        self.base = "http://127.0.0.1:%d" % self.server_address[1]
        threading.Thread(target=self.serve_forever, daemon=True).start()


class FakeVendorHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        srv, parts = self.server, urllib.parse.urlsplit(self.path)
        srv.requests += 1
        q = dict(urllib.parse.parse_qsl(parts.query))
        google = parts.path == "/google"
        key = "createTime" if google else "createdDateTime"
        words = (q.get("filter") or q["$filter"]).replace('"', "").split()
        assert [words[i] for i in (0, 1, 4, 5)] == (
            [key, ">=", key, "<"] if google else [key, "ge", key, "lt"]), words
        lo, hi = dc._epoch(words[2]), dc._epoch(words[6])
        hits = sorted((a for a in srv.alerts if lo <= dc._epoch(a[key]) < hi),
                      key=lambda a: a[key], reverse=True)
        at = int(q.get("pageToken") or q.get("$skip") or 0)
        more = at + srv.page < len(hits)
        out = {"alerts" if google else "value": hits[at:at + srv.page]}
        if more and google:
            out["nextPageToken"] = str(at + srv.page)
        elif more:
            q["$skip"] = at + srv.page
            out["@odata.nextLink"] = srv.base + parts.path + "?" + urllib.parse.urlencode(q)
        code = 503 if srv.fail_at and srv.requests >= srv.fail_at else 200
        raw = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def _m365_alert(n, created, **extra):
    """Shape of a documented alerts_v2 alert with email evidence."""
    return {
        "@odata.type": "#microsoft.graph.security.alert", "id": "da%d" % n,
        "providerAlertId": "p%d" % n, "incidentId": "33", "status": "new",
        "severity": "high", "serviceSource": "dataLossPrevention",
        "detectionSource": "microsoftDataLossPrevention",
        "title": "DLP policy match for email", "description": "x",
        "recommendedActions": "Block the sender.\nReview the policy.",
        "alertWebUrl": "https://security.microsoft.com/alerts/da%d" % n,
        "actorDisplayName": None, "createdDateTime": created,
        "lastUpdateDateTime": created, "evidence": [
            {"@odata.type": "#microsoft.graph.security.userEvidence",
             "remediationStatus": "none", "roles": ["policyViolator"],
             "userAccount": {"accountName": "budi", "domainName": "corp",
                             "userPrincipalName": "budi@corp.id"}},
            {"@odata.type": "#microsoft.graph.security.analyzedMessageEvidence",
             "remediationStatus": "none", "networkMessageId": "net-%d" % n,
             "internetMessageId": "<m%d@corp.id>" % n, "subject": "Data gaji %d" % n,
             "deliveryAction": "delivered", "deliveryLocation": "external",
             "antiSpamDirection": "outbound", "recipientEmailAddress": "x@luar.id",
             "p1Sender": {"emailAddress": "bounce@corp.id"},
             "p2Sender": {"emailAddress": "budi@corp.id", "displayName": "Budi"}}], **extra}


def _google_alert(n, created, **info):
    return {
        "customerId": "046psxkn", "alertId": "ga%d" % n, "createTime": created,
        "startTime": created, "type": "Data Loss Prevention",
        "source": "Data Loss Prevention", "metadata": {"severity": "HIGH"},
        "data": {"@type": "type.googleapis.com/google.apps.alertcenter.type.DlpRuleViolation",
                 "ruleViolationInfo": {
                     "dataSource": "GMAIL", "trigger": "MAIL_BEING_SENT",
                     "triggeringUserEmail": "budi@corp.id",
                     "recipients": ["ani@corp.id", "x@luar.id"],
                     "ruleInfo": {"displayName": "Kartu kredit", "resourceName": "policies/1"},
                     "resourceInfo": {"messageId": "<g%d@corp.id>" % n,
                                      "resourceTitle": "Tagihan %d" % n},
                     "matchInfo": [{"predefinedDetector": {"detectorName": "CREDIT_CARD_NUMBER"}}],
                     "triggeredActionTypes": ["GMAIL_QUARANTINE_MESSAGE", "ALERT"], **info}}}


def _at(seconds_ago, digits=".1234567"):
    return dc._iso(time.time() - seconds_ago)[:-1] + digits + "Z"


_MADE = [0]


@contextmanager
def vendor(kind):
    srv = FakeVendor()
    cfg = {"tenant_id": "t", "client_id": "c", "client_secret": "s", "refresh_token": "r"}
    _MADE[0] += 1
    cid = dc.add_connector("%s-%d" % (kind, _MADE[0]), kind, cfg,
                           tenant="t%d" % _MADE[0])["id"]
    token = lambda *a: "tok"  # noqa: E731
    with patched(dc, GRAPH=srv.base + "/graph", GOOGLE=srv.base + "/google",
                 _m365_token=token, _google_token=token):
        try:
            yield srv, cid
        finally:
            srv.shutdown()
            srv.server_close()


def _stored(cid):
    """Message numbers in siem_events of this connector's tenant."""
    tenant = p2._rows("SELECT tenant_id FROM dlp_connectors WHERE id=?", cid)[0]["tenant_id"]
    return sorted(json.loads(r["signals_json"])["message_id"].partition("@")[0]
                  for r in p2._rows("SELECT signals_json FROM siem_events WHERE tenant_id=?",
                                    tenant))


ALERTS = {"m365": _m365_alert, "google": _google_alert}
PREFIX = {"m365": "m", "google": "g"}


def _names(kind, numbers):
    return sorted("%s%d" % (PREFIX[kind], n) for n in numbers)


# ── M17 / M18 ─────────────────────────────────────────────────────────────
def test_all_pages_once_and_only_recent():
    for kind, alert in ALERTS.items():
        with vendor(kind) as (srv, cid):
            srv.alerts = [alert(n, _at(60 + n)) for n in range(1, 12)]
            srv.alerts.append(alert(99, _at(3 * 86400)))  # old news
            out = dc.poll_connector(cid)
            assert out["fetched"] == out["accepted"] == 11, (kind, out)
            assert _stored(cid) == _names(kind, range(1, 12)), kind
            srv.alerts.append(alert(12, _at(1)))
            srv.alerts.append(alert(13, _at(900)))  # older than the cursor, came late
            assert dc.poll_connector(cid)["accepted"] == 2
            dc._TOKEN_CACHE.clear(), dc._LOCKS.clear()  # restart
            dc.init_db()
            assert dc.poll_connector(cid)["fetched"] == 0
            assert _stored(cid) == _names(kind, range(1, 14)), kind


def test_upgrade_does_not_replay_old_alerts():
    with vendor("m365") as (srv, cid):
        last = _at(1200)
        srv.alerts = [_m365_alert(1, _at(90000)), _m365_alert(2, _at(1500)),
                      _m365_alert(3, last), _m365_alert(4, _at(600))]
        with events.db() as c:  # as left behind by the older version
            c.execute("UPDATE dlp_connectors SET cursor=?, start_at=NULL WHERE id=?", (last, cid))
        dc.poll_connector(cid)
        dc.poll_connector(cid)
        assert _stored(cid) == ["m4"], _stored(cid)
    with vendor("google") as (srv, cid):
        srv.alerts = [_google_alert(1, _at(5 * 86400)), _google_alert(2, _at(600))]
        with events.db() as c:
            c.execute("UPDATE dlp_connectors SET cursor=? WHERE id=?", (_at(30 * 86400), cid))
        dc.poll_connector(cid)
        assert _stored(cid) == ["g2"], _stored(cid)


def test_old_database_gets_the_new_column():
    with events.db() as c:
        c.execute("ALTER TABLE dlp_connectors DROP COLUMN start_at")
        c.execute("DROP TABLE dlp_connector_seen")
        before = c.execute("SELECT COUNT(*) FROM dlp_connectors").fetchone()[0]
    dc.init_db()
    dc.init_db()
    assert len(p2._rows("SELECT start_at FROM dlp_connectors")) == before


def test_more_alerts_than_one_window():
    with vendor("m365") as (srv, cid), patched(dc, MAX_PAGES=2):
        srv.alerts = [_m365_alert(n, _at(n * 30)) for n in range(1, 41)]
        for _ in range(20):
            dc.poll_connector(cid)
        assert _stored(cid) == _names("m365", range(1, 41)), _stored(cid)


def test_failure_neither_loses_nor_repeats():
    for kind, alert in ALERTS.items():
        with vendor(kind) as (srv, cid):
            srv.alerts = [alert(n, _at(100 - n)) for n in range(1, 8)]
            srv.fail_at = 2  # second page
            p2._raises(dc.ConnectorError, dc.poll_connector, cid)
            row = dc.get_connector(cid)
            assert row["last_status"] == "error" and not _stored(cid)
            srv.fail_at = 0
            real, calls = dlp.ingest, []

            def dies(*a, **k):  # third batch: before storing; fourth: after it
                calls.append(1)
                if len(calls) == 3:
                    raise OSError("disk penuh")
                out = real(*a, **k)
                if len(calls) == 5:
                    raise KeyboardInterrupt  # process stops after storing
                return out

            with patched(dc, ALERT_BATCH=2), patched(dlp, ingest=dies):
                p2._raises(OSError, dc.poll_connector, cid)
                assert _stored(cid) == _names(kind, range(1, 5))
                assert dc._epoch(dc.get_connector(cid)["cursor"]) <= dc._epoch(
                    srv.alerts[3].get("createTime") or srv.alerts[3].get("createdDateTime"))
                p2._raises(KeyboardInterrupt, dc.poll_connector, cid)
            dc.poll_connector(cid)
            assert _stored(cid) == _names(kind, range(1, 8)), (kind, _stored(cid))


def test_one_poll_at_a_time_and_foreign_next_link():
    with vendor("m365") as (srv, cid):
        with dc._lock(cid):
            assert "berjalan" in p2._raises(ValueError, dc.poll_connector, cid)
        sent = []

        def http_json(url, method="GET", headers=None, body=None, timeout=25):
            sent.append(url)
            return {"value": [], "@odata.nextLink": "https://jahat.example/x"}

        with patched(dc, _http_json=http_json):
            p2._raises(dc.ConnectorError, dc.poll_connector, cid)
        assert len(sent) == 1


# ── M22 ───────────────────────────────────────────────────────────────────
def test_m365_fields():
    ev, = dc._m365_map(_m365_alert(1, _at(1)))
    assert ev["sender"] == "budi@corp.id" and ev["recipient"] == "x@luar.id"
    assert ev["message_id"] == "<m1@corp.id>" and ev["subject"] == "Data gaji 1"
    assert ev["action"] == "report" and ev["external"] is True  # advice is not an action
    a = _m365_alert(2, _at(1))
    mail = a["evidence"][1]
    a["evidence"] += [{**mail, "recipientEmailAddress": "y@luar.id"},
                      {**mail, "internetMessageId": "<lain@corp.id>",
                       "deliveryAction": "blocked", "antiSpamDirection": "intraorg"}]
    first, second = dc._m365_map(a)
    assert first["recipient"] == "x@luar.id,y@luar.id"
    assert second["action"] == "block" and second["external"] is False
    mail["deliveryLocation"] = "quarantine"
    assert dc._m365_map(a)[0]["action"] == "quarantine"
    # no email in the evidence: no made-up Message-ID
    ev, = dc._m365_map({**a, "evidence": a["evidence"][:1]})
    assert ev["sender"] == "budi@corp.id" and ev["message_id"] == ""
    ev, = dc._m365_map({"id": "x", "title": "Malware", "evidence": [
        {"@odata.type": "#microsoft.graph.security.mailboxEvidence",
         "primaryAddress": "ani@corp.id", "upn": "ani@corp.id", "userAccount": None}]})
    assert ev["sender"] == "ani@corp.id"
    assert dc._m365_map({"id": "x", "evidence": []})[0]["policy"] == "M365-DLP"


def test_google_fields():
    ev, = dc._google_map(_google_alert(1, _at(1)))
    assert ev["sender"] == "budi@corp.id" and ev["recipient"] == "ani@corp.id,x@luar.id"
    assert ev["message_id"] == "<g1@corp.id>" and ev["subject"] == "Tagihan 1"
    assert ev["action"] == "quarantine" and ev["severity"] == "HIGH"
    assert ev["data_class"] == "CREDIT_CARD_NUMBER" and "Kartu kredit" in ev["policy"]
    assert ev["external"] is True
    for acts, event, want in ((["DRIVE_BLOCK_EXTERNAL_SHARING"], "", "block"), (["ALERT"], "", "report"),
                              ([], "SHARING_BLOCKED", "block"), (["GMAIL_WARN_USERS"], "", "report")):
        ev, = dc._google_map(_google_alert(1, _at(1), triggeredActionTypes=acts, eventType=event,
                                           suppressedActionTypes=["GMAIL_QUARANTINE_MESSAGE"]))
        assert ev["action"] == want, acts
    ev, = dc._google_map(_google_alert(1, _at(1), recipients=["ani@corp.id"]))
    assert ev["external"] is False
    evs = dc._google_map({"alertId": "p", "type": "User reported phishing", "data": {
        "maliciousEntity": {"fromHeader": "jahat@luar.id"},
        "messages": [{"messageId": "<1@l>", "recipient": "ani@corp.id", "subjectText": "Hadiah"},
                     {"messageId": "<2@l>", "recipient": "budi@corp.id"}]}})
    assert [e["message_id"] for e in evs] == ["<1@l>", "<2@l>"]
    assert evs[0]["sender"] == "jahat@luar.id" and evs[0]["subject"] == "Hadiah"


def test_alerts_without_email_stay_apart_and_odd_ones_pass():
    with vendor("m365") as (srv, cid):
        bare = [{**_m365_alert(n, _at(50 + n)), "evidence": []} for n in (1, 2)]
        odd = {**_m365_alert(3, _at(40)), "evidence": [
            {"@odata.type": "#microsoft.graph.security.userEvidence", "userAccount": "?"}]}
        srv.alerts = bare + [odd]
        assert dc.poll_connector(cid)["accepted"] == 3
        srv.alerts.append(_m365_alert(4, _at(5)))
        bad = dict(dc._SOURCES["m365"], map=lambda a: a["tidak ada"])
        with patched(dc, _SOURCES={**dc._SOURCES, "m365": bad}):
            assert dc.poll_connector(cid)["accepted"] == 1


def test_alert_reaches_the_detection_with_its_message_id():
    with vendor("m365") as (srv, cid):
        srv.alerts = [_m365_alert(501, _at(5))]
        dets = dc.poll_connector(cid)["detections"]
        ev = next(d["evidence"] for d in dets if d["rule_id"] == "DLP-EMAIL-001")
        assert ev["message_id"] == "m501@corp.id" and ev["recipient"] == "x@luar.id", ev
        assert mq.clean_message_id(ev["message_id"]) == "<m501@corp.id>"


# ── M19 ───────────────────────────────────────────────────────────────────
def _hook(cid, body, secret="rahasia", stamp=None, sig=None):
    signed = (b"%s." % str(stamp).encode() if stamp is not None else b"") + body
    headers = {"X-Cakra-Signature": sig if sig is not None else "sha256=" + hmac.new(
        secret.encode(), signed, hashlib.sha256).hexdigest()}
    if stamp is not None:
        headers["X-Cakra-Timestamp"] = str(stamp)
    return client.post("/api/dlp/connectors/%d/webhook" % cid, content=body, headers=headers)


def _body(n, **extra):
    return json.dumps({"events": [{"user": "u%d" % n, "url": "https://pastebin.com/%d" % n,
                                   "policy": "SRC", "action": "block", **extra}]}).encode()


def _casb(**extra):
    return dc.add_connector("casb", "casb_webhook",
                            {"secret": "rahasia", "channel": "web", **extra})["id"]


def test_webhook_signature_and_replay():
    cid, now = _casb(), int(time.time())
    assert _hook(cid, _body(1)).json()["accepted"] == 1  # sender without timestamp
    again = _hook(cid, _body(1))
    assert again.status_code == 200 and again.json()["replay"] and not again.json()["accepted"]
    assert _hook(cid, _body(2), stamp=now).json()["accepted"] == 1
    assert _hook(cid, _body(2), stamp=now).json()["replay"]
    good = hmac.new(b"rahasia", b"%d." % now + _body(3), hashlib.sha256).hexdigest()
    refused = [
        _hook(cid, _body(3), secret="salah"), _hook(cid, _body(3), sig=""),
        _hook(cid, _body(3), sig="sha256=" + good),                 # timestamp removed
        _hook(cid, _body(3), stamp=now + 1, sig="sha256=" + good),  # timestamp changed
        _hook(cid, _body(3), stamp=now - 400), _hook(cid, _body(3), stamp=now + 400),
        _hook(cid, _body(3), stamp="abc"), _hook(99999, _body(3)), _hook(99999, _body(3), secret=""),
    ]
    other = dc.add_connector("m", "m365", {"tenant_id": "t", "client_id": "c",
                                           "client_secret": "s"})["id"]
    refused.append(_hook(other, _body(3), secret=""))
    with events.db() as c:
        c.execute("UPDATE dlp_connectors SET enabled=0 WHERE id=?", (cid,))
    refused.append(_hook(cid, _body(3)))
    assert {(r.status_code, r.text) for r in refused} == {(401, refused[0].text)}, [
        (r.status_code, r.text) for r in refused]
    strict = _casb(require_timestamp=True)
    assert _hook(strict, _body(4)).status_code == 401
    assert _hook(strict, _body(4), stamp=now).json()["accepted"] == 1


def test_webhook_failure_can_be_sent_again():
    cid = _casb()

    def dies(*a, **k):
        raise OSError("disk penuh")

    with patched(dlp, ingest=dies):
        p2._raises(OSError, _hook, cid, _body(21))
    assert _hook(cid, _body(21)).json()["accepted"] == 1


def test_webhook_body_limits():
    cid = _casb()
    assert _hook(cid, b"x" * (dc.WEBHOOK_MAX_BODY + 1)).status_code == 413

    def chunks():  # no content-length
        for _ in range(40):
            yield b"x" * 100_000

    r = client.post("/api/dlp/connectors/%d/webhook" % cid, content=chunks())
    assert r.status_code == 413
    for bad in (b"bukan json", b"5", b'{"events": "x"}', b"[" * 100_000):
        assert _hook(cid, bad).status_code == 400, bad[:20]
    many = json.dumps([{"user": "b%d" % n, "policy": "P", "action": "block"}
                       for n in range(dlp.INGEST_BATCH_CAP + 5)]).encode()
    assert _hook(cid, many).json()["accepted"] == dlp.INGEST_BATCH_CAP + 5


def test_webhook_runs_outside_the_event_loop():
    import asyncio
    seen = []

    def spy(*a, **k):
        try:
            asyncio.get_running_loop()
            seen.append("loop")
        except RuntimeError:
            seen.append("thread")
        return {"ok": True}

    with patched(dc, webhook_ingest=spy):
        assert _hook(1, b"{}").status_code == 200
    assert seen == ["thread"]


def main() -> int:
    p2._boot()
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
