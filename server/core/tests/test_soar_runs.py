"""SOAR runs: pure simulation, step dependencies, queue limits, restart,
retention, roles, notification targets, retries and token cache.

Run from the project root:
    python3 -m server.core.tests.test_soar_runs
"""
from __future__ import annotations

import io
import json
import os
import smtplib
import socket
import sqlite3
import ssl
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import threading
import time
import urllib.error

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-soar-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ["CAKRA_LEGACY_MODULES"] = "1"  # CAKRA-43: this test calls legacy module APIs

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import (auth, dlp, dlp_connectors, edr, events,  # noqa: E402
                         mail_quarantine as mq, siem, soar)

client = TestClient(webapp.app)


def _boot() -> None:
    for mod in (events, siem, edr, soar, auth, dlp, dlp_connectors):
        mod.init_db()
    auth.ensure_superadmin()
    soar.ensure_dlp_playbooks()
    soar.ensure_detection_playbooks()
    mq.RETRY_DELAYS = (0, 0)


def _rows(sql: str, *args) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def _raises(exc, fn, *args, **kw):
    try:
        fn(*args, **kw)
    except exc as e:
        return e
    raise AssertionError("%s tidak muncul" % exc.__name__)


class patched:
    """Replace attributes for the duration of a block."""

    def __init__(self, obj, **new):
        self.obj, self.new = obj, new

    def __enter__(self):
        self.old = {k: getattr(self.obj, k) for k in self.new}
        for k, v in self.new.items():
            setattr(self.obj, k, v)

    def __exit__(self, *_):
        for k, v in self.old.items():
            setattr(self.obj, k, v)


_n = 0


def _det(rule: str = "X-1", status: str = "open", **evidence) -> dict:
    with events.db() as c:
        did = int(c.execute(
            "INSERT INTO siem_detections(ts,rule_id,category,severity,entity,title,status,"
            "evidence_json) VALUES(?,?,'x','high','e','t',?,?)",
            (time.time(), rule, status, json.dumps(evidence))).lastrowid)
    return {"id": did, "rule_id": rule, "category": "x", "severity": "high", "entity": "e",
            "title": "t", "evidence": evidence, "tenant": "default"}


def _book(*steps, name: str = "") -> dict:
    global _n
    _n += 1
    return soar.create_playbook(name or "pb-%d" % _n, "", [
        {"kind": s} if isinstance(s, str) else s for s in steps])


def _run(pb: dict, det: dict | None = None) -> dict:
    return soar.run_playbook(pb["id"], det or _det(), async_run=False)["run"]


def _result(run: dict) -> dict:
    return {t["step"]: t["status"] for t in run["detail"]}


def _wait(check, seconds: float = 5) -> None:
    end = time.time() + seconds
    while not check():
        assert time.time() < end, "terlalu lama"
        time.sleep(0.01)


def _http_error(code: int, **headers) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://x", code, "x", headers, io.BytesIO(b""))


# ── P1 ────────────────────────────────────────────────────────────────────
def test_simulation_changes_nothing():
    det = _det(src_ip="203.0.113.9", host="h", message_id="<a@x>", sender="a@contoh.id")
    tables = ("siem_incidents", "siem_incident_notes", "siem_detections", "soar_runs",
              "edr_actions", "dlp_actions", "dlp_labels", "audit")
    before = {t: _rows("SELECT * FROM %s" % t) for t in tables}
    steps = [{"kind": k} for k in ("create_incident", *sorted(soar.STEP_KINDS))]
    started = time.time()
    with patched(soar, _run_step=None):  # must not even be reachable
        out = soar.simulate_playbook(steps + [{"kind": "delay", "seconds": 5}] * 100, det)
    assert time.time() - started < 2, "delay dijalankan"
    assert out["steps_total"] == 40 and not [t for t in out["trail"] if t["status"] == "error"]
    assert before == {t: _rows("SELECT * FROM %s" % t) for t in tables}
    _raises(ValueError, soar.simulate_playbook, [{"kind": "rm_rf"}], {})
    soar.simulate_playbook([{"kind": "enrich"}], {"evidence": "bukan objek"})


# ── P25 ───────────────────────────────────────────────────────────────────
def test_every_shipped_playbook_runs():
    books = soar.list_playbooks()
    assert len([b for b in books if b["created_by"] == "system"]) >= 4
    for pb in books:
        det = _det(src_ip="203.0.113.9", host="h", data_class="PII", sender="a@contoh.id",
                   path="/x", kind="k")
        run = _run(pb, det)
        bad = [t for t in run["detail"] if t["status"] == "error"]
        assert not bad and run["status"] in ("done", "done_with_skips"), (pb["name"], run)
    for key, (_, _, _, steps) in soar._KB.items():
        assert soar._norm_steps(steps), key


def test_ack_detection():
    pb = _book("create_incident", "ack_detection")
    det = _det()
    assert _run(pb, det)["status"] == "done"
    assert _rows("SELECT status FROM siem_detections WHERE id=?", det["id"])[0]["status"] == "ack"
    det = _det(status="false_positive")  # the operator's verdict stays
    assert _run(pb, det)["status"] == "done"
    assert _rows("SELECT status FROM siem_detections WHERE id=?",
                 det["id"])[0]["status"] == "false_positive"


# ── P26 ───────────────────────────────────────────────────────────────────
_CLAIM = {"kind": "notify_email", "to": "soc@contoh.id", "subject": "Email Anda dikarantina"}


def _with_quarantine(outcome, *steps) -> tuple[dict, list]:
    sent = []

    def quarantine(step, ctx, release=False):
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    with patched(soar, _quarantine_email=quarantine,
                 _notify_email=lambda s, c: sent.append(s) or "email terkirim"):
        return _run(_book(*steps)), sent


def test_no_claim_without_quarantine():
    steps = ("create_incident", "quarantine_email", _CLAIM, {"kind": "add_note", "note": "n"})
    for outcome, status in ((ValueError("IMAP mati"), "error"),
                            ("dilewati: email tidak ditemukan", "done_with_skips")):
        run, sent = _with_quarantine(outcome, *steps)
        assert not sent and run["status"] == status, run
        got = _result(run)
        assert got["notify_email"] == "skipped", got
        assert got["create_incident"] == got["add_note"] == "ok", got
        assert "quarantine_email" in run["detail"][2]["detail"], run
        assert run["skipped"] >= 1
    run, sent = _with_quarantine("email dipindahkan", *steps)
    assert len(sent) == 1 and run["status"] == "done", run
    # the claim comes first: not true yet either
    run, sent = _with_quarantine("email dipindahkan", _CLAIM, "quarantine_email")
    assert not sent


def test_independent_notice_is_still_sent():
    plain = {"kind": "notify_email", "to": "soc@contoh.id", "subject": "Deteksi DLP"}
    forced = {**_CLAIM, "subject": "Karantina gagal", "requires": ""}
    for step in (plain, forced):
        _, sent = _with_quarantine(ValueError("x"), "quarantine_email", step)
        assert len(sent) == 1, step
    _, sent = _with_quarantine(ValueError("x"), "quarantine_email",
                               {**plain, "requires": "quarantine_email"})
    assert not sent


def test_steps_without_their_incident():
    pb = _book("create_incident", {"kind": "add_note", "note": "n"}, "ack_detection",
               "close_incident", "enrich")
    det = _det()

    def broken(*a, **k):
        raise RuntimeError("db")

    with patched(siem, create_incident=broken):
        run = _run(pb, det)
    assert [t["status"] for t in run["detail"]] == ["error", "skipped", "skipped", "skipped", "ok"]
    assert run["status"] == "partial"
    assert _rows("SELECT status FROM siem_detections WHERE id=?", det["id"])[0]["status"] == "open"


def test_failed_containment_keeps_the_incident_open():
    run, _ = _with_quarantine(ValueError("x"), "create_incident", "quarantine_email",
                              "close_incident")
    assert _result(run)["close_incident"] == "skipped"


def test_requires_is_validated():
    for need in ("quarantine_email", "ngawur"):
        _raises(ValueError, _book, {"kind": "notify_email", "requires": need})


# ── P12 ───────────────────────────────────────────────────────────────────
def test_crash_gets_a_final_status():
    pb = _book("create_incident")
    calls = []
    real = soar._set_run

    def flaky(run_id, **fields):
        calls.append(fields)
        if len(calls) <= 2:  # 'running' fails, and the first try to report it too
            raise sqlite3.OperationalError("database is locked")
        real(run_id, **fields)

    with patched(soar, _set_run=flaky), patched(soar.time, sleep=lambda s: None):
        soar._log.disabled = True
        run = soar.run_playbook(pb["id"], _det(), async_run=False)["run"]
        soar._log.disabled = False
    assert run["status"] == "error" and "locked" in run["error"], run
    assert not soar._ACTIVE


def test_restart_closes_old_runs():
    pb = _book("create_incident")
    det = _det()
    with events.db() as c:
        for did, status in ((det["id"], "queued"), (999991, "running"), (999992, "done"),
                            (999993, "running")):
            c.execute("INSERT INTO soar_runs(ts,playbook_id,detection_id,status,detail_json) "
                      "VALUES(1,?,?,?,'')", (pb["id"], did, status))
    live = _rows("SELECT id FROM soar_runs WHERE detection_id=999993")[0]["id"]
    soar._ACTIVE.add(live)
    incidents = len(siem.list_incidents(1000))
    try:
        soar.init_db()
        soar.init_db()
    finally:
        soar._ACTIVE.discard(live)
    got = {r["detection_id"]: r for r in _rows(
        "SELECT * FROM soar_runs WHERE playbook_id=?", pb["id"])}
    assert got[det["id"]]["status"] == "dropped" and got[det["id"]]["finished"]
    assert got[999991]["status"] == "interrupted" and "restart" in got[999991]["error"]
    assert got[999992]["status"] == "done" and got[999993]["status"] == "running"
    time.sleep(0.1)
    assert len(siem.list_incidents(1000)) == incidents, "run lama dijalankan ulang"
    # never started, so the operator may still start it; an interrupted one not
    assert soar.run_playbook(pb["id"], det, async_run=True).get("queued") is False
    assert _run(pb, det)["status"] == "done"
    assert "run" not in soar.run_playbook(pb["id"], {"id": 999991}, async_run=False)
    with events.db() as c:
        c.execute("DELETE FROM soar_runs WHERE detection_id>999990")


def test_hook_failure_is_logged():
    pb = _book("create_incident")
    soar.create_trigger(pb["id"], rule_id="HOOK-1")
    other = _book("enrich")
    soar.create_trigger(other["id"], rule_id="HOOK-1")
    real = soar._start_run

    def broken(book, *a, **k):
        if book["id"] == pb["id"]:
            raise sqlite3.OperationalError("disk I/O error")
        return real(book, *a, **k)

    soar._log.disabled = True
    with patched(soar, _start_run=broken):
        out = soar.on_detection(_det("HOOK-1"))
    soar._log.disabled = False
    assert out == {"queued": 1}, out
    assert _rows("SELECT 1 FROM audit WHERE action='SOAR_HOOK_ERROR'")


# ── P14 ───────────────────────────────────────────────────────────────────
def test_queue_is_bounded_and_mail_is_separate():
    slow, fast = _book("quarantine_email"), _book("create_incident")
    soar.create_trigger(slow["id"], rule_id="SLOW-1")
    soar.create_trigger(fast["id"], rule_id="FAST-1")
    gate = threading.Event()

    def block(step, ctx, release=False):
        gate.wait(10)
        return "ok"

    size = soar._IO_WORKERS + 3
    with patched(soar, _quarantine_email=block, _QUEUE_MAX=3):
        for _ in range(size):
            assert soar.on_detection(_det("SLOW-1")) == {"queued": 1}
        assert soar.on_detection(_det("SLOW-1")) == {"queued": 0}
        stats = soar.stats()
        assert stats["io_pending"] == size and stats["dropped"] >= 1, stats
        # all mail workers are busy; other playbooks go on
        assert soar.on_detection(_det("FAST-1")) == {"queued": 1}
        _wait(lambda: _rows("SELECT 1 FROM soar_runs WHERE playbook_id=? AND status='done'",
                            fast["id"]))
        gate.set()
        _wait(lambda: soar.stats()["io_pending"] == 0)
    got = [r["status"] for r in _rows(
        "SELECT status FROM soar_runs WHERE playbook_id=? ORDER BY id", slow["id"])]
    assert got == ["done"] * size + ["dropped"], got


def test_run_has_a_time_limit():
    pb = _book("enrich", "create_incident")
    with patched(soar, _RUN_TIMEOUT=-1):
        run = _run(pb)
    assert run["status"] == "partial" and "batas waktu" in run["detail"][0]["detail"], run


# ── P16 ───────────────────────────────────────────────────────────────────
def test_triggers_are_cached_and_refreshed():
    pb = _book("enrich")
    trig = soar.create_trigger(pb["id"], rule_id="CACHE-1")["id"]
    det = {"rule_id": "CACHE-1", "severity": "high"}
    hits = lambda: [b["id"] for b, _ in soar.matching_playbooks(det)]  # noqa: E731
    assert hits() == [pb["id"]]
    with patched(events, db=None):  # no database needed any more
        assert hits() == [pb["id"]]
    soar.update_playbook(pb["id"], enabled=False)
    assert hits() == []
    soar.update_playbook(pb["id"], enabled=True, steps=[{"kind": "delay"}])
    assert soar.matching_playbooks(det)[0][0]["steps"] == [{"kind": "delay"}]
    soar.delete_trigger(trig)
    assert hits() == []
    soar.create_trigger(pb["id"], rule_id="CACHE-1")
    assert hits() == [pb["id"]]
    soar.delete_playbook(pb["id"])
    assert hits() == []


# ── P17 ───────────────────────────────────────────────────────────────────
def test_indexes_are_used():
    for sql in ("SELECT status, COUNT(*) FROM soar_runs WHERE ts>=1 GROUP BY status",
                "SELECT * FROM soar_runs WHERE detection_id IN (1,2) ORDER BY id DESC",
                "SELECT * FROM soar_runs WHERE tenant_id='a' ORDER BY id DESC LIMIT 5",
                "SELECT COUNT(*) FROM soar_runs WHERE status='done'",
                "SELECT COUNT(*) FROM dlp_actions WHERE status='ok' AND ts>=1",
                "SELECT * FROM dlp_actions WHERE tenant_id='a' ORDER BY id DESC LIMIT 5"):
        plan = " ".join(r["detail"] for r in _rows("EXPLAIN QUERY PLAN " + sql))
        assert "USING" in plan and "INDEX idx_" in plan, (sql, plan)


def test_retention_is_off_by_default():
    env = "GARUDA_SOAR_RETENTION_DAYS"
    with events.db() as c:
        for i in range(1200):
            c.execute("INSERT INTO soar_runs(ts,playbook_id,detection_id,status) "
                      "VALUES(1,0,0,'done')")
        c.execute("INSERT INTO soar_runs(ts,playbook_id,detection_id,status) VALUES(1,0,0,'running')")
    dlp.record_action("x", "e", "", "ok", "")
    with events.db() as c:
        c.execute("UPDATE dlp_actions SET ts=1")
    total = _rows("SELECT COUNT(*) AS n FROM soar_runs")[0]["n"]
    old = _rows("SELECT COUNT(*) AS n FROM soar_runs WHERE ts=1 AND status<>'running'")[0]["n"]
    assert old >= 1200
    for value in ("", "0", "-1", "abc"):
        os.environ[env] = value
        assert soar.purge_history() == {}, value
    os.environ[env] = "30"
    try:
        assert soar.purge_history() == {"soar_runs": old}
    finally:
        del os.environ[env]
    assert _rows("SELECT COUNT(*) AS n FROM soar_runs")[0]["n"] == total - old
    assert _rows("SELECT 1 FROM soar_runs WHERE ts=1 AND status='running'")
    assert _rows("SELECT 1 FROM dlp_actions WHERE ts=1"), "log aksi DLP punya setelan sendiri"


# ── P22 ───────────────────────────────────────────────────────────────────
def _login(role: str) -> dict:
    name = "soar-" + role
    if not auth.get_user_by_username(name):
        auth.create_user(name, "Rahasia#2026x", role=role)
    out = auth.create_session(auth.get_user_by_username(name))
    return {"Authorization": "Bearer " + out["token"]}


def test_roles():
    pb = _book("enrich")
    writes = (("POST", "/api/soar/playbooks", {"name": "r", "steps": [{"kind": "enrich"}]}),
              ("PATCH", "/api/soar/playbooks/%d" % pb["id"], {"enabled": False}),
              ("DELETE", "/api/soar/playbooks/%d" % pb["id"], None),
              ("POST", "/api/soar/triggers", {"playbook_id": pb["id"], "rule_id": "A"}),
              ("DELETE", "/api/soar/triggers/1", None),
              ("POST", "/api/soar/runs", {"playbook_id": pb["id"]}),
              ("POST", "/api/soar/hubs", {"kind": "syslog", "config": {"host": "h"}}),
              ("DELETE", "/api/soar/hubs/1", None),
              ("POST", "/api/soar/hubs/1/test", None),
              ("POST", "/api/soar/generate", {"prompt": "x", "create": True}))
    before = _rows("SELECT * FROM soar_playbooks"), _rows("SELECT * FROM soar_triggers")
    for role in ("auditor", "investigator", "user"):
        head = _login(role)
        for method, url, body in writes:
            r = client.request(method, url, json=body, headers=head)
            assert r.status_code == 403, (role, method, url, r.status_code)
        reads = 403 if role == "user" else 200  # T16: `user` only has its own pages
        assert client.get("/api/soar/state", headers=head).status_code == reads
        assert client.post("/api/soar/simulate", json={"steps": [{"kind": "enrich"}]},
                           headers=head).status_code == reads
    assert before == (_rows("SELECT * FROM soar_playbooks"), _rows("SELECT * FROM soar_triggers"))
    assert client.request("POST", "/api/soar/runs", json={"playbook_id": 1}).status_code == 401
    head = _login("operator")
    assert client.patch("/api/soar/playbooks/%d" % pb["id"], json={"enabled": False},
                        headers=head).status_code == 200
    assert client.post("/api/soar/simulate", json={"steps": [{"kind": "x"}]},
                       headers=head).status_code == 400


def test_role_list_matches_dlp_playbooks():
    for route in webapp.app.routes:
        if getattr(route, "path", "") == "/api/soar/playbooks" and "POST" in route.methods:
            dep = route.dependant.dependencies[0].call
            assert set(dep.cakra_access["roles"]) == set(webapp.PLAYBOOK_ROLES)
            return
    raise AssertionError("route hilang")


# ── M11 ───────────────────────────────────────────────────────────────────
def _targets(to: str = "", **ctx):
    try:
        return soar._notify_targets({"to": to} if to else {}, ctx)
    except mq.Skip as skip:
        return str(skip)


def test_event_addresses_must_be_internal():
    dlp.set_setting("internal_domains", "")
    assert "internal_domains" in _targets("{sender}", sender="budi@contoh.id")
    assert _targets("soc@luar.com") == ["soc@luar.com"]  # chosen by the operator
    dlp.set_setting("internal_domains", "contoh.id")
    try:
        assert _targets("{sender}", sender="Budi <budi@Contoh.ID>") == ["budi@Contoh.ID"]
        assert _targets(recipient="evil@luar.com, budi@contoh.id, ani@contoh.id") == [
            "budi@contoh.id"]
        for bad in ("evil@luar.com", "evil@contoh.id.luar.com", "evil@xcontoh.id",
                    "a@contoh.id@luar.com", "evil%luar.com@contoh.id"):
            assert isinstance(_targets("{sender}", sender=bad), str), bad
            assert isinstance(_targets("soc{x}@luar.com, {sender}", sender=bad), str), bad
            assert isinstance(_targets(user=bad), str), bad
    finally:
        dlp.set_setting("internal_domains", "")


class FakeSmtp:
    opened = 0
    sent: list = []
    fail_open: list = []
    fail_send = fail_quit = None

    def __init__(self, *a, **k):
        FakeSmtp.opened += 1
        if FakeSmtp.fail_open:
            raise FakeSmtp.fail_open.pop(0)

    def starttls(self, context=None): pass
    def login(self, *a): pass
    def close(self): pass

    def send_message(self, msg):
        FakeSmtp.sent.append(msg)
        if FakeSmtp.fail_send:
            raise FakeSmtp.fail_send

    def quit(self):
        if FakeSmtp.fail_quit:
            raise FakeSmtp.fail_quit


class smtp_hub:
    def __enter__(self):
        self.hid = soar.create_hub("mail", "smtp", {"host": "mx", "user": "u"})["id"]
        FakeSmtp.opened, FakeSmtp.sent, FakeSmtp.fail_open = 0, [], []
        FakeSmtp.fail_send = FakeSmtp.fail_quit = None
        self.real, smtplib.SMTP = smtplib.SMTP, FakeSmtp
        return self

    def __exit__(self, *_):
        smtplib.SMTP = self.real
        soar.delete_hub(self.hid)


_MAIL = {"kind": "notify_email", "to": "soc@contoh.id", "subject": "a {x}"}


def test_skipped_notice_is_logged():
    with smtp_hub():
        out = soar._notify_email({"to": "{sender}"}, {"sender": "a@luar.com", "entity": "e"})
        assert out.startswith("dilewati") and not FakeSmtp.opened
        row = _rows("SELECT * FROM dlp_actions ORDER BY id DESC LIMIT 1")[0]
        assert (row["kind"], row["status"]) == ("notify_email", "skipped"), row


# ── M13 ───────────────────────────────────────────────────────────────────
def test_mail_login_is_retried_but_sending_is_not():
    with smtp_hub():
        FakeSmtp.fail_open = [TimeoutError(), smtplib.SMTPServerDisconnected("x")]
        assert "terkirim" in soar._notify_email(_MAIL, {"x": "baris\r\nBcc: evil@luar.com"})
        assert FakeSmtp.opened == 3 and len(FakeSmtp.sent) == 1
        assert FakeSmtp.sent[0]["Bcc"] is None
        for exc in (smtplib.SMTPAuthenticationError(535, b"x"), ssl.SSLError("x")):
            FakeSmtp.opened, FakeSmtp.fail_open = 0, [exc] * 3
            _raises(type(exc), soar._notify_email, _MAIL, {})
            assert FakeSmtp.opened == 1, exc  # a repeated bad login locks the account
        FakeSmtp.fail_open, FakeSmtp.sent = [], []
        FakeSmtp.fail_send = TimeoutError()
        _raises(TimeoutError, soar._notify_email, _MAIL, {})
        assert len(FakeSmtp.sent) == 1, "email dikirim dua kali"
        FakeSmtp.fail_send, FakeSmtp.fail_quit = None, TimeoutError()
        assert "terkirim" in soar._notify_email(_MAIL, {})


def test_notifications_are_limited_per_hub():
    with smtp_hub(), patched(soar, _NOTIFY_PER_MIN=2):
        got = [soar._notify_email(_MAIL, {}).startswith("dilewati") for _ in range(4)]
        assert got == [False, False, True, True] and FakeSmtp.opened == 2


_CFG = {"tenant_id": "t", "client_id": "c", "client_secret": "s", "user": "a@b",
        "quarantine_folder": "q"}


class provider:
    """Scripted Graph: `fail` holds the next errors for a kind of call."""

    def __enter__(self):
        self.calls, self.tokens, self.fail, self.valid = [], 0, {}, None
        self.ctx = patched(soar, _form_post=self.form, _json_call=self.call)
        self.ctx.__enter__()
        soar._TOKENS.clear()
        return self

    def __exit__(self, *a):
        self.ctx.__exit__(*a)
        soar._TOKENS.clear()

    def form(self, url, form):
        if self.fail.get("token"):
            raise self.fail["token"].pop(0)
        self.tokens += 1
        return {"access_token": "tok-%d" % self.tokens, "expires_in": 3600}

    def call(self, url, token, method="GET", body=None):
        self.calls.append(method)
        if self.valid and token != self.valid:
            raise _http_error(401)
        if self.fail.get(method):
            raise self.fail[method].pop(0)
        return {"value": [{"id": "g", "internetMessageId": "<b@x>"}]} if method == "GET" else {}

    def move(self):
        return soar._graph_quarantine({"message_id": "<b@x>"}, _CFG, False)


def test_token_is_cached():
    with provider() as p:
        threads = [threading.Thread(target=p.move) for _ in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert p.tokens == 1 and p.calls.count("POST") == 6
        key = soar._token_key(_CFG)
        soar._TOKENS[key] = (soar._TOKENS[key][0], time.time() - 1)
        p.move()
        assert p.tokens == 2
        soar._graph_token({**_CFG, "client_secret": "baru"})
        assert p.tokens == 3


def test_refused_token_is_replaced_once():
    with provider() as p:
        p.move()
        p.valid = "tok-2"  # revoked at the provider
        p.calls.clear()
        assert p.move().startswith("Graph")
        assert p.tokens == 2 and p.calls == ["GET", "GET", "POST"]
        p.valid = "tak pernah"
        assert _raises(urllib.error.HTTPError, p.move).code == 401
        assert p.tokens == 3


def test_deleted_hub_forgets_its_token():
    with provider():
        hid = soar.create_hub("g", "graph", _CFG)["id"]
        soar._graph_token(soar._hub(hid)["config"])
        assert soar._TOKENS
        soar.delete_hub(hid)
        assert not soar._TOKENS


def test_move_is_never_repeated_when_unsure():
    with provider() as p:
        p.fail = {"token": [TimeoutError()], "GET": [_http_error(503), ConnectionResetError()]}
        assert p.move().startswith("Graph")
        assert p.calls == ["GET", "GET", "GET", "POST"]
        for exc in (TimeoutError(), _http_error(500), _http_error(503), ConnectionResetError(),
                    urllib.error.URLError(TimeoutError())):
            p.calls.clear()
            p.fail = {"POST": [exc]}
            _raises(Exception, p.move)
            assert p.calls.count("POST") == 1, exc
        for exc in (_http_error(429), urllib.error.URLError(ConnectionRefusedError()),
                    urllib.error.URLError(socket.gaierror())):
            p.calls.clear()
            p.fail = {"POST": [exc]}
            assert p.move().startswith("Graph")
            assert p.calls.count("POST") == 2, exc


def test_retry_after_is_respected():
    waits = []
    errors = [_http_error(429, **{"Retry-After": "7"}), _http_error(429, **{"Retry-After": "900"})]

    def fn():
        if errors:
            raise errors.pop(0)
        return "ok"

    with patched(mq.time, sleep=waits.append):
        assert mq.retry(fn, soar._transient) == "ok"
    assert waits == [7, 10], waits


def test_imap_retries_until_the_move_starts():
    import imaplib
    log = []

    class Cli:
        pass

    fail = {}

    def stage(name, result):
        def fn(*a, **k):
            log.append(name)
            if fail.get(name):
                raise fail[name].pop(0)
            return result
        return fn

    Cli.create = Cli.logout = lambda *a: None
    with patched(mq, open_imap=stage("open", Cli()), select=stage("select", None),
                 find=stage("find", [b"1"]), _move=stage("move", "")):
        go = lambda: mq.move_email({"host": "h"}, "INBOX", "Q", "<a@x>", "")  # noqa: E731
        fail.update(open=[TimeoutError()], find=[imaplib.IMAP4.abort("bye")])
        assert go() == (1, "") and log.count("open") == 3 and log.count("move") == 1
        log.clear()
        fail.update(move=[imaplib.IMAP4.abort("putus")])
        _raises(imaplib.IMAP4.abort, go)
        assert log.count("move") == 1
        for exc in (imaplib.IMAP4.error("login ditolak"), ssl.SSLError("x")):
            log.clear()
            fail.update(open=[exc])
            _raises(type(exc), go)
            assert log == ["open"], exc


def test_connector_replaces_refused_token():
    used = []

    def http(url, method="GET", headers=None, body=None, timeout=25):
        if method == "POST":
            return {"access_token": "t%d" % (len(used) + 1)}
        used.append(headers["Authorization"])
        if len(used) == 1:
            raise dlp_connectors.ConnectorError("HTTP 401: x", 401)
        return {"value": []}

    with patched(dlp_connectors, _http_json=http):
        assert dlp_connectors._window(77, _CFG, "m365", 0, 60) == ([], True)
    assert used == ["Bearer t1", "Bearer t2"], used
    dlp_connectors._TOKEN_CACHE.clear()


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
