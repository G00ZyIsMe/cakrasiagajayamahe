"""CAKRA-24: mail headers, chat hubs, connector polling, playbook signatures, SOAR status.

Run from the project root:
    python3 -m server.core.tests.test_low_soar
"""
from __future__ import annotations

import json
import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import threading
import time
from contextlib import contextmanager

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-low-soar-")
os.environ.setdefault("GARUDA_ADMIN_PASSWORD", "TestAdmin#2026")

from server.core import (dlp, dlp_connectors as dc, dlp_playbooks as pbs, edr, events,  # noqa: E402
                         hyper, metrics, secure_audit, siem, soar)

for _mod in (events, secure_audit, siem, edr, dlp, soar, dc, pbs):
    _mod.init_db()
soar.ensure_dlp_playbooks()
soar.ensure_detection_playbooks()


def _q(sql: str, *args) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def _x(sql: str, *args) -> None:
    with events.db() as c:
        c.execute(sql, args)


@contextmanager
def patched(obj, **values):
    old = {k: getattr(obj, k) for k in values}
    for k, v in values.items():
        setattr(obj, k, v)
    try:
        yield
    finally:
        for k, v in old.items():
            setattr(obj, k, v)


def _raises(fn, *args, **kw) -> str:
    try:
        fn(*args, **kw)
    except ValueError as exc:
        return str(exc)
    raise AssertionError("harus ditolak")


class _Answer:
    status = 200

    def __init__(self, data: bytes = b"{}"):
        self.data = data

    def read(self, n: int = -1) -> bytes:
        return self.data if n < 0 else self.data[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


# ── M12, M16, M23, M24 ───────────────────────────────────────────────────────
def test_m12_line_breaks_in_headers():
    class Smtp:
        def send_message(self, msg):
            sent.append(msg)

        def quit(self):
            pass
    sent: list = []
    soar.create_hub("mx", "smtp", {"host": "mx", "user": "u", "from": "soc@x.id\r\nBcc: a@b.id"})
    with patched(soar, _smtp_open=lambda cfg: Smtp()):
        out = soar._notify_email({"to": "a@corp.id", "subject": "Awas {title}"},
                                 {"title": "satu\r\nBcc: x@y.id dua", "tenant": "default"})
    assert out.startswith("email terkirim"), out
    assert sent[0]["Subject"] == "Awas satu Bcc: x@y.id dua" and sent[0]["Bcc"] is None


def test_m16_body_per_hub():
    got: list = []
    ctx = {"title": "Brute <force>", "severity": "high", "entity": "1.2.3.4", "rule_id": "R"}
    with patched(soar.netguard, urlopen=lambda req, timeout=0: got.append(json.loads(req.data)) or _Answer(),
                 check_target=lambda *a, **k: None):
        assert "chat_id" in _raises(soar.create_hub, "t", "telegram", {"url": "https://t.example/x"})
        for kind, extra in (("slack", {}), ("telegram", {"chat_id": "-100"}), ("webhook", {})):
            hid = soar.create_hub(kind, kind, {"url": "https://t.example/x", **extra})["id"]
            soar._notify_webhook({"hub_id": hid}, ctx, {})
    slack, telegram, plain = got
    assert list(slack) == ["text"] and "&lt;force&gt;" in slack["text"] and "1.2.3.4" in slack["text"]
    assert set(telegram) == {"chat_id", "text"} and "<force>" in telegram["text"]
    assert plain["source"] == "garuda-soar" and plain["rule_id"] == "R"


def test_m23_provider_only_for_mail():
    calls = []

    def provider(*a):
        calls.append(a)
        raise OSError("graph mati")
    with patched(soar, _provider_label=provider):
        web = soar._run_step("apply_label", {"label": "PII"}, {}, {"entity": "budi", "subject": "x"})
        assert not calls and web == "label PII -> budi"
        mail = soar._run_step("apply_label", {"label": "PII"}, {},
                              {"entity": "budi", "message_id": "<a@b>"})
    assert len(calls) == 1 and "penyedia gagal" in mail and mail.startswith("label PII")
    rows = _q("SELECT status FROM dlp_actions WHERE kind='provider_label'")
    assert [r["status"] for r in rows] == ["error"], rows


def test_m24_default_hub():
    _x("DELETE FROM soar_hub")
    a = soar.create_hub("a", "smtp", {"host": "a", "user": "u"})["id"]
    assert soar.hub_warnings() == []
    b = soar.create_hub("b", "smtp", {"host": "b", "user": "u"})["id"]
    assert len(soar.hub_warnings()) == 1 and soar._hub_for({}, "smtp")["id"] == b
    soar.set_default_hub(a)
    assert soar.hub_warnings() == [] and soar._hub_for({}, "smtp")["id"] == a
    assert soar._hub_for({"hub": "b"}, "smtp")["id"] == b
    soar.set_default_hub(b)
    assert [h["id"] for h in soar.list_hubs() if h["is_default"]] == [b]
    _raises(soar.set_default_hub, 99999)
    _x("UPDATE soar_hub SET enabled=0 WHERE id=?", a)
    _raises(soar.set_default_hub, a)


# ── M20 ──────────────────────────────────────────────────────────────────────
_M365 = {"tenant_id": "t", "client_id": "c", "client_secret": "s"}


def _wait(ready) -> None:
    end = time.time() + 5
    while not ready() and time.time() < end:
        time.sleep(0.01)
    assert ready()


def test_m20_slow_connector_does_not_block():
    ids = [dc.add_connector("c%d" % i, "m365", _M365)["id"] for i in range(6)]
    gate, running = threading.Event(), []

    def slow(conn, cfg):
        running.append(conn["id"])
        gate.wait(5)
        return {}
    with patched(dc, _fetch_and_store=slow):
        begin = time.time()
        assert len(dc.scheduler_tick()["started"]) == dc.MAX_POLLS
        assert dc.scheduler_tick()["started"] == []  # full, and none twice
        assert time.time() - begin < 2
        gate.set()
        _wait(lambda: not dc._POLLING)
        assert len(dc.scheduler_tick()["started"]) == 2
        _wait(lambda: not dc._POLLING)
    assert sorted(running) == sorted(ids)
    _x("DELETE FROM dlp_connectors")


def test_m20_pause_doubles():
    cid = dc.add_connector("rusak", "m365", {**_M365, "interval": 300})["id"]

    def broken(conn, cfg):
        raise dc.ConnectorError("mati")

    def due_after(seconds: float) -> bool:
        _x("UPDATE dlp_connectors SET last_run=? WHERE id=?", time.time() - seconds, cid)
        return bool(dc._due())
    with patched(dc, _fetch_and_store=broken):
        dc.poll_all(force=True)
        assert not due_after(400) and due_after(700)
        for _ in range(9):
            dc.poll_all(force=True)
        assert not due_after(3500) and due_after(3700)
    with patched(dc, _fetch_and_store=lambda *a: {}):
        dc.poll_all(force=True)
    assert due_after(400)
    _x("DELETE FROM dlp_connectors")


def test_google_service_account_is_refused():
    text = _raises(dc.add_connector, "g", "google", {"client_email": "x", "private_key": "y"})
    assert "service account" in text


# ── P10 ──────────────────────────────────────────────────────────────────────
def _active(tenant: str) -> int:
    pid = pbs.create_playbook({"name": "Rahasia " + tenant, "label": "R", "mode": "block", "rules": [
        {"rule_type": "keyword", "name": "k", "config": {"keywords": ["rahasia"]}}]}, "t", tenant)["id"]
    pbs.activate(pid, None, "t", tenant=tenant)
    return pid


def test_p10_changed_rows_are_not_sent():
    pid = _active("ta")
    assert len(pbs.active_playbooks("ta")) == 1
    ver = _q("SELECT * FROM playbook_versions WHERE playbook_id=?", pid)[0]
    for sql, undo in (
            ("UPDATE playbook_versions SET mode='warn' WHERE id=%d", "UPDATE playbook_versions SET mode='block' WHERE id=%d"),
            ("UPDATE playbook_rules SET enabled=0 WHERE version_id=%d", "UPDATE playbook_rules SET enabled=1 WHERE version_id=%d"),
            ("UPDATE playbook_versions SET signature='' WHERE id=%d", "")):
        _x(sql % ver["id"])
        pbs.init_db()  # the upgrade may not repair it either
        assert pbs.active_playbooks("ta") == [], sql
        if undo:
            _x(undo % ver["id"])
            assert len(pbs.active_playbooks("ta")) == 1
    assert _q("SELECT COUNT(*) AS n FROM audit_log WHERE action='PLAYBOOK_SIGNATURE_INVALID'")[0]["n"] == 1
    pbs.activate(pid, None, "t", tenant="ta")
    assert len(pbs.active_playbooks("ta")) == 1


def test_p10_old_signature_is_upgraded():
    pid = _active("tb")
    ver = _q("SELECT * FROM playbook_versions WHERE playbook_id=?", pid)[0]
    rules = [{k: r[k] for k in pbs._RULE_FIELDS} for r in pbs._rules_rows(ver["id"])]
    old = pbs.sign_bytes(pbs._canon({"playbook_id": pid, "version": ver["version"], "rules": rules}))
    _x("UPDATE playbook_versions SET signature=? WHERE id=?", old, ver["id"])
    assert pbs.active_playbooks("tb") == []
    pbs.init_db()
    assert len(pbs.active_playbooks("tb")) == 1


def test_p10_key_file_is_encrypted():
    before = pbs.key_fingerprint()
    os.environ["PLAYBOOK_KEY_PASSPHRASE"] = "kalimat rahasia"
    try:
        pbs._private_key = None
        assert pbs.key_fingerprint() == before
        assert b"ENCRYPTED" in pbs.KEY_PATH.read_bytes()[:64]
        assert pbs.KEY_PATH.stat().st_mode & 0o777 == 0o600
        pbs._private_key = None
        assert pbs.key_fingerprint() == before
        os.environ.pop("PLAYBOOK_KEY_PASSPHRASE")
        pbs._private_key = None
        assert "PASSPHRASE" in _raises(pbs.key_fingerprint)
        os.environ["PLAYBOOK_KEY_PASSPHRASE"] = "kalimat rahasia"
        assert pbs.key_fingerprint() == before
    finally:
        os.environ.pop("PLAYBOOK_KEY_PASSPHRASE", None)


# ── P18 to P21, P24 ──────────────────────────────────────────────────────────
def _restart() -> None:
    soar.init_db()
    soar.ensure_dlp_playbooks()
    soar.ensure_detection_playbooks()


def _names() -> set:
    return {p["name"] for p in soar.list_playbooks()}


def test_p18_deleted_playbooks_stay_away():
    all_names = _names()
    assert {"Brute Force Response", "DLP Email Containment"} <= all_names
    gone = [p for p in soar.list_playbooks() if p["name"] in ("Rootkit Triage", "DSPM Secret Triage")]
    for p in gone:
        soar.delete_playbook(p["id"])
    trig = soar.list_triggers()[0]
    soar.delete_trigger(trig["id"])
    _restart()
    assert _names() == all_names - {p["name"] for p in gone}
    assert trig["id"] not in [t["id"] for t in soar.list_triggers()]
    assert not soar.list_triggers(trig["playbook_id"])
    # a database of an older version: no marker, one built-in already deleted
    _x("DELETE FROM soar_seeded")
    _restart()
    assert "Rootkit Triage" not in _names()
    for p in soar.list_playbooks():
        soar.delete_playbook(p["id"])
    _restart()
    assert _names() == set()


def test_p19_status():
    def run(steps: list, det: dict | None = None) -> dict:
        pb = soar.create_playbook("p19-%f" % time.time(), "", steps)
        return soar.run_playbook(pb["id"], det or {}, async_run=False)["run"]
    note = {"kind": "create_incident", "title": "x"}
    assert run([note])["status"] == "done"
    assert run([note, {"kind": "block_ip"}])["status"] == "done_with_skips"
    assert run([note, {"kind": "syslog", "host": ""}])["status"] == "partial"
    assert run([{"kind": "syslog", "host": ""}])["status"] == "error"
    auto = metrics.summary()["automation"]
    assert (auto["success"], auto["with_skips"], auto["failed"]) == (2, 1, 2), auto
    assert hyper.assess()["run_success"] == 2
    _x("INSERT INTO soar_runs(ts,status,error,detail_json) VALUES(1,'partial','','[]'),(2,'partial','x','[]')")
    soar.init_db()
    assert [r["status"] for r in _q("SELECT status FROM soar_runs WHERE ts<3 ORDER BY ts")] == [
        "done_with_skips", "partial"]


def test_p20_missing_trigger_is_reported():
    gen = soar.generate_playbook("sesuatu yang lain")
    assert gen["name"] == "Generic Triage" and gen["triggers"] == [] and gen["warnings"]
    made = soar.create_from_generated(gen)
    assert len(made["warnings"]) == 1 and "trigger" in made["warnings"][0].lower()
    assert soar.create_from_generated(soar.generate_playbook("brute force"))["warnings"] == []


def test_p21_llm_answers():
    answers: list = []
    os.environ["GARUDA_LLM_URL"] = "http://llm.example/x"
    good = json.dumps({"name": "Dari LLM", "steps": [{"kind": "notify_webhook", "url": "https://x"}],
                       "triggers": ["aneh", {"rule_id": "NET-SCAN-001"}]}).encode()

    def opened(req, timeout=0):
        calls.append(1)
        return _Answer(answers[-1])
    calls: list = []
    try:
        with patched(soar.urllib.request, urlopen=opened):
            answers.append(good)
            gen = soar.generate_playbook("bebas")
            assert gen["source"] == "llm" and gen["enabled"] is False
            pb = soar.create_from_generated(gen)
            assert pb["enabled"] is False and pb["warnings"], pb
            assert soar.list_triggers(pb["id"])[0]["rule_id"] == "NET-SCAN-001"
            answers.append(b"x" * (soar._LLM_MAX + 5))
            gen = soar.generate_playbook("brute force")
            assert gen["source"] == "heuristic-fallback" and gen["enabled"]
            n = len(calls)
            assert soar.generate_playbook("brute force")["source"] == "heuristic" and len(calls) == n
    finally:
        os.environ.pop("GARUDA_LLM_URL")


def test_p24_state_is_small_and_per_tenant():
    _x("INSERT INTO soar_runs(ts,status,tenant_id) VALUES(1,'done','tx')")
    st = soar.state("tx")
    assert set(st) == {"stats", "playbooks", "triggers", "runs", "hubs", "warnings"}
    assert st["stats"]["runs"] == len(st["runs"]) == 1


def main() -> int:
    failed = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("PASS", name)
            except Exception as exc:
                failed += 1
                print("FAIL", name, type(exc).__name__, exc)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
