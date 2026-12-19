"""CAKRA-19: playbook limits, uploads, manual SOAR runs, background loops, one
process per DATA_DIR and a clean stop.

Run from the project root:
    python3 -m server.core.tests.test_playbook_loops
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import run_case, tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import run_case, tmpdir  # noqa: E402
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-loops-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ["CAKRA_LEGACY_MODULES"] = "1"  # CAKRA-43: this test calls legacy module APIs

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import (agent_progress, auth, dlp_playbooks as pbs, events,  # noqa: E402
                         lifecycle, sandbox_service, secure_audit, siem, soar)

ROOT = Path(__file__).resolve().parents[3]
client = TestClient(webapp.app)


def _boot() -> None:
    for mod in (events, secure_audit, auth, siem, soar, pbs):
        mod.init_db()
    auth.ensure_superadmin()
    auth.create_user("op19", "Rahasia#2026x", role="superadmin")  # works across tenants
    out = auth.create_session(auth.get_user_by_username("op19"))
    client.headers["Authorization"] = "Bearer " + out["token"]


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


def _rows(sql: str, *args) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def _wait(cond, seconds: float = 10):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        got = cond()
        if got:
            return got
        time.sleep(0.05)
    raise AssertionError("tidak selesai dalam %s detik" % seconds)


def _custom(pattern: str, positive: list, negative: list, **cfg) -> dict:
    return {"rule_type": "custom", "name": "c", "config": {"pattern": pattern, **cfg},
            "positive_examples": positive, "negative_examples": negative}


# never finishes on a long run of x and
SLOW = r"x*x*x*x*x*x*x*x*[yz]"


# ── P5 / P6 ───────────────────────────────────────────────────────────────
def test_test_console_has_limits():
    pb = pbs.create_playbook({"name": "p5", "rules": [_custom(r"\d{4}", ["1234"], [])]}, "t")
    url = "/api/dlp/playbooks/%d/test" % pb["id"]
    ok = client.post(url, json={"text": "1234 5678"}).json()
    assert ok["matched"] and ok["hits"][0]["match_count"] == 2, ok
    big = {"text": "a" * (pbs.MAX_TEST_TEXT + 1)}
    for path in (url, "/api/dlp/playbooks/test-all"):
        r = client.post(path, json=big)
        assert r.status_code == 413 and "maksimal" in r.json()["detail"], r.text[:200]
    assert client.post(url, json={"text": "", "path": "x" * 5000}).status_code == 422
    assert client.post(url, content=b" " * (17 << 20)).status_code == 413


def test_chunked_body_is_cut_off():
    sent = []

    def chunks():
        for _ in range(40):
            sent.append(1)
            yield b" " * (1 << 20)

    r = client.post("/api/dlp/playbooks/test-all", content=chunks())
    assert r.status_code == 413, (r.status_code, r.text[:200])


def test_each_rule_is_evaluated_once():
    pb = pbs.create_playbook({"name": "once", "rules": [_custom(r"\d{4}", ["1234"], [])]}, "t")
    calls = []
    real = pbs._scan
    with patched(pbs, _scan=lambda *a, **k: calls.append(1) or real(*a, **k)):
        out = pbs.test_playbook(pb["id"], text="1234")
    assert out["matched"] and len(calls) == 1, calls


def test_slow_rules_share_one_budget():
    rules = [{"rule_type": "regex", "name": "s%d" % i,
              "config": {"pattern": SLOW, "timeout_ms": 5000 - i}} for i in range(6)]
    pb = pbs.create_playbook({"name": "lambat", "rules": rules}, "t")
    with patched(pbs, TEST_BUDGET_S=0.6):
        t = time.monotonic()
        out = pbs.test_playbook(pb["id"], text="x" * 4000)
        took = time.monotonic() - t
    assert took < 2, took
    assert not out["matched"] and all(r["error"] for r in out["rules"]), out
    assert "waktu uji habis" in out["rules"][-1]["why"], out


def test_saving_a_rule_has_a_budget():
    samples = ["x" * 480 + str(i) for i in range(20)]
    with patched(pbs, VALIDATE_BUDGET_S=0.6):
        t = time.monotonic()
        try:
            pbs.create_playbook({"name": "lambat", "rules": [
                _custom(SLOW, ["xy"], samples, timeout_ms=5000)]}, "t")
        except pbs.RuleError as exc:
            assert "contoh" in str(exc), exc
        else:
            raise AssertionError("aturan yang tidak pernah selesai diterima")
        assert time.monotonic() - t < 2
    # one late answer on a busy server does not reject a good rule
    real, calls = pbs._safe_search, []

    def late_once(*a):
        calls.append(1)
        if len(calls) == 1:
            raise pbs.RuleTimeout("regex melewati batas 250 ms")
        return real(*a)

    with patched(pbs, _safe_search=late_once):
        pb = pbs.create_playbook({"name": "nik", "rules": [
            _custom(r"\b\d{16}\b", ["3171010101010001"], ["12345"])]}, "t")
    assert pbs.activate(pb["id"], 1, "t")["status"] == "active"
    pbs.archive(pb["id"], "t")


# ── P7 ────────────────────────────────────────────────────────────────────
def test_negative_example_does_not_hide_a_real_match():
    rule = pbs._normalize_rules([_custom(r"\b\d{16}\b", ["3171010101010001"],
                                         ["nomor contoh", "12345"])])[0]
    hit = pbs._match_rule(rule, {"text": "nomor contoh 12345, NIK 3171010101010001"})
    assert hit and hit["match_count"] == 1, hit


def test_negative_example_still_removes_its_own_match():
    # fine alone (no line after it), matches inside a larger document
    rule = pbs._normalize_rules([_custom(r"ID-\d{4}(?=\n)", ["ID-1234\n"], ["CONTOH ID-0000"])])[0]
    assert pbs._match_rule(rule, {"text": "CONTOH ID-0000\n"}) is None
    hit = pbs._match_rule(rule, {"text": "CONTOH ID-0000\nID-0000\nID-7777\n"})
    assert hit["match_count"] == 2 and "offset 15" in hit["why"], hit


def test_agents_do_not_get_negative_examples():
    pb = pbs.create_playbook({"name": "neg", "rules": [
        _custom(r"\d{4}", ["1234"], ["abc"])]}, "t", "neg")
    pbs.activate(pb["id"], 1, "t", tenant="neg")
    doc = json.loads(base64.b64decode(pbs.build_payload("neg")["playbook_payload"]))
    assert doc["playbooks"][0]["rules"][0]["negative_examples"] == []
    assert pbs.get_playbook(pb["id"])["rules"][0]["negative_examples"] == ["abc"]


# ── P9 ────────────────────────────────────────────────────────────────────
def test_payload_is_stable_until_something_changes():
    def stamp(p):
        return json.loads(base64.b64decode(p["playbook_payload"]))["generated_at"]

    pb = pbs.create_playbook({"name": "p9", "rules": [_custom(r"\d{4}", ["1234"], [])]}, "t", "p9")
    pbs.activate(pb["id"], 1, "t", tenant="p9")
    signed = []
    real_sign, real_time = pbs.sign_bytes, time.time
    with patched(pbs, sign_bytes=lambda d: signed.append(1) or real_sign(d)):
        first = pbs.agent_payload("p9")
        assert pbs.agent_payload("p9") == first and len(signed) == 1
        assert pbs.agent_payload("p9-lain") != first  # other tenants have their own
        assert pbs.agent_payload("p9") == first
        # agents refuse a payload more than 24 h away from their clock
        with patched(pbs.time, time=lambda: real_time() + 7200):
            later = pbs.agent_payload("p9")
        assert later["playbook_version"] == first["playbook_version"]
        assert stamp(later) > stamp(first) + 7000
        pbs._payloads.clear()  # restart
        fresh = pbs.agent_payload("p9")
        assert fresh["playbook_version"] == first["playbook_version"]
        # clock corrected by a few seconds: never older than what agents hold
        with patched(pbs.time, time=lambda: real_time() - 60):
            off = pbs.build_payload("p9", on=False)
        assert off["playbook_version"] != fresh["playbook_version"] and stamp(off) >= stamp(fresh)
    pbs.add_rule(pb["id"], _custom(r"\d{5}", ["12345"], []), "t", "p9")
    assert pbs.agent_payload("p9")["playbook_version"] == first["playbook_version"], "draft"
    pbs.activate(pb["id"], 2, "t", tenant="p9")
    changed = pbs.agent_payload("p9")
    assert changed["playbook_version"] != first["playbook_version"]
    assert pbs.verify_bytes(base64.b64decode(changed["playbook_payload"]),
                            changed["playbook_signature"])


def test_lists_count_in_one_query():
    pb = pbs.create_playbook({"name": "hitung", "rules": [
        _custom(r"\d{4}", ["1234"], [])]}, "t", "hitung")
    draft = pbs.list_playbooks("hitung")[0]
    assert (draft["rule_count"], draft["version_status"], draft["active_version"],
            draft["active_mode"]) == (1, "draft", None, None), draft
    pbs.activate(pb["id"], 1, "t", tenant="hitung")
    pbs.add_rule(pb["id"], _custom(r"\d{5}", ["12345"], []), "t", "hitung")
    row = pbs.list_playbooks("hitung")[0]
    assert (row["rule_count"], row["version_status"], row["active_version"],
            row["active_mode"]) == (2, "draft", 1, "warn"), row
    assert [v["rule_count"] for v in pbs.history(pb["id"])] == [2, 1]
    live, full = pbs.active_playbooks("hitung")[0], pbs._hydrate(pb["id"], 1)
    assert live == full, (live, full)


# ── P11 / E5 ──────────────────────────────────────────────────────────────
def test_fingerprint_upload():
    data = os.urandom(3 << 20)
    r = client.post("/api/dlp/playbooks/fingerprint", params={"name": "a.bin"}, content=data)
    assert r.json()["sha256"] == hashlib.sha256(data).hexdigest() and r.json()["size"] == len(data)
    with patched(pbs, MAX_FINGERPRINT=1 << 20):
        r = client.post("/api/dlp/playbooks/fingerprint", params={"name": "a.bin"}, content=data)
    assert r.status_code == 413, r.text


def test_sandbox_upload():
    data = os.urandom(2 << 20)
    folder = Path(os.environ["DATA_DIR"]) / "sandbox_samples"
    for _ in range(2):  # the same sample again
        r = client.post("/api/sandbox/submit", files={"file": ("a.bin", data)}).json()
        assert r["ok"] and r["sha256"] == hashlib.sha256(data).hexdigest(), r
    stored = folder / r["sha256"]
    assert stored.read_bytes() == data and stored.stat().st_mode & 0o777 == 0o400
    assert not sandbox_service.submit_sample(b"", "x")["ok"]
    with patched(sandbox_service, MAX_SAMPLE=1 << 20):
        r = client.post("/api/sandbox/submit", files={"file": ("b.bin", data + b"1")}).json()
    assert not r["ok"] and "exceeds" in r["error"], r

    class Broken(io.BytesIO):
        def read(self, n=-1):
            raise OSError("putus")

    try:
        sandbox_service.submit_file(Broken(), "x")
    except OSError:
        pass
    assert [p.name for p in folder.iterdir()] == [stored.name], "file sementara tertinggal"
    r = client.post("/api/sandbox/submit", files={"file": ("c.bin", b"0" * (34 << 20))})
    assert r.status_code == 413, r.text


# ── P13 / P15 ─────────────────────────────────────────────────────────────
def _detection(tenant: str = "default") -> int:
    with events.db() as c:
        return int(c.execute(
            "INSERT INTO siem_detections(ts,rule_id,category,severity,entity,title,evidence_json,"
            "status,tenant_id) VALUES(?,?,?,?,?,?,?,?,?)",
            (time.time(), "P15-1", "malware", "high", "host-1", "Uji", '{"src_ip":"10.0.0.9"}',
             "open", tenant)).lastrowid)


def _done(run_id: int) -> dict:
    return _wait(lambda: (r := client.get("/api/soar/runs/%d" % run_id).json()["run"])
                 and r["finished"] and r)


def test_manual_run_is_queued_and_can_be_forced():
    pb = soar.create_playbook("manual", "", [{"kind": "enrich"}], "t", True)
    pid = pb.get("id") or pb["playbook"]["id"]
    old = _detection("acme")
    with events.db() as c:  # far outside the newest 500
        c.executemany("INSERT INTO siem_detections(ts,rule_id,title) VALUES(?,?,?)",
                      [(time.time(), "N", "n")] * 600)
    body = {"playbook_id": pid, "detection_id": old}
    gate = threading.Event()
    real = soar._run_step
    with patched(soar, _run_step=lambda *a: gate.wait(10) and real(*a)):
        t = time.monotonic()
        first = client.post("/api/soar/runs", json=body).json()
        assert first["queued"] and time.monotonic() - t < 2, first
        busy = client.post("/api/soar/runs", json={**body, "force": True}).json()
        assert busy["queued"] is False and "masih berjalan" in busy["detail"], busy
        gate.set()
        run = _done(first["id"])
    assert (run["status"], run["actor"], run["tenant_id"]) == ("done", "op19", "acme"), run
    again = client.post("/api/soar/runs", json=body).json()
    assert again["queued"] is False and "duplikat" in again["detail"], again
    forced = client.post("/api/soar/runs", json={**body, "force": True}).json()
    assert forced["queued"] and forced["forced"] and forced["id"] != first["id"], forced
    run = _done(forced["id"])
    assert (run["status"], run["actor"], run["forced"]) == ("done", "op19", 1), run
    assert _rows("SELECT 1 FROM audit WHERE actor='op19' AND action='SOAR_RUN_MANUAL' "
                 "AND detail LIKE '%diulang%'")
    assert soar.run_playbook(pid, {"id": old})["queued"] is False  # automatic: still once
    assert client.post("/api/soar/runs", json={**body, "detection_id": 10 ** 9}).status_code == 404
    assert client.post("/api/soar/runs", json={"playbook_id": 10 ** 9}).status_code == 400
    assert client.get("/api/soar/runs/999999").status_code == 404
    assert soar.detection(old, "acme") and soar.detection(old, "lain") is None
    assert soar.get_run(run["id"], "acme") and soar.get_run(run["id"], "lain") is None


def test_only_a_unique_conflict_is_a_duplicate():
    pb = soar.get_playbook(_rows("SELECT id FROM soar_playbooks LIMIT 1")[0]["id"])

    def broken(*_a, **_k):
        raise sqlite3.IntegrityError("NOT NULL constraint failed: soar_runs.tenant_id")

    with patched(soar, _insert_run=broken):
        try:
            soar._start_run(pb, {"id": 5}, 0, True)
        except sqlite3.IntegrityError:
            return
    raise AssertionError("error database dilaporkan sebagai duplikat")


def test_old_run_table_is_migrated():
    with events.db() as c:
        before = c.execute("SELECT COUNT(*) FROM soar_runs").fetchone()[0]
        c.execute("DELETE FROM soar_runs WHERE forced=1")
        kept = c.execute("SELECT COUNT(*) FROM soar_runs").fetchone()[0]
        c.execute("DROP INDEX idx_soar_run_once")
        c.execute("ALTER TABLE soar_runs DROP COLUMN forced")
        c.execute("ALTER TABLE soar_runs DROP COLUMN actor")
        c.execute("CREATE UNIQUE INDEX idx_soar_run_once ON soar_runs(playbook_id, detection_id) "
                  "WHERE detection_id > 0")
    soar.init_db()
    soar.init_db()
    sql = _rows("SELECT sql FROM sqlite_master WHERE name='idx_soar_run_once'")[0]["sql"]
    assert "forced" in sql and before >= kept == _rows("SELECT COUNT(*) n FROM soar_runs")[0]["n"]
    with events.db() as c:
        c.execute("INSERT INTO soar_runs(playbook_id,detection_id,forced) VALUES(1,77,0)")
        c.execute("INSERT INTO soar_runs(playbook_id,detection_id,forced) VALUES(1,77,1)")
        # what an older version runs at startup after a rollback
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_soar_run_once "
                  "ON soar_runs(playbook_id, detection_id) WHERE detection_id > 0")
        c.execute("DELETE FROM soar_runs WHERE detection_id=77")


# ── E11 ───────────────────────────────────────────────────────────────────
def test_stop_lets_a_step_finish():
    pb = soar.create_playbook("berhenti", "", [{"kind": "enrich"}, {"kind": "create_incident"}],
                              "t", True)
    pb = soar.get_playbook(pb.get("id") or pb["playbook"]["id"])
    started, finished = threading.Event(), []

    def slow(*_a):
        started.set()
        time.sleep(0.5)
        finished.append(1)
        return "ok"

    with patched(soar, _run_step=slow, _WORKERS=1, _POOLS={}):
        runs = [soar._start_run(pb, {}, 0, True)["id"] for _ in range(3)]
        assert started.wait(5)
        soar.shutdown(5)
        assert finished == [1], finished
        got = [soar.get_run(r) for r in runs]
        assert [r["status"] for r in got] == ["interrupted", "dropped", "dropped"], got
        assert len(got[0]["detail"]) == 1 and not soar._ACTIVE
        late = soar._start_run(pb, {}, 0, True)
        assert late["queued"] is False and "berhenti" in late["detail"], late
        soar.init_db()
    again = soar._start_run(pb, {}, 0, True)
    assert _done(again["id"])["status"] == "done"


def test_loops_survive_errors():
    lifecycle.begin()
    ticks = []

    def tick():
        ticks.append(1)
        raise sqlite3.OperationalError("database is locked")

    def no_audit(*_a):
        raise OSError("disk penuh")

    lifecycle._log.disabled = True
    with patched(events, audit=no_audit):
        thread = lifecycle.start_loop("uji", 0.02, tick)
        _wait(lambda: len(ticks) > 5)
        assert thread.is_alive() and lifecycle.health()["uji"]["ok"]
        job = lifecycle.state()["jobs"]["uji"]
        assert job["failing"] and "locked" in job["error"], job
    lifecycle.stop(5)
    assert not thread.is_alive() and not lifecycle.health()["uji"]["ok"]
    calls = []
    with patched(events, audit=lambda *a: calls.append(a)):
        for _ in range(5):  # the same error is audited once, not every tick
            assert lifecycle.job("sama", lambda: 1 / 0, action="X") is False
        assert lifecycle.job("sama", lambda: None) is True
        assert lifecycle.state()["jobs"]["sama"]["failing"] is False
        lifecycle.job("sama", lambda: 1 / 0, action="X")
    lifecycle._log.disabled = False
    assert len(calls) == 2 and calls[0][1] == "X", calls


# ── E12 ───────────────────────────────────────────────────────────────────
def test_secops_is_bounded():
    from server.agents import secops_agent
    lifecycle.begin()
    gate, running, peak = threading.Event(), [], []

    def fake(target, actor, model, run_id=None):
        running.append(target)
        peak.append(len(running))
        gate.wait(10)
        running.remove(target)
        agent_progress.finish(run_id, ok=True, answer=target)

    def post(target):
        return client.post("/api/agents/secops", json={"target": target})

    with patched(secops_agent, investigate=fake):
        runs = [post("node-%d" % i).json() for i in range(6)]
        assert all(r["ok"] and not r["reused"] for r in runs), runs
        same = post(" NODE-0 ").json()
        assert same["reused"] and same["run_id"] == runs[0]["run_id"], same
        assert post("node-9").status_code == 429
        waiting = client.get(runs[5]["poll"]).json()
        assert waiting["status"] == "running" and \
            waiting["steps"][0]["summary"] == "menunggu giliran", waiting
        gate.set()
        for r in runs:
            _wait(lambda r=r: client.get(r["poll"]).json()["status"] == "done")
        _wait(lambda: not webapp._SECOPS._runs)
        assert max(peak) == 2, peak
        new = post("node-0").json()
        assert new["run_id"] != runs[0]["run_id"]
        _wait(lambda: not webapp._SECOPS._runs)


# ── E4 / E7 / E11: the real server ────────────────────────────────────────
def _server(data: str, port: int, log) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "server.app:app", "--host", "127.0.0.1",
         "--port", str(port), "--timeout-graceful-shutdown", "10"],
        cwd=ROOT, env={**os.environ, "DATA_DIR": data}, stdout=log, stderr=subprocess.STDOUT)


def _login_with_mfa(port: int) -> str:
    """Strict login (CAKRA-22): the superadmin's first login answers 403 with a new MFA
    secret; the second login sends a code from it, like an authenticator app does."""
    def post(body: dict):
        req = urllib.request.Request(
            "http://127.0.0.1:%d/api/login" % port, method="POST",
            data=json.dumps({"username": "superadmin", "password": "TestAdmin#2026", **body}).encode(),
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as exc:
            return exc.code, json.load(exc)
    code, out = post({})
    if code == 200:  # GARUDA_RELAXED_LOGIN set in this shell
        return out["token"]
    assert code == 403 and out.get("mfa_secret"), (code, out.get("detail"))
    code, out = post({"mfa_code": auth.totp_code(out["mfa_secret"])})
    assert code == 200, (code, out.get("detail"))
    return out["token"]


def _port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _health(port: int) -> dict | None:
    try:
        with urllib.request.urlopen("http://127.0.0.1:%d/api/health" % port, timeout=5) as r:
            return json.load(r)
    except OSError:
        return None


def test_one_process_and_clean_stop():
    data = tmpdir(prefix="garuda-loops-server-")
    procs = []
    try:
        with open(data + "/out.log", "w+") as log, open(data + "/second.log", "w+") as log2:
            port = _port()
            procs.append(_server(data, port, log))
            health = _wait(lambda: _health(port), 60)
            assert health["status"] == "ok" and set(health["background"]) == {
                "patrol", "ops-scheduler"}, health
            second = _server(data, _port(), log2)
            procs.append(second)
            assert second.wait(60) != 0
            log2.seek(0)
            text = log2.read()
            assert "sudah dipakai proses server lain (pid %d)" % procs[0].pid in text, text[-800:]
            # reading the database next to the server stays possible
            subprocess.run([sys.executable, "-c", "from server.core import events;"
                            "events.init_db();print(len(events.rows('audit')))"],
                           cwd=ROOT, env={**os.environ, "DATA_DIR": data}, check=True,
                           stdout=subprocess.DEVNULL, timeout=60)
            token = _login_with_mfa(port)
            stream = urllib.request.urlopen(urllib.request.Request(
                "http://127.0.0.1:%d/api/stream" % port,
                headers={"Authorization": "Bearer " + token}), timeout=20)
            assert stream.readline().startswith(b"data:")
            t = time.monotonic()
            procs[0].send_signal(signal.SIGTERM)
            procs[0].wait(20)
            took = time.monotonic() - t
            stream.close()
            log.seek(0)
            text = log.read()
            assert took < 6, took
            assert "graceful shutdown exceeded" not in text and \
                "Application shutdown complete" in text, text[-800:]
            # killed hard: nothing is left behind that blocks the next start
            for kill in (signal.SIGKILL, signal.SIGTERM):
                port = _port()
                procs.append(_server(data, port, log))
                t = time.monotonic()
                _wait(lambda: _health(port), 60)
                procs[-1].send_signal(kill)
                procs[-1].wait(20)
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
                p.wait()


def main() -> int:
    _boot()
    failed = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            run_case(fn)  # CAKRA-57: drop this case's temp dirs right away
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
