"""CAKRA-17: detection windows, event time, ingest limits, spool, dedup, noise, EDR inventory.

Run from the project root:
    python3 -m server.core.tests.test_phase5_siem
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import run_case, tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import run_case, tmpdir  # noqa: E402
import threading
import time

os.environ.setdefault("DATA_DIR", tmpdir(prefix="garuda-phase5-test-"))
os.environ.setdefault("GARUDA_ADMIN_PASSWORD", "TestAdmin#2026")
os.environ["CAKRA_LEGACY_MODULES"] = "1"  # CAKRA-43: this test calls legacy module APIs

from server.core import (auth, deception, detect, dlp, dspm, edr, events, hunts,  # noqa: E402
                         misp, pam, secure_audit, siem, sigma, soar, sourcehealth, ueba)

INITS = (events, secure_audit, auth, siem, edr, soar, sigma, misp, hunts, ueba, deception, dlp, dspm)


def _boot() -> None:
    for mod in INITS:
        mod.init_db()


def _q(sql: str, *args) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def _n(sql: str, *args) -> int:
    with events.db() as c:
        return int(c.execute(sql, args).fetchone()[0])


def _x(sql: str, *args) -> None:
    with events.db() as c:
        c.execute(sql, args)


def _ids(dets) -> list:
    return sorted((d["rule_id"], d["entity"]) for d in dets)


def _fail(ip: str, ts: float, user: str = "root") -> dict:
    return {"type": "auth", "action": "failed", "src_ip": ip, "user": user, "ts": ts}


def _mail(i, **kw) -> dict:
    return {"policy": "PII", "action": "block", "severity": "high", "sender": "ana@corp.id",
            "recipient": "x@gmail.com", "message_id": "m-%s" % i, "label": "confidential", **kw}



# ── L9: windows ───────────────────────────────────────────────────────────
def test_l9_volume_window_longer_than_ten_minutes():
    dlp.set_tuning({"volume_window": 3600})
    try:
        now = time.time()
        for i, age in enumerate((3000, 1500, 0)):
            out = siem.ingest("w/dlp", [{
                "type": "dlp_web", "user": "slow", "ts": now - age, "action": "allow",
                "signals": {"policy": "P%d" % i, "bytes": 10}}], tenant="win")
        assert ("DLP-VOLUME-001", "slow") in _ids(out["detections"]), out
        det = out["detections"][0]
        assert det["evidence"]["hits"] == 3
        # an event that is older than the window does not count
        for i, age in enumerate((4000, 10, 0)):
            out = siem.ingest("w/dlp", [{
                "type": "dlp_web", "user": "slower", "ts": now - age, "action": "allow",
                "signals": {"policy": "P%d" % i}}], tenant="win")
        assert out["detections"] == [], out
    finally:
        dlp.set_tuning({"volume_window": 600})
    assert dlp.set_tuning({"volume_window": 10**9})["tuning"]["volume_window"] == 86400
    dlp.set_tuning({"volume_window": 600})


def test_l9_busy_stream_does_not_hide_a_slow_attacker():
    now = time.time()
    siem.ingest("b/fw", [_fail("203.0.113.5", now - 50 + i) for i in range(5)], tenant="busy")
    for _ in range(2):  # 12000 newer rows; the old window kept the newest 5000
        siem.ingest("b/fw", [{"type": "auth", "action": "success", "src_ip": "198.51.100.1",
                              "user": "u", "ts": now} for _ in range(6000)], tenant="busy")
    out = siem.ingest("b/fw", [_fail("203.0.113.5", now) for _ in range(3)], tenant="busy")
    assert _ids(out["detections"]) == [("AUTH-BRUTE-001", "203.0.113.5")], out
    assert out["detections"][0]["evidence"]["attempts"] == 8


def test_l9_whole_batch_is_evaluated():
    now = time.time()
    evs = [_fail("203.0.113.%d" % (i % 3), now - 5) for i in range(30)]
    evs += [{"type": "auth", "action": "success", "user": "u", "src_ip": "198.51.100.2", "ts": now}] * 9000
    out = siem.ingest("f/fw", evs, tenant="full")
    assert len(_ids(out["detections"])) == 3, _ids(out["detections"])


def test_l9_windows_split_by_batches_match_single_events():
    """Same events in one batch, in chunks and one by one: same alerts."""
    now = time.time() - 4000
    evs = [_fail("203.0.113.9", now + i * 7.8) for i in range(8)]       # 8 in 55 s: alert
    evs += [_fail("203.0.113.9", now + 75)]                             # tail after the burst
    evs += [_fail("203.0.113.8", now + i * 20) for i in range(20)]      # 3 per minute: quiet
    evs += [{"type": "network", "src_ip": "203.0.113.7", "dst_ip": "10.0.0.1", "ts": now + i,
             "dst_port": 1000 + i} for i in range(16)]
    for tenant, size in (("one", 1), ("some", 7), ("all", 1000)):
        got = []
        for i in range(0, len(evs), size):
            got += siem.ingest("s/x", evs[i:i + size], tenant=tenant)["detections"]
        assert _ids(got) == [("AUTH-BRUTE-001", "203.0.113.9"),
                             ("NET-SCAN-001", "203.0.113.7")], (tenant, _ids(got))


def test_l9_history_uses_index_and_stays_small():
    with events.db() as c:
        plan = " ".join(str(r[3]) for r in c.execute(
            "EXPLAIN QUERY PLAN SELECT ts FROM siem_events INDEXED BY idx_siem_events_window "
            "WHERE tenant_id=? AND type=? AND ts>=? AND ts<=? AND id<? "
            "AND src_ip IN (SELECT value FROM json_each(?)) ORDER BY ts DESC LIMIT 5",
            ("default", "auth", 0, 1, 1, "[]")))
    assert "INDEX idx_siem_events_window (tenant_id=? AND type=? AND ts>? AND ts<?)" in plan, plan
    now = time.time()
    siem.ingest("h/x", [_fail("203.0.113.%d" % (i % 200), now - 1) for i in range(1000)], tenant="hist")
    new = siem._norm("h/x", _fail("203.0.113.4", now), now)
    assert len(siem._history([new], 10**12, "hist")) == 5


def test_l9_new_ioc_checks_the_last_hour():
    sha = "ab" * 32
    siem.ingest("i/x", [{"type": "file", "path": "/a", "sha256": sha,
                         "ts": time.time() - 2400}], tenant="ioc")
    assert not _q("SELECT 1 FROM siem_detections WHERE entity=?", sha)
    siem.add_allow("malware_hash", sha)
    out = siem.ingest("i/x", [{"type": "auth", "action": "success", "user": "a"}], tenant="ioc")
    assert _ids(out["detections"]) == [("MALWARE-HASH-001", sha)], out


# ── L10: event time ───────────────────────────────────────────────────────
def test_l10_impossible_times_are_replaced():
    now = time.time()
    for raw, used in ((now + 86400, now), (1, now), (-5, now), ("x", now), (float("nan"), now),
                      (float("inf"), now), (None, now), (now - 3 * 86400, now - 3 * 86400),
                      (now + 30, now + 30)):
        ts, claimed = siem.clamp_ts(raw, now)
        assert ts == used, (raw, ts)
    siem.ingest("t/x", [{"type": "auth", "user": "fut", "ts": now + 10**6}], tenant="time")
    row = _q("SELECT ts,client_ts,raw_json FROM siem_events WHERE tenant_id='time'")[0]
    assert abs(row["ts"] - now) < 5 and row["client_ts"] == now + 10**6
    assert json.loads(row["raw_json"])["ts"] == now + 10**6


def test_l10_future_time_does_not_stay_in_every_window():
    now = time.time()
    siem.ingest("t/x", [_fail("203.0.113.30", now + 10**6) for _ in range(5)], tenant="fut")
    _x("UPDATE siem_events SET ts=ts-120 WHERE tenant_id='fut'")  # two minutes later
    out = siem.ingest("t/x", [_fail("203.0.113.30", now + 10**6) for _ in range(3)], tenant="fut")
    assert out["detections"] == []


def test_l10_late_events_are_accepted_and_detected():
    old = time.time() - 3 * 86400
    out = siem.ingest("l/x", [_fail("203.0.113.31", old + i) for i in range(9)] + [
        {"type": "http", "method": "GET", "path": "/late", "query": "id=1' UNION SELECT 1,2--",
         "src_ip": "203.0.113.32", "ts": old}], tenant="late")
    assert out["accepted"] == 10
    ids = _ids(out["detections"])
    assert ("AUTH-BRUTE-001", "203.0.113.31") in ids and ("WEB-SQLI-001", "GET /late") in ids, ids
    assert _n("SELECT COUNT(*) FROM siem_events WHERE tenant_id='late' AND ts<?", old + 60) == 10


# ── L11: limits ───────────────────────────────────────────────────────────
def test_l11_token_bucket():
    os.environ.update(GARUDA_SIEM_INGEST_MAX_EVENTS="100", GARUDA_SIEM_INGEST_RPM="5",
                      GARUDA_SIEM_INGEST_EPM="200")
    try:
        def status(key, n, at):
            try:
                siem.check_ingest_limit(key, n, at)
                return 200, 0
            except siem.IngestLimitError as e:
                return e.status, e.retry_after
        assert status("a", 101, 0) == (413, 0)
        assert [status("a", 100, 0)[0] for _ in range(3)] == [200, 200, 429]
        code, wait = status("a", 100, 0)
        assert code == 429 and 29 <= wait <= 31, wait
        assert status("a", 100, wait)[0] == 200        # honouring Retry-After works
        assert status("b", 100, 0)[0] == 200           # other sources are not affected
        assert [status("c", 1, 0)[0] for _ in range(6)] == [200] * 5 + [429]
        # a refused request costs nothing: steady retries still get through
        for t in range(1, 12):
            status("c", 1, t)
        assert status("c", 1, 12.1)[0] == 200
    finally:
        for k in ("MAX_EVENTS", "RPM", "EPM"):
            os.environ.pop("GARUDA_SIEM_INGEST_" + k)


def test_l11_routes():
    from fastapi.testclient import TestClient
    from server import app as panel
    src = siem.create_source("lim")
    head = {"X-Source-Token": src["token"]}
    os.environ["GARUDA_SIEM_INGEST_RPM"] = "2"
    siem._BUCKETS.clear()
    try:
        client = TestClient(panel.app)
        body = {"events": [{"type": "auth", "user": "a"}]}
        assert client.post("/api/siem/ingest", json=body, headers=head).json()["accepted"] == 1
        big = client.post("/api/siem/ingest", json={"events": [{}] * 20001}, headers=head)
        assert big.status_code == 413 and "20000" in big.text
        net = {"format": "json", "source": "x", "text": "{}\n" * 20200}
        assert client.post("/api/siem/ingest/net", json=net, headers=head).status_code == 413
        assert client.post("/api/siem/ingest", json=body, headers=head).status_code == 200
        full = client.post("/api/siem/ingest", json=body, headers=head)
        assert full.status_code == 429 and int(full.headers["Retry-After"]) >= 1
    finally:
        os.environ.pop("GARUDA_SIEM_INGEST_RPM")


# ── L13 / L14: suppression ────────────────────────────────────────────────
def test_l13_suppress_old_detection():
    det = dlp.ingest("email", [_mail("old", sender="lama@corp.id")])["detections"][0]
    for i in range(600):
        _x("INSERT INTO siem_detections(ts,rule_id,entity,status) VALUES(?,'X-1','e','closed')", time.time())
    assert dlp.suppress_detection(det["id"])["value"] == "lama@corp.id"
    try:
        dlp.suppress_detection(det["id"], tenant="other")
        raise AssertionError("another tenant must not reach this detection")
    except ValueError:
        pass


def test_l14_all_suppressions_apply():
    dlp.add_suppression("user", "pertama@corp.id", tenant="sup")
    dlp.add_suppression("pattern", "kode-rahasia", policy="PII", tenant="sup")
    for i in range(5000):
        _x("INSERT INTO dlp_suppressions(ts,kind,value,policy,tenant_id) VALUES(1,'user',?, '', 'sup')",
           "u%d@corp.id" % i)
    out = dlp.ingest("email", [_mail(1, sender="Pertama@corp.id"), _mail(2, subject="KODE-RAHASIA"),
                               _mail(3, subject="kode-rahasia", policy="Lain"), _mail(4)], tenant="sup")
    assert (out["suppressed"], out["accepted"]) == (2, 2), out
    t = time.perf_counter()
    dlp.ingest("email", [_mail("p%d" % i) for i in range(2000)], tenant="sup")
    assert time.perf_counter() - t < 3
    rid = _q("SELECT id FROM dlp_suppressions WHERE value='pertama@corp.id'")[0]["id"]
    dlp.delete_suppression(rid)
    assert dlp.ingest("email", [_mail(9, sender="pertama@corp.id")], tenant="sup")["accepted"] == 1


# ── L15: UEBA ─────────────────────────────────────────────────────────────
def test_l15_newest_rows_count_and_are_fast():
    now = time.time()
    rows = [siem._norm("u", {"ts": now - 20 * 86400 + i, "type": "auth", "user": "bulk%d" % (i % 5),
                             "action": "success", "src_ip": "10.0.0.1"}, now) for i in range(60000)]
    rows += [siem._norm("u", {"ts": now - 100 - i, "type": "auth", "user": "baru",
                              "action": "success", "src_ip": "10.0.0.2"}, now) for i in range(30)]
    siem._store_events(rows, tenant="ueba")
    t = time.perf_counter()
    ueba.recompute("test", tenant="ueba")
    assert time.perf_counter() - t < 3
    row = _q("SELECT * FROM ueba_scores WHERE user='baru'")[0]
    assert row["samples"] == 30 and json.loads(row["baseline_json"])["total"] == 30


def test_ueba_alerts_once_per_new_activity():
    evs = [_mail("ue%d" % i, sender="bocor@corp.id", bytes=60 * 1024 * 1024) for i in range(6)]
    now = time.time()
    siem.ingest("d/x", [{"type": "auth", "user": "bocor", "ts": now - 3600 * 24 * 5 - i * 60}
                        for i in range(30)], tenant="ue")
    siem._store_events([siem._norm("u", {"ts": now - 60, "type": "auth", "user": "bocor"}, now)
                        for _ in range(20)], tenant="ue")
    dlp.ingest("email", evs, tenant="ue")
    first = ueba.recompute("scheduler", tenant="ue")
    assert first["alerts"] == 1, (first, _q("SELECT score,reasons FROM ueba_scores WHERE user='bocor'"))
    _x("DELETE FROM siem_cooldown")
    _x("UPDATE siem_detections SET ts=ts-700 WHERE rule_id='UEBA-ANOMALY-001'")
    _x("UPDATE siem_events SET ts=ts-800 WHERE tenant_id='ue'")
    assert ueba.recompute("scheduler", tenant="ue")["alerts"] == 0
    dlp.ingest("email", [_mail("ue-new", sender="bocor@corp.id")], tenant="ue")
    assert ueba.recompute("scheduler", tenant="ue")["alerts"] == 1


# ── L16 / L17: spool ──────────────────────────────────────────────────────
def _spool() -> str:
    return tmpdir(prefix="spool-")


def _line(i, **kw) -> str:
    return json.dumps(_mail(i, **kw)) + "\n"


def _have(prefix: str) -> list[str]:
    return sorted(json.loads(r["s"])["message_id"] for r in _q(
        "SELECT signals_json s FROM siem_events WHERE type='dlp_email' AND "
        "json_extract(signals_json,'$.message_id') LIKE ?", "m-" + prefix + "%"))


def _want(prefix: str, n: int) -> list[str]:
    return sorted("m-%s%d" % (prefix, i) for i in range(n))


def _put(path: str, text: str, mode: str = "a") -> None:
    with open(path, mode, encoding="utf-8") as f:
        f.write(text)


def test_l16_partial_last_line():
    d = _spool()
    p = os.path.join(d, "mail.jsonl")
    full = _line("pa1")
    _put(p, _line("pa0") + full[:40])
    assert dlp.poll_spool(d)["lines"] == 1
    _put(p, full[40:])
    assert dlp.poll_spool(d)["lines"] == 1
    assert _have("pa") == _want("pa", 2)
    _put(p, _line("pa2").rstrip("\n"))  # an export whose last line has no newline
    assert dlp.poll_spool(d)["lines"] == 0
    os.utime(p, (time.time() - 900,) * 2)
    assert dlp.poll_spool(d)["lines"] == 1 and _have("pa") == _want("pa", 3)


def _no_dedup() -> None:
    """Rotation must be exact by itself, without help from the duplicate filter."""
    _x("DELETE FROM dlp_seen")


def test_l16_rotation_by_rename():
    d = _spool()
    p = os.path.join(d, "mail.log")
    _put(p, _line("ro0") + _line("ro1"))
    dlp.poll_spool(d)
    _no_dedup()
    _put(p, _line("ro2"))                      # written after the last poll ...
    os.rename(p, p + ".1")                     # ... then rotated
    _put(p, _line("ro3") + _line("ro4") + _line("ro5"))
    dlp.poll_spool(d)
    assert _have("ro") == _want("ro", 6), _have("ro")
    _no_dedup()
    os.rename(p + ".1", p + ".2")
    os.rename(p, os.path.join(d, "mail-20261210.log"))  # dateext: still matches *.log
    _put(p, _line("ro6"))
    dlp.poll_spool(d)
    dlp.poll_spool(d)
    assert _have("ro") == _want("ro", 7), _have("ro")


def test_l16_rotation_by_copytruncate():
    d = _spool()
    p = os.path.join(d, "mail.log")
    _put(p, _line("ct0"))
    dlp.poll_spool(d)
    _no_dedup()
    _put(p, _line("ct1"))
    shutil.copy(p, os.path.join(d, "mail-20261210.log"))
    # grown past the old position again before the next poll: size alone shows nothing
    _put(p, _line("ct2") + _line("ct3") + _line("ct4"), "w")
    dlp.poll_spool(d)
    _no_dedup()
    dlp.poll_spool(d)
    _put(p, _line("ct5"))
    dlp.poll_spool(d)
    assert _have("ct") == _want("ct", 6), _have("ct")


def test_l16_big_file_and_many_files_in_one_poll():
    d = _spool()
    _put(os.path.join(d, "mail.log"), "".join(_line("bg%d" % i) for i in range(5000)))
    for i in range(60):
        _put(os.path.join(d, "z%02d.log" % i), _line("mf%d" % i))
    out = dlp.poll_spool(d)
    assert (out["files"], out["lines"]) == (61, 5060), out


def test_l16_upgrade_keeps_position():
    d = _spool()
    p = os.path.join(d, "mail.log")
    _put(p, _line("up0"))
    _x("INSERT INTO dlp_spool(path,offset,updated) VALUES(?,?,1)", p, os.path.getsize(p))
    _put(p, _line("up1"))
    assert dlp.poll_spool(d)["lines"] == 1 and _have("up") == ["m-up1"]


def test_l16_concurrent_polls():
    d = _spool()
    _put(os.path.join(d, "mail.log"), "".join(_line("co%d" % i) for i in range(3000)))
    _no_dedup()
    outs: list = []
    ts = [threading.Thread(target=lambda: outs.append(dlp.poll_spool(d))) for _ in range(4)]
    [t.start() for t in ts]
    [t.join(60) for t in ts]
    assert sum(o["lines"] for o in outs) == 3000 and len(_have("co")) == 3000


def test_l16_bad_content_does_not_block():
    d = _spool()
    _put(os.path.join(d, "mail.log"), '{"policy":"P","action":"block","bytes":"inf"}\n' + "[" * 99999 + "\n"
         + '{"a":' * 5000 + "\n" + _line("bad0"))
    dlp.poll_spool(d)
    assert _have("bad") == ["m-bad0"]


_CRASH = """
import os, sys
from server.core import events, siem, edr, sigma, misp, deception, dlp, dspm, detect
where = sys.argv[2]
n = {"c": 0}
def die(*a, **k): os._exit(9)
if where == "seen":          # after some dlp_seen rows
    real = siem.store_batch; siem.store_batch = die
elif where == "stored":      # events written, transaction still open
    real = siem.store_batch
    def store(*a, **k):
        real(*a, **k); die()
    siem.store_batch = store
elif where == "second":      # first batch committed, second one half way
    real = siem.store_batch
    def store(*a, **k):
        n["c"] += 1
        out = real(*a, **k)
        if n["c"] == 2: die()
        return out
    siem.store_batch = store
elif where == "evaluate":    # committed, rules not run yet
    detect.evaluate = die
dlp.poll_spool(sys.argv[1])
"""


def test_l16_l17_process_killed_while_reading():
    for where in ("seen", "stored", "second", "evaluate"):
        d = _spool()
        tag = "kill" + where
        _put(os.path.join(d, "mail.log"), "".join(
            _line("%s%d" % (tag, i), sender="%s@corp.id" % tag) for i in range(2500)))
        res = subprocess.run([sys.executable, "-c", _CRASH, d, where], env=dict(os.environ),
                             capture_output=True, timeout=120)
        assert res.returncode == 9, (where, res.stderr[-500:])
        assert len(_have(tag)) == {"seen": 0, "stored": 0, "second": 2000, "evaluate": 2000}[where], where
        dlp.poll_spool(d)
        assert _have(tag) == _want(tag, 2500), (where, len(_have(tag)))
        if where == "evaluate":  # the first 2000 were stored without any alert
            first = "SELECT COUNT(*) FROM siem_detections WHERE entity LIKE 'm-killevaluate%'"
            before = _n(first)
            assert siem.evaluate_pending(min_age=0) == 1
            assert _n(first) > before
            assert siem.evaluate_pending(min_age=0) == 0
    assert _n("SELECT COUNT(*) FROM siem_pending") == 0


def test_l17_failed_store_can_be_retried():
    real = siem._store_events

    def broken(*a, **k):
        raise sqlite3.OperationalError("disk full")
    siem._store_events = broken
    try:
        dlp.ingest("email", [_mail("retry")])
        raise AssertionError("must fail")
    except sqlite3.OperationalError:
        pass
    finally:
        siem._store_events = real
    out = dlp.ingest("email", [_mail("retry")])
    assert (out["accepted"], out["duplicates"]) == (1, 0), out


def test_evaluation_error_is_retried_not_reported_to_sender():
    real = detect.evaluate

    def broken(*a, **k):
        raise RuntimeError("boom")
    detect.evaluate = broken
    try:
        out = siem.ingest("e/x", [_fail("203.0.113.77", time.time()) for _ in range(9)], tenant="err")
        assert out == {"accepted": 9, "detections": []}
    finally:
        detect.evaluate = real
    assert siem.evaluate_pending(min_age=0) == 1
    assert _n("SELECT COUNT(*) FROM siem_detections WHERE tenant_id='err'") == 1
    assert siem.evaluate_pending(min_age=0) == 0


# ── L26 / L27 / L28: noise ────────────────────────────────────────────────
def _later(rule: str) -> None:
    _x("DELETE FROM siem_cooldown WHERE rule_id=?", rule)
    _x("UPDATE siem_detections SET ts=ts-4000 WHERE rule_id=?", rule)


def test_l26_hunt_alerts_once_per_new_matches():
    def put(n, tenant="default", age=0):
        siem._store_events([siem._norm("h", {"type": "process", "detail": "mimi-hunt",
                                             "ts": time.time() - age}, time.time())
                            for _ in range(n)], tenant=tenant)
    put(5, age=5 * 86400)  # old history never fires
    put(5, tenant="lain")  # nor does another tenant
    hid = hunts.save("mimi", "mimi-hunt", threshold=3)["id"]
    runs = lambda: hunts.run(hid, "scheduler")  # noqa: E731
    audits = _n("SELECT COUNT(*) FROM audit WHERE action='HUNT_RUN'")
    assert runs()["alerted"] is False
    put(3)
    assert runs()["alerted"] is True
    for _ in range(3):
        _later("HUNT-ALERT-001")
        assert runs()["alerted"] is False
    put(2)
    assert runs()["alerted"] is False
    put(1)
    assert runs()["alerted"] is True
    put(4)  # during the cooldown: not lost, reported afterwards
    assert runs()["alerted"] is False
    _later("HUNT-ALERT-001")
    assert runs()["alerted"] is True
    assert _n("SELECT COUNT(*) FROM audit WHERE action='HUNT_RUN'") - audits == 3  # L28
    hunts.run(hid, "admin")
    assert _n("SELECT COUNT(*) FROM audit WHERE action='HUNT_RUN'") - audits == 4
    big = hunts.save("besar", "mimi-big", threshold=1500)["id"]
    siem._store_events([siem._norm("h", {"type": "process", "detail": "mimi-big"}, time.time())
                        for _ in range(1500)])
    assert hunts.run(big)["alerted"] is True


def test_l26_upgrade_does_not_realert():
    tmp = tmpdir(prefix="hunt-up-")
    code = """
import sqlite3, time
from server.core import events, siem, hunts
events.init_db(); siem.init_db(); siem.ingest('s', [{'type':'x','detail':'zz'}]*5)
with events.db() as c:
    c.executescript('''CREATE TABLE hunt_saved(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, name TEXT,
      query TEXT, source TEXT, type TEXT, schedule_sec INTEGER DEFAULT 300, threshold INTEGER DEFAULT 1,
      enabled INTEGER DEFAULT 1, last_run REAL, last_count INTEGER DEFAULT 0, created_by TEXT);''')
    c.execute("INSERT INTO hunt_saved(name,query,source,type,threshold,last_count) VALUES('old','zz','','',1,5)")
hunts.init_db(); hunts.init_db()
assert hunts.run(1)['alerted'] is False
siem.ingest('s', [{'type':'x','detail':'zz'}])
assert hunts.run(1)['alerted'] is True
"""
    res = subprocess.run([sys.executable, "-c", code], env={**os.environ, "DATA_DIR": tmp},
                         capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, res.stderr[-800:]


def test_l27_one_alert_per_silence():
    sid = siem.create_source("edge")["id"]
    name = "default/edge"
    siem.ingest(name, [{"type": "auth", "user": "a"}] * 6)
    count = lambda: _n("SELECT COUNT(*) FROM siem_detections WHERE rule_id=? AND entity=?",  # noqa: E731
                       sourcehealth.RULE, name)
    _x("UPDATE siem_sources SET last_event=? WHERE id=?", time.time() - 90000, sid)
    made = [d["entity"] for d in sourcehealth.check()]
    assert name in made and count() == 1
    for _ in range(5):
        _later(sourcehealth.RULE)
        sourcehealth.check()
    assert count() == 1
    siem.ingest(name, [{"type": "auth", "user": "a"}])      # recovered: closed by itself
    sourcehealth.check()
    assert _q("SELECT status FROM siem_detections WHERE rule_id=? AND entity=?",
              sourcehealth.RULE, name)[0]["status"] == "closed"
    _x("UPDATE siem_sources SET last_event=? WHERE id=?", time.time() - 1000, sid)
    sourcehealth.check()
    assert count() == 2                                     # silent again: new alert


def test_l27_internal_sources_are_idle_not_silent():
    siem.ensure_source("panel-x", "auth")
    _x("UPDATE siem_sources SET last_event=1, event_count=50 WHERE name='default/panel-x'")
    sourcehealth.check()
    st = {s["name"]: s["status"] for s in sourcehealth.state()["sources"]}
    assert st["default/panel-x"] == "idle"
    assert not _q("SELECT 1 FROM siem_detections WHERE entity='default/panel-x'")


def test_l28_idle_scheduler_writes_no_audit():
    d = _spool()
    hunts.save("sepi", "tidak-ada-yang-cocok")
    ueba.recompute("scheduler")
    sourcehealth.check()
    before = _n("SELECT COUNT(*) FROM audit")
    for _ in range(5):
        dlp.poll_spool(d)
        ueba.recompute("scheduler")
        _x("UPDATE hunt_saved SET last_run=0")
        hunts.scheduler_tick()
        sourcehealth.check()
        siem.maintenance()
    rows = _q("SELECT action,detail FROM audit LIMIT -1 OFFSET ?", before)
    assert rows == [], rows
    _put(os.path.join(d, "mail.log"), _line("aud"))
    dlp.poll_spool(d)
    assert _q("SELECT action FROM audit ORDER BY id DESC LIMIT 1")[0]["action"] == "DLP_SPOOL"
    ueba.recompute("admin")
    assert _q("SELECT action FROM audit ORDER BY id DESC LIMIT 1")[0]["action"] == "UEBA_RECOMPUTE"


# ── L29: filters before LIMIT ─────────────────────────────────────────────
def test_l29_filters_see_all_rows():
    det = detect._det("DLP-WEB-001", "situs.example", {"channel": "web", "user": "Siti_A"},
                      ts=time.time() - 50, severity="high")
    did = siem.store_detection(det, "tes")["id"]
    secure_audit.append("a", "REMOTE_SESSION_REQUESTED", {"x": 1})
    with events.db() as c:
        c.executemany("INSERT INTO siem_detections(ts,rule_id,severity,entity,status,evidence_json) "
                      "VALUES(?,'HUNT-ALERT-001','medium','e','open','{}')", [(time.time(),)] * 1500)
        c.executemany("INSERT INTO audit_log(ts,actor,action,detail_json,prev_hash,hash) "
                      "VALUES(1,'x','sensitive_access','{}','','')", [()] * 300)
    for kw in ({"severity": "HIGH", "rule": "dlp-web"}, {"channel": "WEB"}, {"q": "SITUS."}):
        assert did in [a["id"] for a in pam.alerts(**kw)], kw
    assert did not in [a["id"] for a in pam.alerts(channel="web", since=time.time())]
    assert did not in [a["id"] for a in pam.alerts(channel="web", status="closed")]
    assert [a["id"] for a in pam.my_alerts("siti_a")] == [did]
    assert pam.my_alerts("") == [] and pam.my_alerts("siti%") == []
    assert len(pam.alerts(limit=-1)) == 1
    assert [r["action"] for r in secure_audit.list_log(50, prefix="REMOTE_")] == ["REMOTE_SESSION_REQUESTED"]


# ── L30: EDR inventory ────────────────────────────────────────────────────
def test_l30_inventory_written_only_on_change():
    b = edr.create_build("inv", server_url="http://127.0.0.1:1")
    with open(edr.build_path(b["id"]), encoding="utf-8") as f:  # the database has the hash
        key = f.read().split('AGENT_KEY = "', 1)[1].split('"', 1)[0]
    pk = [{"name": "pkg%d" % i, "version": "1.%d" % i} for i in range(6000)]
    pk[0] = {"name": "openssl", "version": "1.0.1"}
    info = {"host_id": "inv", "hostname": "inv", "packages": pk}
    edr.register(key, info)
    first = edr.telemetry(key, {"info": info})
    row = lambda: _q("SELECT * FROM edr_inventory WHERE endpoint_id=?", first["endpoint_id"])[0]  # noqa: E731
    stamp = row()["updated"]
    assert len(json.loads(row()["packages_json"])) == 6000          # valid JSON, not cut off
    calls = {"n": 0}
    real = edr.match_vulns

    def counting(p):
        calls["n"] += 1
        return real(p)
    edr.match_vulns = counting
    try:
        for _ in range(3):                                          # old agent: full list each time
            out = edr.telemetry(key, {"info": info})
            assert out["vulns"] == first["vulns"] and out["inventory_needed"] is False
        assert row()["updated"] == stamp and calls["n"] == 0
        edr.telemetry(key, {"info": {**info, "packages": []}})      # unreadable: keep the list
        assert row()["updated"] == stamp
        edr.telemetry(key, {"info": {**info, "packages": pk[:10]}})
        assert calls["n"] == 1 and len(json.loads(row()["packages_json"])) == 10
        # new agent: hash only, the server asks for the list when it does not know it
        short = {k: v for k, v in info.items() if k != "packages"}
        assert edr.telemetry(key, {"info": {**short, "packages_hash": "h1"}})["inventory_needed"]
        edr.telemetry(key, {"info": {**info, "packages": pk[:10], "packages_hash": "h1"}})
        assert not edr.telemetry(key, {"info": {**short, "packages_hash": "h1"}})["inventory_needed"]
        assert edr.telemetry(key, {"info": {**short, "packages_hash": "h2"}})["inventory_needed"]
        edr._VULN_SEEN.clear()                                      # panel restarted
        assert edr.telemetry(key, {"info": {**short, "packages_hash": "h1"}})["inventory_needed"]
    finally:
        edr.match_vulns = real
    assert not _q("SELECT 1 FROM edr_endpoints WHERE packages_json IS NOT NULL")


def test_l30_agent_template():
    b = edr.create_build("tpl", server_url="http://127.0.0.1:1")
    ns: dict = {"__name__": "agent"}
    with open(edr.build_path(b["id"]), encoding="utf-8") as f:
        exec(compile(f.read(), "agent", "exec"), ns)
    reads = {"n": 0}

    def packages():
        reads["n"] += 1
        return [{"name": "a", "version": "1"}]
    sent: list = []
    answers = [{"inventory_needed": True}, {"inventory_needed": False}, {}]
    ns["_packages"] = packages
    ns["_walk_fim"] = lambda: {}
    ns["_read_logs"] = lambda s: []
    ns["_rootkit"] = lambda: []
    ns["_save_state"] = lambda s: None
    ns["_req"] = lambda path, data=None, method=None: (sent.append(dict(data["info"])), (200, answers.pop(0)))[1]
    state: dict = {}
    for _ in range(3):
        assert ns["cycle"](state, True) == "ok"
    assert ["packages" in i for i in sent] == [False, True, False]
    assert reads["n"] == 1 and len({i["packages_hash"] for i in sent}) == 1


# ── CAKRA-21: the agent keeps events until the panel has them ─────────────
def _agent(name: str):
    b = edr.create_build(name, server_url="http://127.0.0.1:1")
    ns: dict = {"__name__": "agent"}
    with open(edr.build_path(b["id"]), encoding="utf-8") as f:
        exec(compile(f.read(), "agent", "exec"), ns)
    home = tmpdir(prefix="edr-agent-")
    files: dict = {}
    logs: list = []
    net = {"mode": "ok", "posts": 0}
    ns.update(_packages=lambda: [], _rootkit=lambda: [], _host_id=lambda: name,
              _walk_fim=lambda: dict(files), _pkg_manager_active=lambda: "",
              _read_logs=lambda s: [logs.pop(0) for _ in range(len(logs))],
              _state_path=lambda: home + "/state.json")

    def req(path, data=None, method=None):
        net["posts"] += 1
        if isinstance(net["mode"], int):
            return net["mode"], {}
        if path != "/api/edr/telemetry":
            return 200, {}
        out = edr.telemetry(ns["AGENT_KEY"], json.loads(json.dumps(data)))
        return (0, {}) if net["mode"] == "lost-answer" else (200, out)
    ns["_req"] = req
    return ns, files, logs, net


def _fail_event(n: int) -> dict:
    return {"type": "auth", "action": "fail", "user": "u%d" % n, "src_ip": "203.0.113.%d" % (n % 250),
            "service": "ssh", "ts": time.time()}


def test_agent_keeps_events_while_the_panel_is_down():
    ns, files, logs, net = _agent("down")
    state: dict = {}
    assert ns["cycle"](state, True) == "ok"
    seen = lambda: (_n("SELECT COUNT(*) FROM siem_events WHERE source='edr:%s' AND type='auth'" % host),  # noqa: E731
                    [r["path"] for r in _q("SELECT path FROM edr_fim WHERE endpoint_id=? ORDER BY id", eid)])
    row = _q("SELECT id,hostname FROM edr_endpoints WHERE host_id='down'")[0]
    eid, host = row["id"], row["hostname"]
    t0 = time.time()
    for n, mode in enumerate((0, 429, 503, 502)):
        net["mode"] = mode
        files["/etc/f%d" % n] = {"sha": "a" * 64, "size": 1, "mtime": 1}
        logs.append(_fail_event(n))
        assert ns["cycle"](state, False) == "retry"
        state = ns["_load_state"]()                       # agent restarted
    assert seen() == (0, []) and len(state["queue"]) == 2  # one tried, the rest merged
    t1 = time.time()
    time.sleep(0.05)
    net["mode"] = "lost-answer"                            # stored, but the agent cannot know
    assert ns["cycle"](state, False) == "retry"
    net["mode"] = "ok"
    state = ns["_load_state"]()
    assert ns["cycle"](state, False) == "ok" and not state["queue"]
    assert seen() == (4, ["/etc/f%d" % n for n in range(4)]), seen()
    assert all(t0 <= r["ts"] <= t1 for r in _q("SELECT ts FROM edr_fim WHERE endpoint_id=?", eid))
    assert os.stat(ns["_state_path"]()).st_mode & 0o77 == 0
    net["mode"], net["posts"] = 403, 0                     # revoked: stop, but keep the events
    logs.append(_fail_event(9))
    assert ns["cycle"](state, False) == "auth" and len(ns["_load_state"]()["queue"]) == 1


def test_agent_queue_is_bounded_and_never_stuck():
    ns, files, logs, net = _agent("full")
    ns["_QUEUE_EVENTS"], ns["_BATCH_EVENTS"] = 50, 10
    state: dict = {}
    ns["cycle"](state, True)
    net["mode"] = 0
    for n in range(30):
        logs.extend(_fail_event(n * 5 + k) for k in range(5))
        ns["cycle"](state, False)
    waiting = sum(len(b["events"]) for b in state["queue"])
    assert waiting <= 50 and waiting + state["dropped"] == 150, (waiting, state["dropped"])
    net["mode"], net["posts"] = "ok", 0
    assert ns["cycle"](state, False) == "ok"
    assert net["posts"] <= ns["_SENDS_PER_CYCLE"] and not state["queue"] and state["dropped"] == 0
    assert _n("SELECT COUNT(*) FROM audit WHERE action='EDR_EVENTS_LOST' AND detail LIKE '%%jumlah=%d'" % (150 - waiting)) == 1
    for code, tries in ((413, 1), (500, 5)):               # a batch the panel can never take
        net["mode"] = code
        logs.append(_fail_event(1))
        for left in range(tries - 1, -1, -1):
            ns["cycle"](state, False)
            assert len(state["queue"]) == (1 if left else 0), (code, left)


# ── upgrade ───────────────────────────────────────────────────────────────
def test_migration_is_repeatable():
    n = _n("SELECT COUNT(*) FROM siem_events"), _n("SELECT COUNT(*) FROM siem_detections")
    for mod in INITS:
        mod.init_db()
    assert n == (_n("SELECT COUNT(*) FROM siem_events"), _n("SELECT COUNT(*) FROM siem_detections"))


def main() -> None:
    _boot()
    failed = 0
    only = sys.argv[1:]
    for name, fn in list(globals().items()):
        if not name.startswith("test_") or not callable(fn) or (only and name not in only):
            continue
        try:
            run_case(fn)  # CAKRA-57: drop this case's temp dirs right away
            print("PASS", name)
        except Exception as exc:
            failed += 1
            print("FAIL", name, "->", type(exc).__name__, str(exc)[:600])
    print("\n%d failed" % failed)
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
