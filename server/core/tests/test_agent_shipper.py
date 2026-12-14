"""CAKRA-39 stability: the Python agent's shipper queue and the scan limits.

Run from the project root:
    python3 -m server.core.tests.test_agent_shipper
No server, no network: the shipper's HTTP call is replaced by a fake panel.
"""
from __future__ import annotations

import json
import os
import sys
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import threading
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
AGENT = ROOT / "agent" / "python"
sys.path.insert(0, str(AGENT))

import cakra_shipper  # noqa: E402
import scan_limits  # noqa: E402

TMP = Path(tmpdir(prefix="py-shipper-"))
_N = iter(range(10**6))


class Panel:
    """Fake /api/dlp/ingest. `up=False` answers like an unreachable panel."""

    def __init__(self):
        self.up = True
        self.status = None          # forced HTTP status when not None
        self.retry_after = None
        self.reject = set()         # event_ids answered with 400
        self.bodies = []
        self.calls = 0
        self.stored = {}            # event_id -> times stored (server dedup)

    def attach(self, shp):
        def req(method, path, payload=None, timeout=None):
            self.calls += 1
            if not self.up:
                return False, 0, "connection refused"
            if self.status is not None:
                shp._retry_after = self.retry_after
                return False, self.status, "busy"
            ids = [e["event_id"] for e in payload["events"]]
            if self.reject & set(ids):
                return False, 400, "bad event"
            self.bodies.append(json.loads(json.dumps(payload)))
            for i in ids:
                self.stored[i] = self.stored.get(i, 0) + 1
            return True, 200, "{}"
        shp._request = req
        return shp

    def sent_ids(self):
        return [e["event_id"] for b in self.bodies for e in b["events"]]


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def _state() -> str:
    d = TMP / ("s%d" % next(_N))
    d.mkdir()
    return str(d)


def _shipper(state, panel=None, clock=None, **cfg):
    shp = cakra_shipper.CakraShipper({"panel_url": "", "dlp_token": "", **cfg}, state,
                                     log_fn=lambda *a: None)
    shp.now = clock or Clock()
    shp.rng.seed(7)
    if panel is not None:
        panel.attach(shp)
    return shp


def _ev(n, **kw):
    ev = {"ts": 1_800_000_000 + n, "policy": "p", "path": "C:\\data\\f%d.csv" % n,
          "data_class": "PII", "evidence": "nik:3201****0001"}
    ev.update(kw)
    return ev


# ── queue ───────────────────────────────────────────────────────────────────
def test_queue_survives_restart() -> None:
    state, panel = _state(), Panel()
    panel.up = False
    shp = _shipper(state, panel)
    for n in range(3):
        assert shp.enqueue(_ev(n))
    assert not shp.flush() and shp.queue_size() == 3
    # agent restarts while the panel is still down: nothing is lost
    again = _shipper(state, panel)
    assert again.queue_size() == 3
    assert again.backoff_remaining() > 0, "backoff survives the restart"
    panel.up = True
    assert again.flush(force=True) and again.queue_size() == 0
    assert len(panel.sent_ids()) == 3 and len(set(panel.sent_ids())) == 3


def test_queue_cap_drops_oldest_and_counts() -> None:
    state, panel = _state(), Panel()
    panel.up = False
    shp = _shipper(state, panel, queue_max_events=3)
    for n in range(5):
        shp.enqueue(_ev(n))
    assert shp.queue_size() == 3 and shp.dropped == 2, (shp.queue_size(), shp.dropped)
    again = _shipper(state, panel, queue_max_events=3)
    assert again.dropped == 2, "drop counter is persisted"
    panel.up = True
    assert again.flush(force=True)
    paths = [e["path"] for b in panel.bodies for e in b["events"]]
    assert paths == ["C:\\data\\f2.csv", "C:\\data\\f3.csv", "C:\\data\\f4.csv"], paths


def test_queue_size_cap_in_mb() -> None:
    state = _state()
    shp = _shipper(state, queue_max_mb=0)  # every append is over the limit
    for n in range(4):
        shp.enqueue(_ev(n))
    assert shp.queue_size() <= 1 and shp.dropped >= 3, (shp.queue_size(), shp.dropped)


# ── backoff ─────────────────────────────────────────────────────────────────
def test_backoff_schedule_doubles_with_jitter_and_cap() -> None:
    class Fixed:
        def __init__(self, v):
            self.v = v

        def random(self):
            return self.v
    top = [cakra_shipper.backoff_delay(n, rng=Fixed(1.0)) for n in range(1, 11)]
    assert top == [5, 10, 20, 40, 80, 160, 320, 640, 900, 900], top
    low = [cakra_shipper.backoff_delay(n, rng=Fixed(0.0)) for n in (1, 2, 9)]
    assert low == [2.5, 5, 450], low
    assert cakra_shipper.backoff_delay(10**6, rng=Fixed(1.0)) == 900


def test_flush_waits_out_the_backoff() -> None:
    state, panel, clock = _state(), Panel(), Clock()
    panel.up = False
    shp = _shipper(state, panel, clock)
    shp.enqueue(_ev(1))
    waits = []
    for _ in range(4):
        assert not shp.flush()
        waits.append(shp.backoff_remaining())
        calls = panel.calls
        assert not shp.flush() and panel.calls == calls, "no connection during backoff"
        clock.t += waits[-1] + 0.1
    assert [round(w / b, 3) >= 0.5 and w <= b for w, b in zip(waits, (5, 10, 20, 40))] \
        == [True] * 4, waits
    assert waits[0] < waits[1] < waits[2] < waits[3], waits
    panel.up = True
    assert shp.flush() and shp.state["failures"] == 0 and shp.backoff_remaining() == 0


def test_retry_after_is_honoured() -> None:
    state, panel, clock = _state(), Panel(), Clock()
    panel.status, panel.retry_after = 429, 120
    shp = _shipper(state, panel, clock)
    shp.enqueue(_ev(1))
    assert not shp.flush()
    assert 120 <= shp.backoff_remaining() <= 121, shp.backoff_remaining()
    panel.retry_after = 99999  # capped at one hour
    clock.t += 121
    assert not shp.flush() and shp.backoff_remaining() == 3600
    assert cakra_shipper.parse_retry_after("30") == 30
    assert cakra_shipper.parse_retry_after("soon") is None
    date = time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime(time.time() + 60))
    assert 50 <= cakra_shipper.parse_retry_after(date) <= 61


# ── idempotency ─────────────────────────────────────────────────────────────
def test_fallback_event_id_is_stable() -> None:
    a = cakra_shipper.event_id_of({"b": 1, "a": [1, 2]})
    b = cakra_shipper.event_id_of({"a": [1, 2], "b": 1, "event_id": "x"})
    assert a == b and len(a) == 64 and int(a, 16) >= 0
    shp = _shipper(_state())
    shp.enqueue({"ts": 1, "policy": "p"})
    ev = json.loads(open(shp.queue_path, encoding="utf-8").read())
    assert ev["event_id"] == cakra_shipper.event_id_of(ev)


def test_given_event_id_is_kept_and_not_queued_twice() -> None:
    state, panel = _state(), Panel()
    panel.up = False
    shp = _shipper(state, panel)
    assert shp.enqueue(_ev(1, event_id="a" * 64))
    assert not shp.enqueue(_ev(2, event_id="a" * 64)), "same id already queued"
    assert shp.queue_size() == 1


def test_acked_event_never_sent_again_across_restart() -> None:
    state, panel = _state(), Panel()
    shp = _shipper(state, panel)
    shp.enqueue(_ev(1, event_id="1" * 64))
    shp.enqueue(_ev(2, event_id="2" * 64))
    lines = open(shp.queue_path, encoding="utf-8").read()
    assert shp.flush() and sorted(panel.sent_ids()) == ["1" * 64, "2" * 64]
    # crash after the panel acknowledged, before the queue was rewritten
    with open(shp.queue_path, "w", encoding="utf-8") as f:
        f.write(lines)
    again = _shipper(state, panel)
    assert again.queue_size() == 0, "acknowledged events are dropped at start"
    assert not again.enqueue(_ev(1, event_id="1" * 64)), "acknowledged id is refused"
    # even when it slips into the file some other way, flush skips it
    with open(again.queue_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(_ev(9, event_id="2" * 64)) + "\n")
    assert again.flush() and len(panel.sent_ids()) == 2
    assert all(v == 1 for v in panel.stored.values()), panel.stored


def test_resend_after_timeout_is_safe() -> None:
    """The panel stored the batch but the answer was lost: the agent resends,
    with the same event_id, which the server dedups."""
    state, panel = _state(), Panel()
    shp = _shipper(state, panel)
    shp.enqueue(_ev(1, event_id="c" * 64))
    real = shp._request

    def lost_answer(method, path, payload=None, timeout=None):
        real(method, path, payload=payload, timeout=timeout)
        return False, 0, "timed out"
    shp._request = lost_answer
    assert not shp.flush()
    shp._request = real
    assert shp.flush(force=True)
    assert panel.sent_ids() == ["c" * 64, "c" * 64], "same id both times"


def test_offline_then_online_flushes_everything_once() -> None:
    state, panel, clock = _state(), Panel(), Clock()
    panel.up = False
    shp = _shipper(state, panel, clock)
    for n in range(450):
        shp.enqueue(_ev(n))
        if n % 50 == 0:
            shp.flush()  # scanning continues while the panel is down
    assert shp.queue_size() == 450
    panel.up = True
    clock.t += 3600
    assert shp.flush(batch=200) and shp.queue_size() == 0
    assert [len(b["events"]) for b in panel.bodies] == [200, 200, 50]
    assert len(set(panel.sent_ids())) == 450


def test_rejected_event_is_isolated_and_dropped() -> None:
    state, panel = _state(), Panel()
    shp = _shipper(state, panel)
    for n in range(5):
        shp.enqueue(_ev(n, event_id=("%d" % n) * 64))
    panel.reject = {"3" * 64}
    assert shp.flush() and shp.queue_size() == 0
    assert sorted(set(panel.sent_ids())) == ["0" * 64, "1" * 64, "2" * 64, "4" * 64]
    assert shp.state["rejected"] == 1 and shp.state["failures"] == 0


def test_shipper_errors_fail_open() -> None:
    shp = _shipper(_state())

    def boom(*a, **k):
        raise RuntimeError("socket exploded")
    shp._request = boom
    shp.enqueue(_ev(1))
    assert shp.flush() is False and shp.queue_size() == 1


# ── decision_stats ──────────────────────────────────────────────────────────
def test_decision_stats_merge() -> None:
    a = {"window_start": 100, "window_end": 200, "counts": {"NO_MATCH": 5, "DUP_HASH": 1},
         "samples": [{"reason_codes": ["NO_MATCH"], "ext": ".pdf"}] * 15}
    b = {"window_start": 150, "window_end": 300, "counts": {"NO_MATCH": 2, "bad code!": 9,
                                                            "file_timeout": 1},
         "samples": [{"reason_codes": ["FILE_TIMEOUT"], "ext": ".xlsx"}] * 10}
    m = cakra_shipper.merge_decision_stats(a, b)
    assert m["window_start"] == 100 and m["window_end"] == 300, m
    assert m["counts"] == {"NO_MATCH": 7, "DUP_HASH": 1, "FILE_TIMEOUT": 1}, m["counts"]
    assert len(m["samples"]) == 20 and m["samples"][-1]["ext"] == ".xlsx"
    assert cakra_shipper.merge_decision_stats(None, {"counts": {}}) is None


def test_decision_stats_ride_with_next_batch() -> None:
    state, panel, clock = _state(), Panel(), Clock()
    panel.up = False
    shp = _shipper(state, panel, clock)
    shp.set_decision_stats({"window_start": 1, "window_end": 2, "counts": {"NO_MATCH": 3}})
    shp.enqueue(_ev(1))
    assert not shp.flush()
    shp.add_decision_stats({"window_start": 2, "window_end": 3, "counts": {"NO_MATCH": 1}})
    again = _shipper(state, panel, clock)  # pending stats survive a restart
    assert again.state["stats"]["counts"] == {"NO_MATCH": 4}, again.state["stats"]
    panel.up = True
    assert again.flush(force=True)
    assert panel.bodies[0]["decision_stats"]["counts"] == {"NO_MATCH": 4}
    assert again.state["stats"] is None
    again.enqueue(_ev(2))
    assert again.flush() and "decision_stats" not in panel.bodies[-1]


def test_decision_stats_alone_after_interval() -> None:
    state, panel, clock = _state(), Panel(), Clock()
    shp = _shipper(state, panel, clock)
    shp.add_decision_stats({"counts": {"SCORE_LT_090": 2}})
    panel.status = 400  # an old server: a body without events is refused
    assert shp.flush() and shp.state["stats"]["counts"] == {"SCORE_LT_090": 2}
    assert shp.backoff_remaining() == 0, "a refused stats-only body is no outage"
    calls = panel.calls
    assert shp.flush() and panel.calls == calls, "waits stats_flush_seconds"
    panel.status = None
    clock.t += 901
    assert shp.flush() and panel.bodies[-1]["events"] == []
    assert panel.bodies[-1]["decision_stats"]["counts"] == {"SCORE_LT_090": 2}
    assert shp.state["stats"] is None


# ── scan limits ─────────────────────────────────────────────────────────────
def test_run_with_timeout() -> None:
    assert scan_limits.run_with_timeout(lambda x: x * 2, 1, 21) == 42
    try:
        scan_limits.run_with_timeout(lambda: 1 / 0, 1)
        raise AssertionError("error not raised")
    except ZeroDivisionError:
        pass
    gate = threading.Event()
    start = time.monotonic()
    try:
        scan_limits.run_with_timeout(gate.wait, 0.2, 30)
        raise AssertionError("no timeout")
    except scan_limits.ScanTimeout as e:
        assert e.reason == "FILE_TIMEOUT"
    assert time.monotonic() - start < 2, "the caller is not held by the stuck read"
    assert scan_limits.run_with_timeout(lambda: "no limit", 0) == "no limit"
    # stuck readers pile up: past the cap new work is refused at once
    for _ in range(scan_limits.MAX_ABANDONED):
        try:
            scan_limits.run_with_timeout(gate.wait, 0.05, 30)
        except scan_limits.ScanTimeout:
            pass
    ran = []
    try:
        scan_limits.run_with_timeout(lambda: ran.append(1), 5)
        raise AssertionError("not refused")
    except scan_limits.ScanTimeout:
        pass
    assert not ran
    gate.set()
    deadline = time.monotonic() + 5
    while scan_limits.abandoned_count() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert scan_limits.run_with_timeout(lambda: "free again", 1) == "free again"


def test_throttle() -> None:
    wall, cpu, slept = [0.0], [0.0], []

    def sleep(s):
        slept.append(s)
        wall[0] += s
    t = scan_limits.Throttle(25, window=5.0, max_sleep=2.0, clock=lambda: wall[0],
                             cpu_clock=lambda: cpu[0], sleep=sleep)
    # 0.1 s CPU in 1 s wall = 10 %: under the limit
    wall[0], cpu[0] = 1.0, 0.1
    assert t.tick() == 0.0
    # 0.5 s CPU in 1.2 s wall: needs 2.0 s wall for 25 %, sleeps 0.8 s
    wall[0], cpu[0] = 1.2, 0.5
    assert abs(t.tick() - 0.8) < 1e-9, slept
    # way over: one pause is capped at max_sleep
    cpu[0] = 3.0
    assert t.tick() == 2.0
    # a fully busy scanner stays near 25 % over time
    t = scan_limits.Throttle(25, window=1000, max_sleep=2.0, clock=lambda: wall[0],
                             cpu_clock=lambda: cpu[0], sleep=sleep)
    w0, c0 = wall[0], cpu[0]
    for _ in range(200):
        wall[0] += 0.05
        cpu[0] += 0.05
        t.tick()
    share = (cpu[0] - c0) / (wall[0] - w0)
    assert 0.2 <= share <= 0.26, share
    t.set_limit("bad")
    assert t.pct == 25.0
    t.set_limit(100)
    assert t.tick() == 0.0
    broken = scan_limits.Throttle(25)
    broken.cpu_clock = lambda: 1 / 0
    assert broken.tick() == 0.0, "a broken clock never stops the scan"
    assert scan_limits.lower_priority() in (True, False)


def test_agent_skips_slow_file_with_file_timeout() -> None:
    import dlp_agent
    d = TMP / ("pc%d" % next(_N))
    docs = d / "Documents"
    docs.mkdir(parents=True)
    cfg = json.loads((AGENT / "dlp_config.json").read_text("utf-8"))
    cfg.update({"scan_paths": [str(docs)], "watch_paths": [str(docs)], "cloud_paths": [],
                "network_paths": [], "agent_state_dir": str(d / "state"),
                "panel_url": "", "dlp_token": "", "per_file_timeout_seconds": 1,
                "actions_config": {"quarantine_dir": str(d / "q"), "encrypted_dir": str(d / "e"),
                                   "log_db_path": str(d / "log.db"), "report_dir": str(d / "r")}})
    (d / "config.json").write_text(json.dumps(cfg), "utf-8")
    (docs / "slow.csv").write_text("nama,nik\nBudi,3201011505900001\n", "utf-8")
    (docs / "fast.csv").write_text("nama,nik\nAni,3273024107850002\n", "utf-8")
    agent = dlp_agent.DLPAgent(config_path=str(d / "config.json"))
    try:
        v = agent.vectors
        v["removable"].list_drives = lambda: []
        v["clipboard"].get_text = lambda: None
        v["clipboard"].get_files = lambda: []
        v["print"].jobs = lambda: []
        v["cloud"].roots = lambda: []
        v["network"].roots = lambda: []
        real = agent._extract
        release = threading.Event()

        def extract(path):
            if path.endswith("slow.csv"):
                release.wait(20)
            return real(path)
        agent._extract = extract
        agent.shipper._request = lambda *a, **k: (True, 200, "{}")
        cands = [("local", {"path": str(docs / n), "dest_type": "local",
                            "destination": str(docs), "policy": "p"})
                 for n in ("slow.csv", "fast.csv")]
        start = time.monotonic()
        try:
            agent._inspect(cands[0][1])
            raise AssertionError("slow file must time out")
        except scan_limits.ScanTimeout as e:
            assert e.reason == "FILE_TIMEOUT"   # run_endpoint records it, fail open
        fast = agent._inspect(cands[1][1])
        assert time.monotonic() - start < 5
        assert fast and fast["verdict"], fast

        def broken(path):
            raise OSError("reader crashed")
        agent._extract = broken
        (docs / "other.csv").write_text("x", "utf-8")
        agent.config["fail_mode"] = {"default": "open"}
        s = agent.run_endpoint(ship=False, paths=[str(docs / "other.csv")])
        assert s["hits"] == 0, s   # the error is recorded, not raised
        assert agent.fail_code("local") == "SCAN_ERROR_FAIL_OPEN"
        release.set()
    finally:
        agent.close()


def main() -> int:
    failed = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print("PASS", name)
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
