"""CAKRA-6 Remote Assist stability tests (server side).

Run from the project root:
    python3 -m server.core.tests.test_remote_assist_ws
"""
from __future__ import annotations

import asyncio
import base64
import os
import tempfile
import time

os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="garuda-remote-ws-test-")
os.environ["ENABLE_REMOTE_ASSIST"] = "true"
os.environ.setdefault("GARUDA_DEMO_MODE", "1")

from server.core import auth, events, remote_assist, secure_audit  # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 32
BIG_JPEG = b"\xff\xd8\xff\xe0" + os.urandom(100 * 1024)  # > WS_PARSE_OFFLOAD_BYTES


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    remote_assist.init_db()


try:  # pytest: boot DBs once per module (script mode calls _boot() in main)
    import pytest

    @pytest.fixture(autouse=True, scope="module")
    def _db_boot():
        _boot()
except ImportError:  # pragma: no cover
    pass


class _ws:
    """websocket_connect that tolerates TestClient cancelling the app task on
    exit (handler cleanup still runs; see test_ws_agent_bad_token_and_cleanup)."""

    def __init__(self, client, url, **kw):
        self.cm = client.websocket_connect(url, **kw)

    def __enter__(self):
        return self.cm.__enter__()

    def __exit__(self, *exc):
        from concurrent.futures import CancelledError
        try:
            return self.cm.__exit__(*exc)
        except CancelledError:
            return False


def _active_session(agent: str, actor: str = "tester") -> tuple[str, str]:
    out = remote_assist.provision_agent(agent, "WS-" + agent, actor)
    sid = remote_assist.create_session(actor, agent, "test", "default")["id"]
    remote_assist.consent(sid, "accept", "budi")
    return out["token"], sid


def _recv_until(ws, typ: str, limit: int = 20) -> dict:
    for _ in range(limit):
        m = ws.receive_json()
        if m.get("type") == typ:
            return m
    raise AssertionError("no %s message" % typ)


def _expect_close(ws, code: int) -> None:
    from starlette.websockets import WebSocketDisconnect
    try:
        for _ in range(5):
            ws.receive_json()
        raise AssertionError("expected close %d" % code)
    except WebSocketDisconnect as exc:
        assert exc.code == code, (exc.code, exc.reason)


def _wait_offline(agent: str) -> None:
    for _ in range(60):
        if not remote_assist.hub().agent_online(agent):
            return
        time.sleep(0.05)
    raise AssertionError("agent still online")


# ── C1 / W25 ────────────────────────────────────────────────────────────────
def test_jpeg_snapshot_accepted_png_still_works() -> None:
    _, sid = _active_session("agent-jpeg")
    for raw, mime in ((JPEG, "image/jpeg"), (PNG, "image/png")):
        cmd = remote_assist.command(sid, "snapshot", "tester")
        remote_assist.agent_result(sid, cmd["cmd_id"], "snapshot",
                                   data_b64=base64.b64encode(raw).decode())
        snap = [e for e in remote_assist.session_view(sid)["events"]
                if e["kind"] == "snapshot"][-1]
        assert snap["payload"]["mime"] == mime, snap
        data, got = remote_assist.artifact(sid, snap["id"])
        assert data == raw and got == mime
    cmd = remote_assist.command(sid, "snapshot", "tester")
    try:
        remote_assist.agent_result(sid, cmd["cmd_id"], "snapshot",
                                   data_b64=base64.b64encode(b"GIF89a....").decode())
        raise AssertionError("non-image snapshot accepted")
    except ValueError as exc:
        assert "PNG/JPEG" in str(exc)


# ── W33 ─────────────────────────────────────────────────────────────────────
def test_session_view_returns_latest_events_in_order() -> None:
    _, sid = _active_session("agent-many")
    for i in range(remote_assist.MAX_EVENTS + 20):
        remote_assist._event(sid, "note", "tester", {"i": i})
    evs = remote_assist.session_view(sid)["events"]
    assert len(evs) == remote_assist.MAX_EVENTS
    seqs = [e["seq"] for e in evs]
    assert seqs == sorted(seqs), "must stay chronological"
    with events.db() as c:
        last = c.execute("SELECT MAX(seq) FROM session_events WHERE session_id=?",
                         (sid,)).fetchone()[0]
    assert seqs[-1] == last, (seqs[-1], last)


# ── W12 ─────────────────────────────────────────────────────────────────────
def test_agent_token_sliding_expiry_and_revocation() -> None:
    out = remote_assist.provision_agent("agent-slide", "WS-SLIDE", "tester")
    tok = out["token"]
    now = time.time()
    with events.db() as c:  # 10 days left -> slides to ~90 days on use
        c.execute("UPDATE remote_agents SET token_expires_at=? WHERE agent_id=?",
                  (now + 10 * 86400, "agent-slide"))
    v = remote_assist.verify_agent_token(tok)
    assert v and v["token_expires_at"] > now + 89 * 86400, v
    with events.db() as c:
        exp1 = c.execute("SELECT token_expires_at FROM remote_agents WHERE agent_id=?",
                         ("agent-slide",)).fetchone()[0]
    assert remote_assist.verify_agent_token(tok)  # plenty left: no write
    with events.db() as c:
        exp2 = c.execute("SELECT token_expires_at FROM remote_agents WHERE agent_id=?",
                         ("agent-slide",)).fetchone()[0]
    assert exp1 == exp2
    # JWT exp in the past but DB expiry renewed -> still accepted
    old = remote_assist._jwt({"scope": "remote.agent", "agent_id": "agent-slide",
                              "tenant": "default", "iat": int(now - 100 * 86400),
                              "exp": int(now - 10 * 86400), "jti": "x"})
    import hashlib
    with events.db() as c:
        c.execute("UPDATE remote_agents SET token_hash=? WHERE agent_id=?",
                  (hashlib.sha256(old.encode()).hexdigest(), "agent-slide"))
    assert remote_assist.verify_agent_token(old)
    assert remote_assist.verify_agent_token(tok) is None  # replaced hash
    with events.db() as c:  # DB expiry passed -> rejected
        c.execute("UPDATE remote_agents SET token_expires_at=? WHERE agent_id=?",
                  (now - 1, "agent-slide"))
    assert remote_assist.verify_agent_token(old) is None
    with events.db() as c:
        c.execute("UPDATE remote_agents SET token_expires_at=? WHERE agent_id=?",
                  (now + 50 * 86400, "agent-slide"))
    assert remote_assist.verify_agent_token(old)
    remote_assist.revoke_agent("agent-slide", "tester")
    assert remote_assist.verify_agent_token(old) is None
    # tampered signature still rejected
    assert remote_assist.verify_agent_token(old[:-2] + "xx") is None


def test_touch_agent_is_throttled() -> None:
    remote_assist.provision_agent("agent-touch", "WS-T", "tester")
    assert remote_assist.touch_agent("agent-touch", force=True)
    assert not remote_assist.last_seen_due("agent-touch")
    assert remote_assist.touch_agent("agent-touch") is False


# ── W32 ─────────────────────────────────────────────────────────────────────
def test_artifact_retention_skips_active_and_recent_sessions() -> None:
    def with_artifacts(agent):
        _, sid = _active_session(agent)
        remote_assist.command(sid, "chat", "tester", {"text": "halo"})
        cmd = remote_assist.command(sid, "snapshot", "tester")
        remote_assist.agent_result(sid, cmd["cmd_id"], "snapshot",
                                   data_b64=base64.b64encode(JPEG).decode())
        return sid

    old_closed = with_artifacts("agent-ret1")
    recent_closed = with_artifacts("agent-ret2")
    active = with_artifacts("agent-ret3")
    remote_assist.terminate(old_closed, "tester")
    remote_assist.terminate(recent_closed, "tester")
    now = time.time()
    with events.db() as c:
        c.execute("UPDATE remote_sessions SET terminated_at=?, ts=? WHERE id=?",
                  (now - 100 * 86400, now - 100 * 86400, old_closed))
        c.execute("UPDATE remote_sessions SET ts=? WHERE id=?",  # old but still active
                  (now - 200 * 86400, active))

    def files(sid):
        d = remote_assist.ARTIFACT_DIR / sid
        return sorted(p.name for p in d.iterdir()) if d.is_dir() else []

    assert len(files(old_closed)) == 2 and len(files(active)) == 2
    res = remote_assist.purge_artifacts(days=90)
    assert res["sessions"] == 1 and res["files"] == 2, res
    assert files(old_closed) == []
    assert len(files(recent_closed)) == 2 and len(files(active)) == 2
    evs = remote_assist.session_view(old_closed)["events"]
    purged = [e for e in evs if e["payload"].get("artifact_purged_at")]
    assert len(purged) == 2 and not any(e["payload"].get("artifact") for e in evs), evs
    try:
        remote_assist.artifact(old_closed, purged[0]["id"])
        raise AssertionError("purged artifact served")
    except ValueError as exc:
        assert "retensi" in str(exc)
    assert remote_assist.purge_artifacts(days=90)["sessions"] == 0  # idempotent
    assert remote_assist.purge_artifacts(days=0).get("disabled")
    assert any(a["action"] == "REMOTE_ARTIFACTS_PURGED" for a in secure_audit.list_log(50))
    assert secure_audit.verify_chain()["ok"] is True


# ── C5 / W10 + C2 + W28 ─────────────────────────────────────────────────────
def test_command_queued_offline_and_delivered_after_hello() -> None:
    from starlette.testclient import TestClient
    from server import app as appmod
    token, sid = _active_session("agent-queue")
    snap = remote_assist.command(sid, "snapshot", "tester")
    procs = remote_assist.command(sid, "processes", "tester")
    frame = remote_assist.command(sid, "frame", "tester")
    assert snap["delivered"] is False and snap["queued"] is True, snap
    assert procs["queued"] is True
    assert "queued" not in frame and frame["delivered"] is False, frame  # frames never queued
    from concurrent.futures import CancelledError
    try:
        with _ws(TestClient(appmod.app), 
                "/ws/dlp/remote/agent", headers={"Authorization": "Bearer " + token}) as ws:
            assert ws.receive_json()["type"] == "hello"  # C2 header auth
            m1, m2 = ws.receive_json(), ws.receive_json()
            assert (m1["cmd_id"], m2["cmd_id"]) == (snap["cmd_id"], procs["cmd_id"]), (m1, m2)
            # large JPEG result goes through the off-loop parse path (W28)
            ws.send_json({"type": "result", "session_id": sid, "cmd": "snapshot",
                          "cmd_id": snap["cmd_id"],
                          "data_b64": base64.b64encode(BIG_JPEG).decode()})
            ack = ws.receive_json()
            assert ack["type"] == "ack" and ack["session_id"] == sid, ack
            # online now: delivered directly, not queued
            live = remote_assist.command(sid, "connections", "tester")
            assert live["delivered"] is True and "queued" not in live, live
            assert ws.receive_json()["cmd_id"] == live["cmd_id"]
    except CancelledError:
        pass
    _wait_offline("agent-queue")
    assert remote_assist.take_queued("agent-queue") == []
    s = [e for e in remote_assist.session_view(sid)["events"] if e["kind"] == "snapshot"]
    assert s and s[-1]["payload"]["mime"] == "image/jpeg" and \
        s[-1]["payload"]["bytes"] == len(BIG_JPEG), s


def test_queued_commands_dropped_for_closed_or_stale_sessions() -> None:
    _, sid = _active_session("agent-q2")
    remote_assist.command(sid, "processes", "tester")
    remote_assist.terminate(sid, "tester")
    assert remote_assist.take_queued("agent-q2") == []
    _, sid2 = _active_session("agent-q3")
    remote_assist.command(sid2, "processes", "tester")
    with remote_assist._lock:  # age it past the TTL
        remote_assist._cmd_queue[sid2] = remote_assist.deque(
            (ts - remote_assist.ISSUED_CMD_TTL - 1, m)
            for ts, m in remote_assist._cmd_queue[sid2])
    assert remote_assist.take_queued("agent-q3") == []
    for i in range(remote_assist.CMD_QUEUE_PER_SESSION + 5):
        remote_assist.command(sid2, "processes", "tester")
    assert len(remote_assist._cmd_queue[sid2]) == remote_assist.CMD_QUEUE_PER_SESSION


# ── C4 / W17 ────────────────────────────────────────────────────────────────
def test_agent_status_and_session_events_pushed_to_dashboard() -> None:
    from starlette.testclient import TestClient
    from server import app as appmod
    token, sid = _active_session("agent-push", actor="admin")
    client = TestClient(appmod.app)
    from concurrent.futures import CancelledError
    with _ws(client, "/ws/dlp/remote/" + sid) as dash:
        dash.send_json({"type": "auth", "token": "x"})
        view = dash.receive_json()
        assert view["ok"] and view["session"]["id"] == sid
        try:
            with _ws(client, "/ws/dlp/remote/agent?token=" + token) as ag:
                assert ag.receive_json()["type"] == "hello"  # legacy ?token= still works
                st = _recv_until(dash, "agent_status")
                assert st["agent_id"] == "agent-push" and st["online"] is True, st
                assert st["reason"] == "connected" and st["ts"] > 0
                cmd = remote_assist.command(sid, "chat", "admin", {"text": "hi"})
                ev = _recv_until(dash, "session_event")
                assert ev["session_id"] == sid and ev["event"]["kind"] == "chat", ev
                assert ev["event"]["payload"]["artifact_url"].endswith(
                    "/artifacts/%d" % ev["event"]["id"]), ev
                assert ag.receive_json()["cmd_id"] == cmd["cmd_id"]
                ag.send_json({"type": "result", "session_id": sid, "cmd": "chat",
                              "cmd_id": cmd["cmd_id"]})
                assert ag.receive_json()["type"] == "ack"
                ev = _recv_until(dash, "session_event")
                assert ev["event"]["kind"] == "chat_delivered", ev
        except CancelledError:
            pass
        st = _recv_until(dash, "agent_status")
        assert st["online"] is False and st["reason"] == "disconnected", st


def test_frames_pre_serialized_for_dashboards() -> None:
    from starlette.testclient import TestClient
    from server import app as appmod
    _, sid = _active_session("agent-frame", actor="admin")
    with _ws(TestClient(appmod.app), "/ws/dlp/remote/" + sid) as dash:
        dash.send_json({"type": "auth", "token": "x"})
        dash.receive_json()
        cmd = remote_assist.command(sid, "frame", "admin")
        remote_assist.agent_result(sid, cmd["cmd_id"], "frame",
                                   data_b64=base64.b64encode(JPEG).decode())
        fr = _recv_until(dash, "frame")
        assert fr["mime"] == "image/jpeg" and base64.b64decode(fr["data_b64"]) == JPEG


# ── C3 ──────────────────────────────────────────────────────────────────────
def test_dashboard_first_message_auth() -> None:
    from starlette.testclient import TestClient
    from server import app as appmod
    _, sid = _active_session("agent-fma", actor="admin")
    prev_auth, prev_to = auth.AUTH_ENABLED, appmod.WS_DASH_AUTH_TIMEOUT_S
    auth.AUTH_ENABLED = True
    appmod.WS_DASH_AUTH_TIMEOUT_S = 0.3
    try:
        good = auth.create_session(auth.get_user_by_username("admin"))["token"]
        client = TestClient(appmod.app)
        with _ws(client, "/ws/dlp/remote/" + sid) as ws:
            ws.send_json({"type": "auth", "token": good})
            view = ws.receive_json()
            assert view["ok"] and view["session"]["id"] == sid, view
        for first in ({"type": "auth", "token": "bogus"}, {"type": "hello"}, None):
            with _ws(client, "/ws/dlp/remote/" + sid) as ws:
                if first is not None:
                    ws.send_json(first)
                m = ws.receive_json()  # None -> timeout path
                assert m["type"] == "error" and m["code"] == "invalid_token", (first, m)
                _expect_close(ws, 4401)
        with _ws(client, "/ws/dlp/remote/%s?token=%s" % (sid, good)) as ws:  # T10: ignored
            assert ws.receive_json()["code"] == "invalid_token"
            _expect_close(ws, 4401)
    finally:
        auth.AUTH_ENABLED = prev_auth
        appmod.WS_DASH_AUTH_TIMEOUT_S = prev_to


def test_agent_bad_header_token_rejected() -> None:
    from starlette.testclient import TestClient
    from server import app as appmod
    with _ws(TestClient(appmod.app), 
            "/ws/dlp/remote/agent", headers={"Authorization": "Bearer nope"}) as ws:
        assert ws.receive_json()["code"] == "invalid_token"
        _expect_close(ws, 4401)
    with _ws(TestClient(appmod.app), "/ws/dlp/remote/agent") as ws:
        assert ws.receive_json()["code"] == "invalid_token"
        _expect_close(ws, 4401)


# ── W27 ─────────────────────────────────────────────────────────────────────
def test_queue_byte_bound_and_control_overflow() -> None:
    loop = asyncio.new_event_loop()
    try:
        async def run():
            c = remote_assist._Conn(None, asyncio.get_running_loop())
            big = "x" * (remote_assist.FRAME_QUEUE_BYTES // 2)
            for i in range(4):
                c.put({"type": "frame", "i": i, "data_b64": big})
            assert len(c.queue.frames) == 1 and c.queue.frames[0][0]["i"] == 3
            assert c.queue.frame_bytes <= remote_assist.FRAME_QUEUE_BYTES
            c.put('{"type":"frame","i":9,"data_b64":"' + big + '"}')  # pre-serialized
            assert len(c.queue.frames) == 1 and isinstance(c.queue.frames[0][0], str)
            for i in range(remote_assist.CONTROL_QUEUE_MAX + 3):
                c.put({"type": "session_event", "i": i})
            assert list(c.queue.control) == [remote_assist.CLOSE_OVERFLOW]
            assert c.queue.get_nowait() == remote_assist.CLOSE_OVERFLOW
            assert isinstance(c.queue.get_nowait(), str)  # then the remaining frame
            assert c.queue.empty()
            # get() wakes up on a later put
            t = asyncio.ensure_future(c.queue.get())
            await asyncio.sleep(0.01)
            assert not t.done()
            c.put({"type": "agent_status"})
            assert (await asyncio.wait_for(t, 1))["type"] == "agent_status"
        loop.run_until_complete(run())
    finally:
        loop.close()


def test_state_reports_connection_stats() -> None:
    st = remote_assist.state()
    assert set(st["connections"]) >= {"agents_online", "agent_sockets", "dashboard_sockets"}


# ── CAKRA-9: computer name ──────────────────────────────────────────────────
def _host(agent: str) -> str:
    return next(a["host"] for a in remote_assist.list_agents() if a["agent_id"] == agent)


def test_agent_reports_its_computer_name() -> None:
    from starlette.testclient import TestClient
    from server import app as appmod
    out = remote_assist.provision_agent("agent-name", "salah-ketik", "tester")
    auth_h = {"Authorization": "Bearer " + out["token"]}

    def connect(extra: dict) -> None:
        with _ws(TestClient(appmod.app), "/ws/dlp/remote/agent",
                 headers={**auth_h, **extra}) as ws:
            assert ws.receive_json()["type"] == "hello"
            time.sleep(0.3)
        _wait_offline("agent-name")

    connect({"X-Cakra-Host": "LAPTOP-VCI872R0"})
    assert _host("agent-name") == "LAPTOP-VCI872R0"
    connect({})  # older agents do not send the header
    assert _host("agent-name") == "LAPTOP-VCI872R0"
    connect({"X-Cakra-Host": "%3Cimg%20src%3Dx%3E"})
    assert _host("agent-name") == "LAPTOP-VCI872R0"
    sid = remote_assist.create_session("namer", "agent-name", "t")["id"]
    assert remote_assist.session_view(sid)["session"]["host"] == "LAPTOP-VCI872R0"


def test_rotating_a_token_keeps_the_name_and_tenant() -> None:
    remote_assist.provision_agent("agent-rot", "HTSI", "tester")
    remote_assist.provision_agent("agent-rot", "", "tester")
    assert _host("agent-rot") == "HTSI"
    try:
        remote_assist.provision_agent("agent-rot", "HTSI", "tester", "tenant-b")
        raise AssertionError("token of another tenant replaced")
    except ValueError:
        pass
    remote_assist.revoke_agent("agent-rot", "tester")
    remote_assist.provision_agent("agent-rot", "HTSI", "tester", "tenant-b")


def test_known_hosts_come_from_endpoint_events() -> None:
    from server.core import siem
    siem.init_db()
    now = time.time()
    with events.db() as c:
        for ts, typ, host, tenant in ((now, "dlp_endpoint", "PC-A", "default"),
                                      (now - 5, "dlp_endpoint", "PC-A", "default"),
                                      (now, "dlp_endpoint", "PC-B", "tenant-b"),
                                      (now, "dlp_email", "MAIL", "default"),
                                      (now, "dlp_endpoint", "", "default")):
            c.execute("INSERT INTO siem_events(ts,type,host,tenant_id) VALUES(?,?,?,?)",
                      (ts, typ, host, tenant))
    assert [h["host"] for h in remote_assist.known_hosts("default")] == ["PC-A"]
    assert len(remote_assist.known_hosts()) == 2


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
