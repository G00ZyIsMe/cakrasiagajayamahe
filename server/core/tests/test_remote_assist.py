"""Remote-assist session manager tests.

Run from the project root:
    python3 -m server.core.tests.test_remote_assist
"""
from __future__ import annotations

import base64
import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-remote-test-")
os.environ["ENABLE_REMOTE_ASSIST"] = "true"
os.environ.setdefault("GARUDA_DEMO_MODE", "1")

from server.core import events, remote_assist, secure_audit  # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    remote_assist.init_db()


try:  # pytest: boot DBs once per module (script mode calls _boot() in main)
    import pytest

    @pytest.fixture(autouse=True, scope="module")
    def _db_boot():
        _boot()
except ImportError:  # pragma: no cover
    pass


def test_agent_provision_and_revoke() -> None:
    out = remote_assist.provision_agent("agent-test", "WS-TEST", "tester")
    assert out["agent_id"] == "agent-test" and out["token"], out
    tok = remote_assist.verify_agent_token(out["token"])
    assert tok and tok["agent_id"] == "agent-test", tok
    assert remote_assist.list_agents()[0]["agent_id"] == "agent-test"
    remote_assist.revoke_agent("agent-test", "tester")
    assert remote_assist.verify_agent_token(out["token"]) is None


def test_consent_snapshot_and_terminate() -> None:
    out = remote_assist.provision_agent("agent-two", "WS-TWO", "tester")
    agent_id = out["agent_id"]
    sess = remote_assist.create_session("tester", agent_id, "cek DLP", "default")
    sid = sess["id"]
    assert sess["status"] == "pending_consent", sess
    assert remote_assist.pending_for_agent(agent_id)[0]["id"] == sid
    accepted = remote_assist.consent(sid, "accept", "budi")
    assert accepted["status"] == "active", accepted
    cmd = remote_assist.command(sid, "snapshot", "tester")
    assert cmd["delivered"] is False, cmd
    assert remote_assist.agent_result(
        sid, cmd["cmd_id"], "snapshot",
        data_b64=base64.b64encode(PNG).decode())["ok"] is True
    view = remote_assist.session_view(sid)
    snap = [e for e in view["events"] if e["kind"] == "snapshot"]
    assert snap and snap[0]["payload"]["bytes"] == len(PNG), view["events"]
    data, mime = remote_assist.artifact(sid, snap[0]["id"])
    assert data == PNG and mime == "image/png"
    assert remote_assist.extend(sid, "tester")["ok"] is True
    assert remote_assist.terminate(sid, "tester")["status"] == "terminated"
    assert secure_audit.verify_chain()["ok"] is True


def test_deny_is_audited() -> None:
    out = remote_assist.provision_agent("agent-deny", "WS-DENY", "tester")
    sess = remote_assist.create_session("tester", out["agent_id"], "deny test", "default")
    sid = sess["id"]
    denied = remote_assist.consent(sid, "deny", "budi")
    assert denied["status"] == "denied", denied
    view = remote_assist.session_view(sid)
    assert any(e["kind"] == "access_denied" for e in view["events"]), view["events"]
    assert any(a["action"] == "REMOTE_SESSION_DENIED"
               for a in secure_audit.list_log(50)), "denial not audited"


def test_commands_and_input_limits() -> None:
    out = remote_assist.provision_agent("agent-cmd", "WS-CMD", "tester")
    sid = remote_assist.create_session("tester", out["agent_id"], "cmd test", "default")["id"]
    remote_assist.consent(sid, "accept", "budi")
    chat = remote_assist.command(sid, "chat", "tester", {"text": "halo"})
    assert chat["delivered"] is False and chat["cmd"] == "chat", chat
    assert remote_assist.agent_result(sid, chat["cmd_id"], "chat")["ok"] is True
    procs = remote_assist.command(sid, "processes", "tester")
    payload = [{"ProcessId": 4, "Name": "explorer", "CommandLine": "secret"}]
    assert remote_assist.agent_result(sid, procs["cmd_id"], "processes",
                                      data=payload)["ok"] is True
    view = remote_assist.session_view(sid)
    proc = [e for e in view["events"] if e["kind"] == "processes"][0]
    raw, mime = remote_assist.artifact(sid, proc["id"])
    assert b"secret" not in raw, raw
    assert b"explorer" in raw and mime == "application/json", (raw, mime)


def test_conn_queue_drops_oldest_frames_never_control() -> None:
    import asyncio
    loop = asyncio.new_event_loop()
    try:
        async def run():
            c = remote_assist._Conn(None, asyncio.get_running_loop())
            n = remote_assist.FRAME_QUEUE_MAX + 5
            for i in range(n):
                c.put({"type": "frame", "i": i, "data_b64": "x" * 10})
                c.put({"type": "session_event", "i": i})
            # every control message survives; only the oldest frames go
            assert len(c.queue.control) == n
            assert len(c.queue.frames) == remote_assist.FRAME_QUEUE_MAX
            assert c.queue.dropped_frames == 5
            got = [c.queue.get_nowait() for _ in range(c.queue.qsize())]
            assert [m["type"] for m in got[:n]] == ["session_event"] * n  # control first
            assert got[n]["i"] == 5 and got[-1]["i"] == n - 1  # newest frames kept
        loop.run_until_complete(run())
    finally:
        loop.close()


def test_hub_reregister_replaces_old_conn() -> None:
    import asyncio
    loop = asyncio.new_event_loop()
    try:
        async def run():
            h = remote_assist.Hub()
            lp = asyncio.get_running_loop()
            c1 = h.register_agent("a1", None, lp)
            c2 = h.register_agent("a1", None, lp)
            await asyncio.sleep(0.05)
            assert c1.queue.get_nowait() is None  # sentinel -> handler closes it
            assert h.publish_agent("a1", {"x": 1}) == 1
            await asyncio.sleep(0.05)
            assert c2.queue.get_nowait() == {"x": 1}
            h.unregister_agent("a1", c1)  # stale unregister must not drop c2
            assert h.agent_online("a1")
        loop.run_until_complete(run())
    finally:
        loop.close()


def test_ws_agent_bad_token_and_cleanup() -> None:
    from starlette.testclient import TestClient
    from starlette.websockets import WebSocketDisconnect
    from server import app as appmod
    client = TestClient(appmod.app)
    # bad token -> accepted, error frame, close 4401
    with client.websocket_connect("/ws/dlp/remote/agent?token=bogus") as ws:
        msg = ws.receive_json()
        assert msg["type"] == "error" and msg["code"] == "invalid_token", msg
        try:
            ws.receive_json()
            raise AssertionError("expected close")
        except WebSocketDisconnect as exc:
            assert exc.code == 4401, exc.code
    # good token -> hello, then disconnect unregisters (sender task reaped)
    out = remote_assist.provision_agent("agent-ws", "WS-WS", "tester")
    from concurrent.futures import CancelledError
    try:  # TestClient cancels the app task on exit; handler cleanup must still run
        with client.websocket_connect("/ws/dlp/remote/agent?token=" + out["token"]) as ws:
            assert ws.receive_json()["type"] == "hello"
            ws.send_json({"type": "ping"})
            assert ws.receive_json()["type"] == "pong"
            assert remote_assist.hub().agent_online("agent-ws")
    except CancelledError:
        pass
    import time as _t
    for _ in range(50):
        if not remote_assist.hub().agent_online("agent-ws"):
            break
        _t.sleep(0.05)
    assert not remote_assist.hub().agent_online("agent-ws")
    # dashboard: unknown session -> error frame + close 4403
    # (demo mode accepts any token, so the 4401 branch is not reachable here)
    with client.websocket_connect("/ws/dlp/remote/xyz?token=nope") as ws:
        assert ws.receive_json()["code"] == "forbidden"
        try:
            ws.receive_json()
            raise AssertionError("expected close")
        except WebSocketDisconnect as exc:
            assert exc.code == 4403, exc.code


def test_ra_executor_used_for_remote_routes() -> None:
    import asyncio
    import threading
    from starlette.testclient import TestClient
    from server import app as appmod

    async def probe():
        return await appmod._ra(lambda: threading.current_thread().name)
    assert asyncio.run(probe()).startswith("ra"), "helper must use the RA pool"

    seen = []
    orig = remote_assist.state

    def spy(*a, **kw):
        seen.append(threading.current_thread().name)
        return orig(*a, **kw)
    remote_assist.state = spy
    try:
        r = TestClient(appmod.app).get("/api/dlp/remote/state",
                                       headers={"Authorization": "Bearer x"})
        assert r.status_code == 200, (r.status_code, r.text[:200])
    finally:
        remote_assist.state = orig
    assert seen and seen[0].startswith("ra"), seen


JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 32


def _audit_count(action: str) -> int:
    return len(secure_audit.list_log(1000, action))


def test_frame_result_not_audited() -> None:
    out = remote_assist.provision_agent("agent-frame", "WS-FRAME", "tester")
    sid = remote_assist.create_session("tester", out["agent_id"], "live", "default")["id"]
    remote_assist.consent(sid, "accept", "budi")
    before_res, before_cmd = _audit_count("REMOTE_RESULT"), _audit_count("REMOTE_COMMAND")
    seq_before = remote_assist.get_session(sid)["last_seq"]
    for _ in range(5):
        cmd = remote_assist.command(sid, "frame", "tester")
        assert remote_assist.agent_result(sid, cmd["cmd_id"], "frame",
                                          data_b64=base64.b64encode(JPEG).decode())["ok"]
    for _ in range(5):  # failing capture loop: at most one persisted error event
        remote_assist.agent_result(sid, "", "frame", error="capture failed")
    assert _audit_count("REMOTE_RESULT") == before_res, "frame wrote REMOTE_RESULT"
    # CAKRA-38: only the start of the live view is audited, not every frame
    assert _audit_count("REMOTE_COMMAND") == before_cmd + 1, "frames wrote REMOTE_COMMAND"
    # one frame error event, plus (CAKRA-30) one "not recorded" note: no recording notice
    assert remote_assist.get_session(sid)["last_seq"] == seq_before + 2
    snap = remote_assist.command(sid, "snapshot", "tester")
    remote_assist.agent_result(sid, snap["cmd_id"], "snapshot",
                               data_b64=base64.b64encode(PNG).decode())
    assert _audit_count("REMOTE_RESULT") == before_res + 1, "snapshot must stay audited"


def test_http_frame_and_polling_skip_sensitive_audit() -> None:
    from starlette.testclient import TestClient
    from server import app as appmod
    out = remote_assist.provision_agent("agent-http", "WS-HTTP", "tester")
    sid = remote_assist.create_session("admin", out["agent_id"], "live", "default")["id"]
    remote_assist.consent(sid, "accept", "budi")
    client = TestClient(appmod.app)
    h = {"Authorization": "Bearer x"}
    base = _audit_count("sensitive_access")
    for _ in range(3):
        r = client.post("/api/dlp/remote/sessions/%s/command" % sid, headers=h,
                        json={"cmd": "frame", "quality": 45})
        assert r.status_code == 200, r.text[:200]
        assert client.get("/api/dlp/remote/sessions/" + sid, headers=h).status_code == 200
        assert client.get("/api/dlp/remote/state", headers=h).status_code == 200
    assert _audit_count("sensitive_access") == base, "frame/polling was audited"
    r = client.post("/api/dlp/remote/sessions/%s/command" % sid, headers=h,
                    json={"cmd": "snapshot"})
    assert r.status_code == 200, r.text[:200]
    assert _audit_count("sensitive_access") == base + 1, "control command must be audited"


def test_bad_cmd_id_rejected_no_path_escape() -> None:
    from pathlib import Path
    out = remote_assist.provision_agent("agent-w21", "WS-W21", "tester")
    sid = remote_assist.create_session("tester", out["agent_id"], "w21", "default")["id"]
    remote_assist.consent(sid, "accept", "budi")
    from server.core import secure_store
    secure_store._load_key()  # key file is created lazily; not part of the check
    root = Path(os.environ["DATA_DIR"])
    before = {p for p in root.rglob("*") if p.is_file()}
    b64 = base64.b64encode(PNG).decode()
    for bad in ("../../x", "..\\..\\x", "a" * 33, "", "0" * 31 + "/"):
        for cmd, kw in (("snapshot", {"data_b64": b64}), ("processes", {"data": []})):
            try:
                remote_assist.agent_result(sid, bad, cmd, **kw)
                raise AssertionError("cmd_id %r accepted for %s" % (bad, cmd))
            except ValueError:
                pass
    # well-formed but never issued (or issued for another command) -> rejected
    procs = remote_assist.command(sid, "processes", "tester")
    for cid, cmd in (("f" * 32, "snapshot"), (procs["cmd_id"], "snapshot")):
        try:
            remote_assist.agent_result(sid, cid, cmd, data_b64=b64)
            raise AssertionError("unissued cmd_id accepted")
        except ValueError:
            pass
    after = {p for p in root.rglob("*") if p.is_file()}
    assert after == before, after - before
    # the issued one still works once, lands inside the session dir, not reusable
    assert remote_assist.agent_result(sid, procs["cmd_id"], "processes", data=[])["ok"]
    new = {p for p in root.rglob("*") if p.is_file()} - before
    sess_dir = (root / "remote" / sid).resolve()
    assert new and all(p.resolve().parent == sess_dir for p in new), new
    assert all(procs["cmd_id"] not in p.name for p in new), new
    try:
        remote_assist.agent_result(sid, procs["cmd_id"], "processes", data=[])
        raise AssertionError("cmd_id replay accepted")
    except ValueError:
        pass
    # frames: bad cmd_id is scrubbed, frame still delivered
    assert remote_assist.agent_result(sid, "../../x", "frame", data_b64=b64)["ok"]


def test_hub_flapping_rejects_duplicate_agent() -> None:
    import asyncio
    loop = asyncio.new_event_loop()
    try:
        async def run():
            h = remote_assist.Hub()
            lp = asyncio.get_running_loop()
            conns = [h.register_agent("dup", None, lp, ip="10.0.0.1")]
            for i in range(remote_assist.REPLACE_MAX):  # 3 replacements: allowed
                conns.append(h.register_agent("dup", None, lp, ip="10.0.0.%d" % (i + 2)))
            assert conns[1].replaced == ["10.0.0.1"], conns[1].replaced
            assert h.duplicate_warning("dup") is None
            try:  # 4th fast replacement -> rejected, existing conn kept
                h.register_agent("dup", None, lp, ip="10.0.0.9")
                raise AssertionError("4th replacement not rejected")
            except remote_assist.DuplicateAgent as exc:
                assert exc.existing_ip == "10.0.0.4", exc.existing_ip
            assert h.agents["dup"] == [conns[-1]]
            await asyncio.sleep(0.05)
            assert conns[-1].queue.empty(), "kept conn must not get the close sentinel"
            assert h.duplicate_warning("dup")["rejected"] == 1
            # window elapsed -> a normal single replacement works again
            h.replacements["dup"] = type(h.replacements["dup"])(
                [t - remote_assist.REPLACE_WINDOW - 1 for t in h.replacements["dup"]])
            h.register_agent("dup", None, lp, ip="10.0.0.5")
        loop.run_until_complete(run())
    finally:
        loop.close()


def test_ws_duplicate_agent_closes_4409() -> None:
    import asyncio
    import time as _t
    from starlette.testclient import TestClient
    from starlette.websockets import WebSocketDisconnect
    from server import app as appmod
    out = remote_assist.provision_agent("agent-dup", "WS-DUP", "tester")
    h = remote_assist.hub()
    dummy_loop = asyncio.new_event_loop()
    existing = remote_assist._Conn(None, dummy_loop, "10.9.9.9")
    try:
        with h.lock:
            h.agents["agent-dup"] = [existing]
            h.replacements["agent-dup"] = remote_assist.deque(
                [_t.time()] * remote_assist.REPLACE_MAX)
        with TestClient(appmod.app).websocket_connect(
                "/ws/dlp/remote/agent?token=" + out["token"]) as ws:
            msg = ws.receive_json()
            assert msg["type"] == "error" and msg["code"] == "duplicate_agent", msg
            try:
                ws.receive_json()
                raise AssertionError("expected close")
            except WebSocketDisconnect as exc:
                assert exc.code == 4409 and "duplicate_agent" in (exc.reason or ""), exc
        assert h.agents["agent-dup"] == [existing]
        agents = {a["agent_id"]: a for a in remote_assist.list_agents()}
        assert agents["agent-dup"]["duplicate_agent_warning"], agents["agent-dup"]
    finally:
        with h.lock:
            h.agents.pop("agent-dup", None)
        dummy_loop.close()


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
