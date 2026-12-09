"""Remote-assist session manager tests.

Run from the project root:
    python3 -m server.core.tests.test_remote_assist
"""
from __future__ import annotations

import base64
import os
import tempfile

os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="garuda-remote-test-")
os.environ["ENABLE_REMOTE_ASSIST"] = "true"

from server.core import events, remote_assist, secure_audit  # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    remote_assist.init_db()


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
