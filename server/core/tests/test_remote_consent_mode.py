"""CAKRA-38: remote consent mode per operator role (ask or direct).

Run from the project root:
    python3 -m server.core.tests.test_remote_consent_mode
"""
from __future__ import annotations

import base64
import json
import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import traceback

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-consent-mode-test-")
os.environ["ENABLE_REMOTE_ASSIST"] = "true"
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"  # auth on: roles count

from server.core import auth, events, remote_assist, secure_audit, tenancy  # noqa: E402

PW = "Rahasia#2026x"
UA_NEW = "CakraDlpRemote/2.3.0"
JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 64


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    remote_assist.init_db()
    tenancy.create_tenant("acme")


def _client():
    from starlette.testclient import TestClient
    from server import app as appmod
    return TestClient(appmod.app)


def _head(role: str, tenant: str = "") -> dict:
    name = "cm-%s-%s" % (role, tenant or "default")
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant=tenant)
    return {"Authorization": "Bearer "
            + auth.create_session(auth.get_user_by_username(name))["token"]}


def _audit(action: str) -> list[dict]:
    return [a for a in secure_audit.list_log(500) if a["action"] == action]


def _ws(token: str, ua: str = UA_NEW):
    from server.core.tests.test_remote_assist_ws import _ws as ws
    return ws(_client(), "/ws/dlp/remote/agent",
              headers={"Authorization": "Bearer " + token, "User-Agent": ua})


def _until(ws, *types):
    for _ in range(30):
        m = ws.receive_json()
        if m["type"] in types:
            return m
    raise AssertionError(types)


def _raises(exc, fn, *a, **kw):
    try:
        fn(*a, **kw)
    except exc as e:  # noqa: BLE001
        return e
    raise AssertionError("no %s from %s" % (exc.__name__, fn.__name__))


def _reset(tenant: str = "default") -> None:
    with events.db(write=True) as c:
        c.execute("DELETE FROM remote_consent_modes WHERE tenant_id=?", (tenant,))


# ── the setting ─────────────────────────────────────────────────────────────
def test_default_is_ask_for_every_role() -> None:
    _reset()
    modes = remote_assist.consent_modes("default")["modes"]
    assert set(modes) == set(auth.VALID_ROLES) and set(modes.values()) == {"ask"}, modes
    assert remote_assist.consent_mode_for("superadmin") == "ask"
    assert remote_assist.consent_mode_for("no-such-role") == "ask"


def test_unknown_stored_value_is_ask() -> None:
    with events.db(write=True) as c:
        c.execute("INSERT OR REPLACE INTO remote_consent_modes(tenant_id,role,mode) "
                  "VALUES('default','supervisor','bypass')")
    assert remote_assist.consent_mode_for("supervisor") == "ask"
    assert remote_assist.consent_modes()["modes"]["supervisor"] == "ask"
    for raw in ("", None, "auto", "DIRECTLY", "1", "langsung"):
        assert remote_assist.normalize_mode(raw) == "ask", raw
    _reset()


def test_set_mode_is_validated_and_audited() -> None:
    _reset()
    before = len(_audit("REMOTE_CONSENT_MODE_CHANGED"))
    out = remote_assist.set_consent_mode("supervisor", "direct", "boss")
    assert out == {"ok": True, "role": "supervisor", "mode": "direct", "old": "ask"}, out
    remote_assist.set_consent_mode("supervisor", "ask", "boss")
    rows = _audit("REMOTE_CONSENT_MODE_CHANGED")
    assert len(rows) == before + 2, rows
    details = [r["detail"] for r in rows[:2]]
    assert {"role": "supervisor", "old": "direct", "new": "ask"}.items() <= details[0].items() \
        or {"role": "supervisor", "old": "direct", "new": "ask"}.items() <= details[1].items(), details
    assert all(r["actor"] == "boss" for r in rows[:2])
    for role, mode in (("nobody", "direct"), ("admin", "bypass"), ("admin", ""), ("admin", "auto")):
        _raises(ValueError, remote_assist.set_consent_mode, role, mode, "boss")
    assert len(_audit("REMOTE_CONSENT_MODE_CHANGED")) == before + 2
    assert secure_audit.verify_chain()["ok"] is True


def test_only_admins_change_it_over_http() -> None:
    _reset()
    c = _client()
    for role in ("supervisor", "investigator", "auditor", "operator"):
        r = c.put("/api/dlp/remote/consent-modes", json={"role": role, "mode": "direct"},
                  headers=_head(role))
        assert r.status_code == 403, (role, r.status_code, r.text[:200])
        g = c.get("/api/dlp/remote/consent-modes", headers=_head(role))
        assert g.status_code in (200, 403), (role, g.status_code)
        if g.status_code == 200:
            assert g.json()["can_edit"] is False
    assert set(remote_assist.consent_modes()["modes"].values()) == {"ask"}
    r = c.put("/api/dlp/remote/consent-modes", json={"role": "supervisor", "mode": "direct"},
              headers=_head("admin"))
    assert r.status_code == 200 and r.json()["old"] == "ask", r.text
    g = c.get("/api/dlp/remote/consent-modes", headers=_head("admin")).json()
    assert g["can_edit"] is True and g["modes"]["supervisor"] == "direct"
    assert g["min_python_agent"] == "2.3.0" and "supervisor" in g["session_roles"]
    row = _audit("REMOTE_CONSENT_MODE_CHANGED")[0]
    assert row["actor"] == "cm-admin-default" and row["detail"]["new"] == "direct", row
    r = c.put("/api/dlp/remote/consent-modes", json={"role": "supervisor", "mode": "silent"},
              headers=_head("admin"))
    assert r.status_code == 400
    # a tenant admin changes only their own tenant
    r = c.put("/api/dlp/remote/consent-modes", json={"role": "investigator", "mode": "direct"},
              headers=_head("admin", "acme"))
    assert r.status_code == 200, r.text
    assert remote_assist.consent_mode_for("investigator", "acme") == "direct"
    assert remote_assist.consent_mode_for("investigator", "default") == "ask"
    _reset()
    _reset("acme")


# ── sessions ────────────────────────────────────────────────────────────────
def test_session_takes_the_mode_of_the_role() -> None:
    _reset()
    remote_assist.provision_agent("cm-a", "PC-A", "tester")
    remote_assist.set_consent_mode("supervisor", "direct", "boss")
    s = remote_assist.create_session("sup1", "cm-a", "cek printer", role="supervisor")
    assert s["consent_mode"] == "direct" and s["actor_role"] == "supervisor", s
    remote_assist.terminate(s["id"], "sup1")
    s = remote_assist.create_session("inv1", "cm-a", "cek", role="investigator")
    assert s["consent_mode"] == "ask", s
    remote_assist.terminate(s["id"], "inv1")
    s = remote_assist.create_session("x1", "cm-a", "cek")  # no role known: ask
    assert s["consent_mode"] == "ask", s
    remote_assist.terminate(s["id"], "x1")
    # direct needs a reason
    for purpose in ("", "   ", "ok"):
        e = _raises(ValueError, remote_assist.create_session, "sup1", "cm-a", purpose,
                    role="supervisor")
        assert "alasan" in str(e)
    req = _audit("REMOTE_SESSION_REQUESTED")[0]["detail"]
    assert req["consent_mode"] in ("ask", "direct") and "role" in req
    _reset()


def test_session_mode_over_http_uses_the_callers_role() -> None:
    _reset()
    remote_assist.provision_agent("cm-http", "PC-H", "tester")
    remote_assist.set_consent_mode("supervisor", "direct", "boss")
    c = _client()
    r = c.post("/api/dlp/remote/sessions", json={"agent_id": "cm-http", "purpose": ""},
               headers=_head("supervisor"))
    assert r.status_code == 400 and "alasan" in r.text, r.text
    r = c.post("/api/dlp/remote/sessions", json={"agent_id": "cm-http", "purpose": "cek layar"},
               headers=_head("supervisor"))
    assert r.status_code == 200 and r.json()["consent_mode"] == "direct", r.text
    remote_assist.terminate(r.json()["id"], "x")
    r = c.post("/api/dlp/remote/sessions", json={"agent_id": "cm-http", "purpose": "cek"},
               headers=_head("investigator"))
    assert r.status_code == 200 and r.json()["consent_mode"] == "ask", r.text
    remote_assist.terminate(r.json()["id"], "x")
    _reset()


def test_direct_starts_only_after_the_bar_is_confirmed() -> None:
    _reset()
    tok = remote_assist.provision_agent("cm-d", "PC-D", "tester")["token"]
    remote_assist.set_consent_mode("supervisor", "direct", "boss")
    with _ws(tok) as ws:
        _until(ws, "hello")
        sid = remote_assist.create_session("sup1", "cm-d", "cek printer", role="supervisor")["id"]
        req = _until(ws, "consent_request")
        assert req["mode"] == "direct" and req["purpose"] == "cek printer", req
        # nothing can be asked of the agent before it confirms the bar
        for cmd in ("snapshot", "frame", "processes", "connections", "chat"):
            _raises(ValueError, remote_assist.command, sid, cmd, "sup1", {"text": "x"})
        # an answer without the bar does not open it
        ws.send_json({"type": "consent", "session_id": sid, "decision": "accept", "user": "b"})
        _until(ws, "error")
        s = remote_assist.get_session(sid)
        assert s["status"] == "denied" and s["consent_at"] is None, s
        # an answer that says "ask" does not open it either
        sid = remote_assist.create_session("sup1", "cm-d", "cek printer", role="supervisor")["id"]
        _until(ws, "consent_request")
        ws.send_json({"type": "consent", "session_id": sid, "decision": "accept", "user": "b",
                      "mode": "ask", "indicator": True})
        _until(ws, "error")
        assert remote_assist.get_session(sid)["status"] == "denied"
        # bar confirmed
        sid = remote_assist.create_session("sup1", "cm-d", "cek printer", role="supervisor")["id"]
        _until(ws, "consent_request")
        ws.send_json({"type": "consent", "session_id": sid, "decision": "accept", "user": "budi",
                      "mode": "direct", "indicator": True})
        act = _until(ws, "session_active")
        assert act["mode"] == "direct"
        s = remote_assist.get_session(sid)
        assert s["status"] == "active" and s["indicator_at"] and s["consent_by"] == "budi", s
        cmd = remote_assist.command(sid, "snapshot", "sup1")
        got = _until(ws, "command")
        assert got["cmd"] == "snapshot" and got["cmd_id"] == cmd["cmd_id"]
        kinds = [e["kind"] for e in remote_assist.session_view(sid)["events"]]
        assert kinds.index("indicator_confirmed") < kinds.index("command_sent"), kinds
        ws.send_json({"type": "end", "session_id": sid, "user": "budi", "reason": "cukup"})
        _until(ws, "terminate")
    started = [a for a in _audit("REMOTE_SESSION_DIRECT_STARTED")
               if a["detail"]["session_id"] == sid]
    assert started and started[0]["detail"]["indicator"] is True
    cmds = [a for a in _audit("REMOTE_COMMAND") if a["detail"]["session_id"] == sid]
    assert cmds and cmds[0]["detail"]["consent_mode"] == "direct"
    _reset()


def test_ask_starts_only_after_the_click() -> None:
    _reset()
    tok = remote_assist.provision_agent("cm-ask", "PC-K", "tester")["token"]
    with _ws(tok) as ws:
        _until(ws, "hello")
        sid = remote_assist.create_session("inv1", "cm-ask", "cek", role="investigator")["id"]
        req = _until(ws, "consent_request")
        assert req["mode"] == "ask"
        _raises(ValueError, remote_assist.command, sid, "snapshot", "inv1")
        # an agent claiming direct for an ask session is refused
        ws.send_json({"type": "consent", "session_id": sid, "decision": "accept", "user": "b",
                      "mode": "direct", "indicator": True})
        _until(ws, "error")
        assert remote_assist.get_session(sid)["status"] == "denied"
        sid = remote_assist.create_session("inv1", "cm-ask", "cek", role="investigator")["id"]
        _until(ws, "consent_request")
        ws.send_json({"type": "consent", "session_id": sid, "decision": "accept", "user": "budi",
                      "mode": "ask", "indicator": True})
        assert _until(ws, "session_active")["mode"] == "ask"
        assert remote_assist.get_session(sid)["status"] == "active"
        assert [e for e in remote_assist.session_view(sid)["events"]
                if e["kind"] == "consent_accepted"]
        remote_assist.terminate(sid, "inv1")
    _reset()


def test_pending_after_reconnect_carries_the_mode() -> None:
    _reset()
    tok = remote_assist.provision_agent("cm-p", "PC-P", "tester")["token"]
    remote_assist.set_consent_mode("admin", "direct", "boss")
    sid = remote_assist.create_session("adm", "cm-p", "cek offline", role="admin")["id"]
    with _ws(tok) as ws:
        pending = _until(ws, "hello")["pending"]
        assert [(p["id"], p["mode"]) for p in pending] == [(sid, "direct")], pending
    remote_assist.terminate(sid, "adm")
    _reset()


def test_old_agents_are_refused_in_both_modes() -> None:
    _reset()
    remote_assist.set_consent_mode("supervisor", "direct", "boss")
    for i, ua in enumerate(("CakraDlpRemote/2.2.2", "CakraDlpRemote/2.2.0", "CakraDlpRemote/2.1.1")):
        agent = "cm-old%d" % i
        tok = remote_assist.provision_agent(agent, "PC-O", "tester")["token"]
        with _ws(tok, ua) as ws:
            _until(ws, "hello")
            for role in ("supervisor", "investigator"):
                e = _raises(ValueError, remote_assist.create_session, "op", agent, "cek layar",
                            role=role)
                assert "2.3.0" in str(e), e
            listed = [a for a in remote_assist.list_agents() if a["agent_id"] == agent][0]
            assert listed["outdated_version"] == ua.split("/")[1], listed
        # REST consent from an old agent
        hub = remote_assist.hub()
        sid = remote_assist.create_session("op", agent, "cek layar", role="supervisor")["id"]
        r = _client().post("/api/dlp/remote/sessions/%s/consent" % sid,
                           json={"decision": "accept", "mode": "direct", "indicator": True},
                           headers={"X-Remote-Token": tok, "User-Agent": ua})
        assert r.status_code == 403 and remote_assist.get_session(sid)["status"] == "denied", r.text
        assert not hub.agent_online(agent)
    _reset()


def test_live_view_start_is_audited_once() -> None:
    _reset()
    remote_assist.provision_agent("cm-live", "PC-L", "tester")
    sid = remote_assist.create_session("op", "cm-live", "cek")["id"]
    remote_assist.consent(sid, "accept", "budi")
    for _ in range(4):
        c = remote_assist.command(sid, "frame", "op")
        remote_assist.agent_result(sid, c["cmd_id"], "frame",
                                   data_b64=base64.b64encode(JPEG).decode())
    rows = [a for a in _audit("REMOTE_COMMAND") if a["detail"]["session_id"] == sid]
    assert len(rows) == 1 and rows[0]["detail"]["cmd"] == "frame", rows


def test_state_lists_modes() -> None:
    st = remote_assist.state("default")
    assert st["min_python_agent"] == "2.3.0" and st["consent_modes"]["admin"] in ("ask", "direct")
    assert all("consent_mode" in s for s in st["sessions"])
    json.dumps(st)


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
            print("FAIL", name, "line", traceback.extract_tb(exc.__traceback__)[-1].lineno, "->", exc)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print("ERROR", name, "->", type(exc).__name__, exc)
            traceback.print_exc()
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
