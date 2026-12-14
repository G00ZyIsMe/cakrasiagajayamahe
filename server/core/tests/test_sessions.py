"""CAKRA-13: revocation of open connections (T3), login limiter (T4), refresh
rotation (T6), session revocation on user changes (T9), tokens in URLs (T10)
and server-side session cookies with a CSRF check (T11).

Run from the project root:
    python3 -m server.core.tests.test_sessions
"""
from __future__ import annotations

import asyncio
import os
import sqlite3
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import threading
import time
from concurrent.futures import ThreadPoolExecutor

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-sessions-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ["CAKRA_LEGACY_MODULES"] = "1"  # CAKRA-43: this test calls legacy module APIs
os.environ["ENABLE_REMOTE_ASSIST"] = "true"

from fastapi import HTTPException  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import auth, dlp, events, remote_assist, secure_audit, siem, web_session  # noqa: E402

PW = "Sesi#2026-kuat"
CSRF = {"X-Cakra-CSRF": "1"}
HTTPS = {"X-Forwarded-Proto": "https"}


def _boot() -> None:
    for mod in (events, secure_audit, siem, auth, dlp, remote_assist):
        mod.init_db()
    auth.ensure_superadmin()
    web_session.WATCH_POLL_S = 0.05


def _client(**kw) -> TestClient:
    return TestClient(webapp.app, **kw)


def _rows(sql: str, *args) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def _user(name: str, role: str = "operator") -> dict:
    return auth.get_user_by_username(name) or auth.get_user_by_id(
        auth.create_user(name, PW, role=role, actor="admin")["id"])


def _status(fn, *args, **kw) -> int:
    try:
        fn(*args, **kw)
    except HTTPException as exc:
        return exc.status_code
    return 200


def _fresh_limits() -> None:
    auth._login_lim.hits.clear()
    auth._account_lim.hits.clear()


def _mfa(name: str) -> str:
    """Strict login (CAKRA-22) asks admins for a TOTP code. Enrol the account once and
    give a fresh code. Each code is accepted once per 30 s step, so the test forgets
    the last used step to log in again within the same step (test database only)."""
    user = auth.get_user_by_username(name)
    if user["role"] not in auth.MFA_ROLES and not user.get("mfa_enabled"):
        return ""
    with events.db() as c:
        c.execute("UPDATE users SET mfa_secret=COALESCE(mfa_secret, ?), mfa_last_step=NULL "
                  "WHERE id=?", (auth.totp_secret(), user["id"]))
    return auth.totp_code(auth.get_user_by_username(name)["mfa_secret"])


def _login(c: TestClient, name: str = "admin", pw: str = "TestAdmin#2026", **headers):
    _fresh_limits()
    r = c.post("/api/login", json={"username": name, "password": pw, "mfa_code": _mfa(name)},
               headers={**CSRF, **headers})
    assert r.status_code == 200, r.text
    return r


# ── T6 ────────────────────────────────────────────────────────────────────
def test_t6_parallel_refresh_gives_one_session() -> None:
    user = _user("t6par")
    first = auth.create_session(user)
    with ThreadPoolExecutor(8) as pool:
        out = list(pool.map(lambda _: auth.refresh_session(first["refresh_token"]), range(8)))
    assert len({o["jti"] for o in out}) == 1 and len({o["refresh_token"] for o in out}) == 1
    assert all(auth.validate_token(o["token"]) for o in out)
    assert not auth.validate_token(first["token"])
    assert len(auth.list_sessions(user["id"])) == 1
    second = auth.refresh_session(out[0]["refresh_token"])
    # a slow tab with the first token still catches up, two rotations later
    assert auth.refresh_session(first["refresh_token"])["jti"] == second["jti"]


def test_t6_late_reuse_ends_that_login_only() -> None:
    user = _user("t6reuse")
    other = auth.create_session(user)
    first = auth.create_session(user)
    second = auth.refresh_session(first["refresh_token"])
    with events.db() as c:
        c.execute("UPDATE sessions SET rotated_at=rotated_at-60 WHERE token_jti=?", (first["jti"],))
    assert _status(auth.refresh_session, first["refresh_token"]) == 401
    assert not auth.validate_token(second["token"])
    assert _status(auth.refresh_session, second["refresh_token"]) == 401
    assert auth.validate_token(other["token"])
    for _ in range(3):
        _status(auth.refresh_session, first["refresh_token"])
    assert len(_rows("SELECT 1 FROM audit_log WHERE action='refresh_reuse' AND actor='t6reuse'")) == 1


def test_t6_logout_is_final_even_inside_the_grace_window() -> None:
    first = auth.create_session(_user("t6out"))
    second = auth.refresh_session(first["refresh_token"])
    auth.revoke_session(second["token"])
    assert _status(auth.refresh_session, first["refresh_token"]) == 401
    assert _status(auth.refresh_session, second["refresh_token"]) == 401


def test_old_database_is_migrated_and_sessions_survive() -> None:
    user = _user("oldsess")
    s = auth.create_session(user)
    with events.db() as c:
        c.execute("DROP INDEX idx_sessions_family")
        c.execute("ALTER TABLE sessions DROP COLUMN family")
        c.execute("ALTER TABLE sessions DROP COLUMN rotated_at")
    auth.init_db()
    auth.init_db()
    assert auth.validate_token(s["token"]) and auth.session_alive(auth.session_ref(s["token"]))
    assert auth.validate_token(auth.refresh_session(s["refresh_token"])["token"])


# ── T9 ────────────────────────────────────────────────────────────────────
def test_t9_user_changes_end_sessions() -> None:
    user = _user("t9user")
    for change in ({"password": PW + "x"}, {"role": "auditor"}, {"is_active": False}):
        auth.update_user(user["id"], is_active=True, actor="admin")
        s = auth.create_session(auth.get_user_by_id(user["id"]))
        auth.update_user(user["id"], actor="admin", **change)
        assert not auth.validate_token(s["token"]), change
        assert _status(auth.refresh_session, s["refresh_token"]) in (401, 403), change
    auth.update_user(user["id"], is_active=True, actor="admin")
    s = auth.create_session(auth.get_user_by_id(user["id"]))
    auth.update_user(user["id"], full_name="Baru", role="auditor", is_active=True, actor="admin")
    assert auth.validate_token(s["token"])  # nothing security relevant changed


def test_t9_own_password_change_keeps_this_browser() -> None:
    boss = _user("t9boss", role="superadmin")
    here, there = _client(), _client()
    _login(here, "t9boss", PW)
    _login(there, "t9boss", PW)
    r = here.put("/api/users/%d" % boss["id"], json={"password": PW + "2"}, headers=CSRF)
    assert r.status_code == 200, r.text
    assert here.get("/api/me").status_code == 200
    assert there.get("/api/me").status_code == 401
    assert there.post("/auth/refresh", json={}, headers=CSRF).status_code == 401


# ── T4 ────────────────────────────────────────────────────────────────────
def test_t4_parallel_guesses_stop_at_the_first_failures() -> None:
    _user("t4par")
    _fresh_limits()
    running, peak, verifies, lock = 0, 0, 0, threading.Lock()
    real = auth.verify_password

    def counting(h, pw):
        nonlocal running, peak, verifies
        with lock:
            running, verifies = running + 1, verifies + 1
            peak = max(peak, running)
        try:
            return real(h, pw)
        finally:
            with lock:
                running -= 1

    auth.verify_password = counting
    try:
        with ThreadPoolExecutor(40) as pool:
            codes = list(pool.map(
                lambda i: _status(auth.login, "t4par", "salah%d" % i, "10.4.0.1"), range(40)))
    finally:
        auth.verify_password = real
    assert verifies <= auth.HASH_SLOTS and peak <= auth.HASH_SLOTS, (verifies, peak)
    assert set(codes) <= {401, 429, 503}, codes


def test_t4_distributed_guessing_is_limited_but_owner_gets_in() -> None:
    _user("t4dist")
    _fresh_limits()
    assert auth.login("t4dist", PW, "10.5.0.1")["ok"]  # the owner's address
    codes = [_status(auth.login, "t4dist", "salah", "10.6.0.%d" % i) for i in range(25)]
    assert codes[:21] == [401] * 21 and codes[21:] == [429] * 4, codes
    assert _status(auth.login, "t4dist", PW, "10.7.0.1") == 429
    assert auth.login("t4dist", PW, "10.5.0.1")["ok"]
    _fresh_limits()


def test_t4_unknown_and_disabled_users_look_the_same() -> None:
    u = _user("t4off")
    auth.update_user(u["id"], is_active=False, actor="admin")
    calls, real = [], auth.verify_password
    auth.verify_password = lambda h, pw: calls.append(h) or real(h, pw)
    try:
        for name in ("t4off", "tidak-ada", "admin"):
            _fresh_limits()
            calls.clear()
            assert _status(auth.login, name, "salah", "10.8.0.1") == 401
            assert len(calls) == 1, name
    finally:
        auth.verify_password = real
    _fresh_limits()
    assert _status(auth.login, "t4off", PW, "10.8.0.1") == 403
    assert _status(auth.login, "admin", "TestAdmin#2026", "10.8.0.1", _mfa("admin")) == 200


def test_t4_limiter_memory_is_bounded() -> None:
    lim = auth._Limiter(max_keys=100)
    for i in range(1000):
        lim.fail("k%d" % i)
    assert len(lim.hits) == 100 and lim.blocked("k999")
    lim.ttl = -1
    lim.fail("baru")
    assert list(lim.hits) == ["baru"]


# ── T11 ───────────────────────────────────────────────────────────────────
def test_t11_login_sets_httponly_cookies_and_hides_tokens() -> None:
    c = _client()
    r = _login(c)
    assert not {"token", "access_token", "refresh_token"} & set(r.json()), r.json().keys()
    jar = {h.split("=")[0]: h.lower() for h in r.headers.get_list("set-cookie")}
    for name in ("garuda_token", "garuda_refresh"):
        assert "httponly" in jar[name] and "samesite=strict" in jar[name], jar[name]
        assert "secure" not in jar[name]  # plain HTTP port must keep working
    assert "path=/auth" in jar["garuda_refresh"]
    assert "httponly" not in jar["garuda_exp"]
    assert c.get("/api/me").json()["username"] == "admin"

    r = _login(_client(), **HTTPS)
    jar = {h.split("=")[0]: h.lower() for h in r.headers.get_list("set-cookie")}
    assert set(jar) == {"__Host-garuda_token", "__Secure-garuda_refresh", "__Secure-garuda_exp"}
    assert all("secure" in v for v in jar.values()), jar

    # API clients (no X-Cakra-CSRF) keep getting the tokens
    _fresh_limits()
    r = _client().post("/auth/login", json={"username": "admin", "password": "TestAdmin#2026",
                                            "mfa_code": _mfa("admin")})
    assert r.json()["token"] and r.json()["access_token"] and r.json()["refresh_token"]


def test_t11_csrf() -> None:
    c = _client()
    _login(c)
    for headers, code in (
            ({}, 403), ({"Origin": "https://evil.example"}, 403),
            ({"Sec-Fetch-Site": "cross-site", **CSRF}, 401),
            ({"Sec-Fetch-Site": "same-site", **CSRF}, 401),
            ({"Sec-Fetch-Site": "same-origin"}, 200), (CSRF, 200)):
        assert c.post("/my/privacy-ack", headers=headers).status_code == code, headers
    assert c.get("/api/me").status_code == 200
    assert c.get("/api/me", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 401
    assert c.post("/auth/refresh", json={}).status_code == 403
    assert c.post("/auth/logout").status_code == 403
    assert c.get("/api/me").status_code == 200
    # a real Bearer header is not a browser credential
    tok = auth.create_session(auth.get_user_by_username("admin"))["token"]
    assert c.post("/my/privacy-ack", headers={"Authorization": "Bearer " + tok}).status_code == 200


def test_t11_refresh_and_logout_with_cookies() -> None:
    c = _client()
    _login(c)
    old = c.cookies.get("garuda_token")
    r = c.post("/auth/refresh", json={}, headers=CSRF)
    assert r.status_code == 200 and "token" not in r.json() and "refresh_token" not in r.json()
    assert c.cookies.get("garuda_token") != old and not auth.validate_token(old)
    assert c.get("/api/me").status_code == 200
    # access token expired (its cookie is gone): logout still ends the refresh token
    token, refresh = c.cookies.get("garuda_token"), c.cookies.get("garuda_refresh")
    c.cookies.delete("garuda_token")
    assert c.post("/auth/logout", headers=CSRF).json()["ok"]
    assert not auth.validate_token(token) and _status(auth.refresh_session, refresh) == 401
    assert not c.cookies.get("garuda_exp")
    assert c.post("/auth/logout", headers=CSRF).status_code == 401


def test_t11_session_from_old_pages_moves_to_cookies() -> None:
    s = auth.create_session(auth.get_user_by_username("admin"))
    c = _client()
    c.cookies.set("garuda_token", s["token"])  # what the old JavaScript did
    assert c.get("/dlp", follow_redirects=False).status_code == 200
    # an old tab after localStorage was cleared sends an empty Bearer
    assert c.get("/api/me", headers={"Authorization": "Bearer "}).status_code == 200
    c = _client()
    r = c.post("/auth/session", json={"refresh_token": s["refresh_token"]},
               headers={"Authorization": "Bearer " + s["token"], **CSRF})
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert c.cookies.get("garuda_token") == s["token"]
    assert c.post("/auth/refresh", json={}, headers=CSRF).status_code == 200
    assert _client().post("/auth/session", json={}, headers=CSRF).status_code == 401


def test_t11_websocket_origin() -> None:
    from starlette.requests import HTTPConnection

    def check(origin: str, host: str) -> bool:
        return web_session._origin_ok(HTTPConnection({"type": "websocket", "headers": [
            (b"origin", origin.encode()), (b"host", host.encode())]}))
    assert check("https://soc.example:8443", "soc.example")  # nginx $host drops the port
    assert check("https://soc.example", "soc.example:443")
    assert check("http://10.0.0.1:8080", "10.0.0.1:8080")
    for origin, host in (("", "soc.example"), ("https://evil.example", "soc.example"),
                         ("http://10.0.0.1:9000", "10.0.0.1:8080"), ("null", "soc.example")):
        assert not check(origin, host), origin


def test_break_glass_session_never_gets_a_refresh_cookie() -> None:
    user = auth.get_user_by_username("admin")
    glass = auth.create_session(user, ttl=60, kind=auth.BREAK_GLASS)
    normal = auth.create_session(user)
    c = _client()
    r = c.post("/auth/session", json={"refresh_token": normal["refresh_token"]},
               headers={"Authorization": "Bearer " + glass["token"], **CSRF})
    assert r.status_code == 200 and not c.cookies.get("garuda_refresh")
    assert c.post("/auth/refresh", json={}, headers=CSRF).status_code == 401
    # and by cookie it still cannot be extended
    assert c.post("/pam/break-glass", json={"reason": "x"}, headers=CSRF).status_code == 403


# ── T10 ───────────────────────────────────────────────────────────────────
def test_t10_query_token_is_removed_and_not_audited() -> None:
    s = auth.create_session(auth.get_user_by_username("admin"))
    c = _client()
    r = c.get("/dlp?token=%s&tab=x" % s["token"], follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/dlp?tab=x"
    r = c.get("/dlp?tab=x", follow_redirects=False)
    assert r.headers["location"] == "/?next=/dlp?tab=x"  # the URL is no credential
    hdr = {"Authorization": "Bearer " + s["token"]}
    assert c.get("/admin/overview?token=%s&a=1" % s["token"], headers=hdr).status_code == 200
    log = _rows("SELECT * FROM audit_log WHERE action='sensitive_access' ORDER BY id DESC LIMIT 1")[0]
    assert log["target"] == "/admin/overview" and "a=1" in str(log)
    assert s["token"] not in str(_rows("SELECT * FROM audit_log"))


def test_t10_old_dashboard_tab_is_parked() -> None:
    async def run() -> None:
        scope = {"type": "http", "method": "GET", "path": "/api/stream", "headers": [],
                 "query_string": b"token=basi", "scheme": "http", "server": ("t", 80),
                 "client": ("1.2.3.4", 1), "http_version": "1.1", "raw_path": b"/api/stream"}
        sent: asyncio.Queue = asyncio.Queue()

        async def receive():
            await asyncio.sleep(3600)

        task = asyncio.ensure_future(webapp.app(scope, receive, sent.put))
        head = await asyncio.wait_for(sent.get(), 5)
        body = await asyncio.wait_for(sent.get(), 5)
        assert head["status"] == 200 and body["body"].startswith(b":") and not task.done()
        assert scope["query_string"] == b""  # what uvicorn logs
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        assert webapp._parked_streams == 0
    asyncio.run(run())
    assert _client().get("/api/stream").status_code == 401  # current pages see the error


# ── T3 ────────────────────────────────────────────────────────────────────
def test_t3_stream_ends_when_the_session_is_revoked() -> None:
    s = auth.create_session(_user("t3sse"))
    real_sleep = asyncio.sleep

    async def run() -> list[str]:
        ref_request = type("R", (), {"headers": {"authorization": "Bearer " + s["token"]}, "scope": {},
                                        "query_params": {}})()
        resp = await webapp.api_stream(ref_request)
        out = []
        webapp.asyncio.sleep = lambda _s: real_sleep(0)
        try:
            async for chunk in resp.body_iterator:
                out.append(chunk)
                if len(out) == 1:
                    auth.refresh_session(s["refresh_token"])  # other tab: stream goes on
                if len(out) == 2:
                    auth.revoke_all_sessions(_user("t3sse")["id"])
        finally:
            webapp.asyncio.sleep = real_sleep
        return out
    out = asyncio.run(asyncio.wait_for(run(), 20))
    assert len(out) == 3 and out[0].startswith("data:") and out[1].startswith("data:"), out
    assert out[2].startswith("event: logout")


class _ws:
    """websocket_connect that tolerates TestClient cancelling the app task."""

    def __init__(self, c, url, **kw):
        self.cm = c.websocket_connect(url, **kw)

    def __enter__(self):
        return self.cm.__enter__()

    def __exit__(self, *exc):
        from concurrent.futures import CancelledError
        try:
            return self.cm.__exit__(*exc)
        except CancelledError:
            return False


def _close_code(ws, limit: int = 20) -> int:
    from starlette.websockets import WebSocketDisconnect
    try:
        for _ in range(limit):
            ws.receive_json()
    except WebSocketDisconnect as exc:
        return exc.code
    raise AssertionError("tidak ditutup")


def test_t3_agent_is_disconnected_on_revoke_and_rotation() -> None:
    for old_style in (False, True):
        for action in (lambda: remote_assist.revoke_agent("agent-t3", "admin"),
                       lambda: remote_assist.provision_agent("agent-t3", "", "admin")):
            token = remote_assist.provision_agent("agent-t3", "WS-T3", "admin")["token"]
            url = "/ws/dlp/remote/agent"
            kw = {} if old_style else {"headers": {"Authorization": "Bearer " + token}}
            with _ws(_client(), url + ("?token=" + token if old_style else ""), **kw) as ws:
                assert ws.receive_json()["type"] == "hello"
                assert remote_assist.hub().agent_online("agent-t3")
                action()
                assert not remote_assist.hub().agent_online("agent-t3")
                assert _close_code(ws) == 4401


def test_t3_dashboard_socket_follows_the_login() -> None:
    remote_assist.provision_agent("agent-t3d", "WS-T3D", "admin")
    sid = remote_assist.create_session("admin", "agent-t3d", "test", "default")["id"]
    c = _client()
    _login(c)
    origin = {"Origin": "http://testserver"}
    with _ws(c, "/ws/dlp/remote/" + sid, headers={"Origin": "http://evil.example"}) as ws:
        ws.send_json({"type": "auth"})
        assert _close_code(ws) == 4401  # cookie is not accepted from another site
    with _ws(c, "/ws/dlp/remote/" + sid, headers=origin) as ws:
        ws.send_json({"type": "auth"})
        assert ws.receive_json()["session"]["id"] == sid
        assert c.post("/auth/refresh", json={}, headers=CSRF).status_code == 200
        time.sleep(0.3)
        remote_assist._event(sid, "note", "admin")
        assert ws.receive_json()["type"] == "session_event"  # a refresh does not cut it
        assert c.post("/auth/logout", headers=CSRF).status_code == 200
        assert _close_code(ws) == 4401


def test_t3_busy_database_does_not_drop_connections() -> None:
    answers = [sqlite3.OperationalError("database is locked"), True, False]

    def alive():
        a = answers.pop(0)
        if isinstance(a, Exception):
            raise a
        auth._bump_revocations()
        return a
    asyncio.run(asyncio.wait_for(web_session.wait_revoked(alive), 5))
    assert not answers


def test_t3_terminal_socket_follows_the_login() -> None:
    from server.core import terminal
    c = _client()
    _login(c)
    real_server, real_client = terminal.fleet._server, terminal.fleet._client

    class Chan:
        closed = eof_received = False
        in_buffer = type("B", (), {"set_event": lambda self, ev: None})()

        def settimeout(self, _): pass
        def recv_ready(self): return False
        def exit_status_ready(self): return False
        def close(self): Chan.closed = True

    class Ssh:
        def invoke_shell(self, **_): return Chan()
        def close(self): pass

    terminal.fleet._server = lambda _id: {"name": "n", "host": "h", "ssh_port": 22, "user": "u"}
    terminal.fleet._client = lambda *a, **k: Ssh()
    try:
        with _ws(c, "/ws/terminal/1", headers={"Origin": "http://testserver"}) as ws:
            time.sleep(0.3)
            assert not Chan.closed
            assert c.post("/auth/logout", headers=CSRF).status_code == 200
            assert _close_code(ws) == 4401
        assert Chan.closed
        with _ws(_client(), "/ws/terminal/1") as ws:
            assert _close_code(ws) == 4401
    finally:
        terminal.fleet._server, terminal.fleet._client = real_server, real_client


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
