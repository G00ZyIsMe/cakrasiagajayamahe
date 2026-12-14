"""CAKRA-22: login rules of a production server (GARUDA_RELAXED_LOGIN not set).

    python3 -m server.core.tests.test_strict_login
"""
from __future__ import annotations

import os
import subprocess
import sys
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time
import traceback
from unittest import mock

os.environ["GARUDA_RELAXED_LOGIN"] = ""
os.environ["DATA_DIR"] = tmpdir(prefix="garuda-strict-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = ENV_PW = "Pertama#2026x"
os.environ["ENABLE_REMOTE_ASSIST"] = "true"

from fastapi import HTTPException  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import auth, events, keyfile, remote_assist  # noqa: E402

client = TestClient(webapp.app)


def _login(user: str, pw: str, code: str = ""):
    auth._login_lim.hits.clear()
    client.cookies.clear()
    return client.post("/api/login", json={"username": user, "password": pw, "mfa_code": code})


def _code(secret: str, steps: int = 0) -> str:
    return auth.totp_code(secret, time.time() + 30 * steps)


def test_superadmin_sets_up_mfa_at_the_first_login():
    r = _login("admin", "salah")
    assert r.status_code == 401 and "mfa_secret" not in r.json()
    r = _login("admin", ENV_PW)
    secret = r.json()["mfa_secret"]
    assert r.status_code == 403 and r.headers["X-Cakra-MFA"] == "enroll"
    assert _login("admin", ENV_PW).json()["mfa_secret"] == secret      # page reloaded
    assert _login("admin", ENV_PW, "000000").status_code == 401
    assert auth.get_user_by_username("admin")["mfa_secret"] is None
    assert _login("admin", ENV_PW, _code(secret)).status_code == 200
    r = _login("admin", ENV_PW)                                        # from now on only the code
    assert r.headers["X-Cakra-MFA"] == "required" and "mfa_secret" not in r.json()
    assert auth.get_user_by_username("admin")["mfa_enabled"]


def test_new_secret_needs_the_current_code():
    user = auth.get_user_by_username("admin")
    head = {"Authorization": "Bearer " + auth.create_session(user)["token"]}
    for url in ("/api/mfa/enroll", "/auth/mfa/setup"):
        assert client.post(url, headers=head).status_code == 403
        assert client.post(url, json={"code": "000000"}, headers=head).status_code == 403
    assert auth.get_user_by_username("admin")["mfa_secret"] == user["mfa_secret"]
    r = client.post("/api/mfa/enroll", json={"code": _code(user["mfa_secret"], 1)}, headers=head)
    assert r.status_code == 200 and r.json()["secret"] != user["mfa_secret"]


def test_env_password_is_only_the_first_password():
    boss = auth.get_user_by_username("superadmin")
    auth.update_user(boss["id"], password="Diganti#2026x", actor="superadmin")
    assert _login("superadmin", ENV_PW).status_code == 401
    assert _login("superadmin", "Diganti#2026x").status_code == 403
    out = subprocess.run([sys.executable, "-m", "server.core.auth", "reset-admin"],
                         capture_output=True, text=True, env=dict(os.environ))
    assert out.returncode == 0, out.stderr
    assert "mfa_secret" in _login("admin", ENV_PW).json()


def test_relaxed_mode_for_the_demo():
    code = ("from server.core import auth; auth.events.init_db(); auth.init_db(); auth.ensure_superadmin();"
            "u=auth.get_user_by_username('admin'); auth.update_user(u['id'], password='Diganti#2026x', actor='admin');"
            "print('OK', auth.login('admin', '%s')['user']['role'])" % ENV_PW)
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         env={**os.environ, "GARUDA_RELAXED_LOGIN": "1", "DATA_DIR": tmpdir()})
    assert "OK superadmin" in out.stdout, out.stderr


def test_password_rules():
    def status(pw, role="operator", name="budi"):
        try:
            auth.check_password(pw, role, name)
            return 200
        except HTTPException as exc:
            return exc.status_code
    assert status("Pendek#2026") == 400 and status("Cukup#2026xy") == 200
    assert status("Cukup#26", "user") == 200 and status("Cukup#2", "user") == 400
    for pw in ("Password2026!", "aaaaaaaaaaaaaa", "121212121212", "Budi##########", "cakrasiaga2026"):
        assert status(pw) == 400, pw


def test_a_login_ends_after_its_maximum_age():
    user = auth.get_user_by_username("admin")
    s = auth.create_session(user)
    s = auth.refresh_session(s["refresh_token"])
    with events.db() as c:
        c.execute("UPDATE sessions SET issued_at=issued_at-?", (auth.LOGIN_MAX_AGE - 100,))
    s = auth.refresh_session(s["refresh_token"])
    with events.db() as c:
        left = c.execute("SELECT refresh_expires_at FROM sessions WHERE token_jti=?",
                         (s["jti"],)).fetchone()[0] - time.time()
        assert 0 < left <= 101, left
        c.execute("UPDATE sessions SET refresh_expires_at=? WHERE token_jti=?", (time.time() - 1, s["jti"]))
    try:
        auth.refresh_session(s["refresh_token"])
        raise AssertionError("masih berlaku")
    except HTTPException as exc:
        assert exc.status_code == 401


def test_key_files():
    from pathlib import Path
    path = Path(tmpdir()) / "sub" / "k.key"
    key = keyfile.load_or_create(path)
    assert len(key) == 32 and keyfile.load_or_create(path) == key
    assert path.stat().st_mode & 0o77 == 0 and [p.name for p in path.parent.iterdir()] == ["k.key"]
    path.write_bytes(b"")                                              # crash of an older version
    assert len(keyfile.load_or_create(path)) == 32
    with mock.patch.object(remote_assist, "_key", None), \
            mock.patch.dict(os.environ, REMOTE_JWT_SECRET="pendek"):
        try:
            remote_assist.init_db()
            raise AssertionError("kunci pendek diterima")
        except RuntimeError as exc:
            assert "32" in str(exc)


def main() -> int:
    auth.events.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    failed = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("PASS", name)
            except Exception:  # noqa: BLE001
                failed += 1
                print("FAIL", name)
                traceback.print_exc()
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
