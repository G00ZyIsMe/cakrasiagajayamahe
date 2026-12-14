"""RBAC/MFA tests for supervisor and investigator roles."""
from __future__ import annotations

import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-auth-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ.pop("PAM_ACCESS_TTL", None)  # assert the built-in default

from fastapi import HTTPException  # noqa: E402

from server.core import auth, events  # noqa: E402


def _boot() -> None:
    events.init_db()
    auth.init_db()
    auth.ensure_superadmin()


def test_malformed_totp_secret_is_rejected() -> None:
    assert auth.verify_totp("not-base32!!!", "123456") is None


def test_supervisor_requires_and_accepts_totp() -> None:
    made = auth.create_user("sup", "Tes#2026-kuat", "supervisor", "Supervisor Test", actor="admin")
    assert auth.mfa_status("sup")["required"] is True
    try:
        auth.login("sup", "Tes#2026-kuat", client="no-mfa")
        raise AssertionError("login should require MFA")
    except HTTPException as exc:
        assert exc.status_code in (401, 403), exc
    secret = made["mfa_secret"]
    code = auth.totp_code(secret)
    assert auth.mfa_confirm("sup", code)["ok"] is True
    assert auth.mfa_status("sup")["enabled"] is True
    try:
        auth.login("sup", "Tes#2026-kuat", client="bad-code", mfa_code="000000")
        raise AssertionError("wrong MFA accepted")
    except HTTPException as exc:
        assert exc.status_code == 401, exc
    next_code = auth.totp_code(secret, at=time.time() + 30)
    out = auth.login("sup", "Tes#2026-kuat", client="good-code", mfa_code=next_code)
    assert out["ok"] is True and out["token"], out
    try:
        auth.login("sup", "Tes#2026-kuat", client="replay", mfa_code=next_code)
        raise AssertionError("replayed MFA accepted")
    except HTTPException as exc:
        assert exc.status_code == 401, exc


def test_investigator_role_is_supported() -> None:
    auth.create_user("inv", "Tes#2026-kuat", "investigator", "Investigator Test", actor="admin")
    assert auth.get_user_by_username("inv")["role"] == "investigator"
    assert auth.mfa_status("inv")["required"] is True


def test_access_ttl_default_is_one_hour() -> None:
    assert auth.ACCESS_TTL == 3600, auth.ACCESS_TTL


def test_refresh_returns_working_token_and_rotates() -> None:
    auth.create_user("opr", "Tes#2026-kuat", "operator", "Operator Test", actor="admin")
    out = auth.login("opr", "Tes#2026-kuat", client="ttl-test")
    assert out["expires_in"] == 3600, out["expires_in"]
    assert out["refresh_token"], out
    assert auth.get_token_actor(out["token"]) == "opr"
    new = auth.refresh_session(out["refresh_token"])
    assert new["token"] and new["token"] != out["token"]
    assert new["refresh_token"] != out["refresh_token"]
    assert new["expires_in"] == 3600
    assert auth.get_token_actor(new["token"]) == "opr"
    # refresh revokes the old access token; tabs racing with the old refresh
    # token share the new session, after that it is single-use
    assert auth.get_token_actor(out["token"]) == ""
    assert auth.refresh_session(out["refresh_token"])["jti"] == new["jti"]
    with events.db() as c:
        c.execute("UPDATE sessions SET rotated_at=rotated_at-60 WHERE token_jti=?", (auth._jwt_decode(out["token"])["jti"],))
    try:
        auth.refresh_session(out["refresh_token"])
        raise AssertionError("old refresh token reused")
    except HTTPException as exc:
        assert exc.status_code == 401, exc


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
