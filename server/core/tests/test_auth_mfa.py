"""RBAC/MFA tests for supervisor and investigator roles."""
from __future__ import annotations

import os
import tempfile
import time

os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="garuda-auth-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi import HTTPException  # noqa: E402

from server.core import auth, events  # noqa: E402


def _boot() -> None:
    events.init_db()
    auth.init_db()
    auth.ensure_superadmin()


def test_malformed_totp_secret_is_rejected() -> None:
    assert auth.verify_totp("not-base32!!!", "123456") is None


def test_supervisor_requires_and_accepts_totp() -> None:
    auth.create_user("sup", "pw123456", "supervisor", "Supervisor Test", actor="admin")
    assert auth.mfa_status("sup")["required"] is True
    try:
        auth.login("sup", "pw123456", client="no-mfa")
        raise AssertionError("login should require MFA")
    except HTTPException as exc:
        assert exc.status_code in (401, 403), exc
    secret = auth.mfa_enroll("sup")["secret"]
    code = auth.totp_code(secret)
    assert auth.mfa_confirm("sup", code)["ok"] is True
    assert auth.mfa_status("sup")["enabled"] is True
    try:
        auth.login("sup", "pw123456", client="bad-code", mfa_code="000000")
        raise AssertionError("wrong MFA accepted")
    except HTTPException as exc:
        assert exc.status_code == 401, exc
    next_code = auth.totp_code(secret, at=time.time() + 30)
    out = auth.login("sup", "pw123456", client="good-code", mfa_code=next_code)
    assert out["ok"] is True and out["token"], out
    try:
        auth.login("sup", "pw123456", client="replay", mfa_code=next_code)
        raise AssertionError("replayed MFA accepted")
    except HTTPException as exc:
        assert exc.status_code == 401, exc


def test_investigator_role_is_supported() -> None:
    auth.create_user("inv", "pw123456", "investigator", "Investigator Test", actor="admin")
    assert auth.get_user_by_username("inv")["role"] == "investigator"
    assert auth.mfa_status("inv")["required"] is True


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
