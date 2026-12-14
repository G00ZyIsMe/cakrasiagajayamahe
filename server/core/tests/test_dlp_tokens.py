"""DLP ingest token lifetime and /api/dlp/settings access control.

Run from the project root:
    python3 -m server.core.tests.test_dlp_tokens
"""
from __future__ import annotations

import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-dlp-tokens-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import auth, dlp, events, siem, soar  # noqa: E402

DAY = 86400
client = TestClient(webapp.app)  # no "with": startup workers are not needed


def _boot() -> None:
    for mod in (events, siem, soar, auth, dlp):
        mod.init_db()
    auth.ensure_superadmin()


def _set(tid: int, **cols) -> None:
    with events.db() as c:
        for key, val in cols.items():
            c.execute("UPDATE dlp_ingest_tokens SET %s=? WHERE id=?" % key, (val, tid))


def _days_left(tid: int) -> float:
    row = next(t for t in dlp.list_ingest_tokens() if t["id"] == tid)
    return (row["expires_at"] - time.time()) / DAY


def test_token_in_use_is_renewed() -> None:
    made = dlp.create_ingest_token("endpoint", "pc")
    _set(made["id"], expires_at=time.time() + 40 * DAY)
    assert dlp.verify_ingest_token(made["token"])
    assert 39 < _days_left(made["id"]) < 41, "renewed too early"
    _set(made["id"], expires_at=time.time() + 5 * DAY)
    assert dlp.verify_ingest_token(made["token"])
    assert 89 < _days_left(made["id"]) < 91


def test_short_token_keeps_its_own_lifetime() -> None:
    made = dlp.create_ingest_token("endpoint", "short", expires_days=6)
    _set(made["id"], expires_at=time.time() + DAY)
    assert dlp.verify_ingest_token(made["token"])
    assert 5 < _days_left(made["id"]) < 7


def test_idle_token_expires_and_is_not_revived() -> None:
    made = dlp.create_ingest_token("endpoint", "idle")
    _set(made["id"], expires_at=time.time() - 1)
    assert dlp.verify_ingest_token(made["token"]) is None
    assert dlp.verify_ingest_token(made["token"]) is None
    assert _days_left(made["id"]) < 0


def test_upgrade_does_not_lock_out_old_tokens() -> None:
    made = dlp.create_ingest_token("endpoint", "old")
    _set(made["id"], ts=time.time() - 400 * DAY)
    with events.db() as c:
        c.execute("ALTER TABLE dlp_ingest_tokens DROP COLUMN expires_at")
        c.execute("ALTER TABLE dlp_ingest_tokens DROP COLUMN ttl_days")
    dlp.init_db()
    assert dlp.verify_ingest_token(made["token"])
    assert 89 < _days_left(made["id"]) < 91
    dlp.init_db()  # idempotent


def _headers(role: str) -> dict:
    name = "set_" + role
    auth.create_user(name, "Tes#2026-kuat", role, "x", actor="admin")
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username(name))["token"]}


def test_settings_role_and_bounds() -> None:
    before = dlp.settings()
    for role in ("auditor", "operator"):
        r = client.put("/api/dlp/settings", json={"ingest_rpm": 100},
                       headers=_headers(role))
        assert r.status_code == 403, (role, r.status_code)
    assert client.put("/api/dlp/settings", json={}).status_code == 401
    assert dlp.settings() == before
    admin = _headers("admin")
    for body in ({"ingest_rpm": 1}, {"ingest_rpm": 10**12}, {"ingest_events_pm": 1},
                 {"ingest_rpm": 1, "internal_domains": []}):
        assert client.put("/api/dlp/settings", json=body,
                          headers=admin).status_code == 400, body
    assert dlp.settings() == before
    r = client.put("/api/dlp/settings", headers=admin,
                   json={"ingest_rpm": 900, "internal_domains": ["contoh.id"]})
    assert r.status_code == 200, r.text
    assert dlp.settings()["ingest_rpm"] == 900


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
