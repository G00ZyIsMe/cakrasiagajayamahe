"""Regression test CAKRA-5 L24 — nested events.db() must not deadlock the server.

Before the fix, events._lock was a plain Lock and sync_kev() / approve_action()
re-entered events.db() from inside an open `with events.db()` block, so the
calling thread blocked on itself forever (whole uvicorn worker frozen).

Run from the project root:
    python3 -m server.core.tests.test_db_deadlock
"""
from __future__ import annotations

import io
import json
import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import threading
from unittest import mock

# Assignment, bukan setdefault: package `server` memuat .env (DATA_DIR=data).
os.environ["DATA_DIR"] = tmpdir(prefix="garuda-deadlock-test-")
# Paksa identity ke mode dry-run (tanpa LDAP).
os.environ["GARUDA_LDAP_DRY_RUN"] = "1"

from server.core import edr, events, identity, vulnmgmt  # noqa: E402

_TIMEOUT = 10


def _boot() -> None:
    events.init_db()
    edr.init_db()
    vulnmgmt.init_db()
    identity.init_db()


def _run_bounded(fn) -> dict:
    """Jalankan fn di thread daemon; gagal kalau tidak selesai dalam _TIMEOUT detik."""
    box: dict = {}

    def target() -> None:
        try:
            box["result"] = fn()
        except BaseException as exc:  # noqa: BLE001 — dilaporkan ke assert di bawah
            box["error"] = exc

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(timeout=_TIMEOUT)
    assert not t.is_alive(), "%s deadlock (thread masih hidup setelah %ss)" % (
        getattr(fn, "__name__", fn), _TIMEOUT)
    if "error" in box:
        raise box["error"]
    return box["result"]


class _FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def test_sync_kev_no_deadlock() -> None:
    feed = {
        "catalogVersion": "2026.12.09", "dateReleased": "2026-12-09",
        "vulnerabilities": [
            {"cveID": "CVE-2099-0001", "product": "OpenSSH",
             "vulnerabilityName": "Test KEV one"},
            {"cveID": "CVE-2099-0002", "product": "",
             "vulnerabilityName": "Test KEV two"},
            {"cveID": "CVE-2023-38408", "product": "openssh",
             "vulnerabilityName": "seeded CVE refreshed"},
        ],
    }
    body = json.dumps(feed).encode()
    with mock.patch.object(vulnmgmt.urllib.request, "urlopen",
                           side_effect=lambda *a, **k: _FakeResp(body)):
        res = _run_bounded(lambda: vulnmgmt.sync_kev("unit"))
    assert res["ok"] is True and res["kev"] == 3, res
    got = {r["cve"]: r for r in vulnmgmt.entries() if r["cve"].startswith("CVE-2099-")}
    assert set(got) == {"CVE-2099-0001", "CVE-2099-0002"}, got
    assert all(r["source"] == "kev" and r["severity"] == "critical" for r in got.values())
    # Lock harus bebas lagi: panggilan db() berikutnya tidak boleh menggantung.
    _run_bounded(lambda: vulnmgmt.state())


def _endpoint_id() -> int:
    build = edr.create_build(name="deadlock-agent", server_url="http://127.0.0.1:18080",
                             interval=5, enable_response=True)
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO edr_endpoints(build_id,host_id,hostname,last_seen) VALUES(?,?,?,?)",
            (int(build["id"]), "host-deadlock", "host-deadlock", 0.0))
        return int(cur.lastrowid)


def test_approve_disable_user_no_deadlock() -> None:
    eid = _endpoint_id()
    aid = edr.queue_action(eid, "disable_user", "alice", actor="unit")["id"]
    res = _run_bounded(lambda: edr.approve_action(aid, actor="unit"))
    assert res["ok"] is True
    assert res["domain"]["ok"] is True and res["domain"]["mode"] == "dry-run", res
    with events.db() as c:
        row = c.execute("SELECT status, approved_by, domain_result FROM edr_actions WHERE id=?",
                        (aid,)).fetchone()
        ov = c.execute("SELECT disabled FROM identity_overrides WHERE username='alice'").fetchone()
    assert row["status"] == "approved" and row["approved_by"] == "unit"
    assert json.loads(row["domain_result"])["ok"] is True
    assert ov and int(ov["disabled"]) == 1


def test_approve_domain_error_is_recorded() -> None:
    eid = _endpoint_id()
    aid = edr.queue_action(eid, "enable_user", "bob", actor="unit")["id"]
    with mock.patch.object(identity, "set_disabled", side_effect=RuntimeError("ldap down")):
        res = _run_bounded(lambda: edr.approve_action(aid, actor="unit"))
    assert res["domain"] == {"ok": False, "error": "ldap down"}, res
    with events.db() as c:
        row = c.execute("SELECT status, domain_result FROM edr_actions WHERE id=?",
                        (aid,)).fetchone()
    assert row["status"] == "approved"
    assert json.loads(row["domain_result"])["error"] == "ldap down"
    # Sudah diproses: approve kedua harus ditolak.
    try:
        edr.approve_action(aid, actor="unit")
    except ValueError:
        pass
    else:
        raise AssertionError("approve ganda seharusnya ditolak")


def test_lock_is_reentrant() -> None:
    def nested() -> bool:
        with events.db():
            with events.db():
                return True
    assert _run_bounded(nested) is True


def setup_module(_module=None) -> None:
    _boot()


def main() -> None:
    _boot()
    test_sync_kev_no_deadlock()
    test_approve_disable_user_no_deadlock()
    test_approve_domain_error_is_recorded()
    test_lock_is_reentrant()
    print("DB deadlock OK")


if __name__ == "__main__":
    main()
