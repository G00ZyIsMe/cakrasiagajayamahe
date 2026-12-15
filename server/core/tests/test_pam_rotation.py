"""CAKRA-62: scheduled password rotation of PAM targets (SSH, password login).

The fake SSH server takes chpasswd over exec; failure paths patch it (refuse, claim
success without changing) or patch paramiko logins (verify fails).

Run from the project root:
    PYTHONPATH=. python3 server/core/tests/test_pam_rotation.py
"""
from __future__ import annotations

import os
import time
import traceback

try:  # CAKRA-57: temp dirs removed on exit
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-pam-rot-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

import paramiko  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import auth, events, pam_access, pam_rotation, secure_audit, siem  # noqa: E402
from server.core.tests.fake_ssh import FakeSSH, new_client_key  # noqa: E402

PW = "Rahasia#2026x"
SECRET = "Sandi-Server-99!"
client = TestClient(webapp.app)
SERVERS: list[FakeSSH] = []


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    siem.init_db()  # the failure alert lands in siem_detections
    pam_access.init_db()


def _admin() -> dict:
    if not auth.get_user_by_username("rot-admin"):
        auth.create_user("rot-admin", PW, "admin", actor="admin")
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username("rot-admin"))["token"]}


def _ready(name: str, user: str = "pamtest", **extra) -> tuple[FakeSSH, dict]:
    """A fresh fake server and a tested (pinned) target logging in with SECRET."""
    ssh = FakeSSH(user=user, password=SECRET)
    SERVERS.append(ssh)
    admin = _admin()
    r = client.post("/api/pam/targets", headers=admin, json={
        "name": name, "host": "127.0.0.1", "port": ssh.port, "login_user": user,
        "auth_kind": "password", "secret": SECRET, **extra})
    assert r.status_code == 200, r.text
    t = r.json()["target"]
    assert client.post("/api/pam/targets/%d/test" % t["id"], headers=admin).json()["ok"]
    return ssh, pam_access.get_target("default", t["id"])


def _stored(tid: int) -> str:
    return pam_access._secret(tid)["secret"]


def _rotate(tid: int) -> dict:
    r = client.post("/api/pam/targets/%d/rotate" % tid, headers=_admin())
    assert r.status_code == 200, r.text
    return r.json()


def _no_secret_anywhere(*secrets: str) -> None:
    with events.db() as c:
        dump = "\n".join(c.iterdump())
    log = open(os.path.join(os.environ["DATA_DIR"], "audit.jsonl")).read()
    api = client.get("/api/pam/targets", headers=_admin()).text + client.get("/api/pam/audit", headers=_admin()).text
    for s in secrets:
        assert s not in dump and s not in log and s not in api


def test_new_password_is_strong():
    seen = set()
    for _ in range(50):
        pw = pam_rotation.new_password()
        assert len(pw) == 24 and ":" not in pw and not any(ch.isspace() for ch in pw)
        assert any(c.isupper() for c in pw) and any(c.islower() for c in pw) and any(c.isdigit() for c in pw)
        seen.add(pw)
    assert len(seen) == 50


def test_rotate_now_changes_verifies_and_stores():
    ssh, t = _ready("rot-ok")
    out = _rotate(t["id"])
    assert out["ok"] is True and out["next_at"] is None, out  # no schedule: no next run
    new = _stored(t["id"])
    assert new != SECRET and ssh.password == new
    assert "sudo -n chpasswd" in ssh.commands  # not root: through sudo
    assert not any(new in cmd for cmd in ssh.commands), "password must not be on a command line"
    got = pam_access.get_target("default", t["id"])
    assert got["rotate_last_ok"] == 1 and got["rotate_last_error"] == "" and got["ready"]
    assert pam_rotation._pending(t["id"]) is None
    assert new not in str(out)
    rows = [a for a in pam_access.audit_log("default") if a["action"] == "PAM_PASSWORD_ROTATE"]
    assert rows and rows[0]["detail"]["ok"] and rows[0]["detail"]["trigger"] == "manual"
    _no_secret_anywhere(new)
    # the terminal path logs in with the new password
    pam_access.connect(got).close()


def test_root_uses_chpasswd_directly():
    ssh, t = _ready("rot-root", user="root")
    assert _rotate(t["id"])["ok"]
    assert ssh.commands[-1] == "chpasswd" and ssh.password == _stored(t["id"])


def test_sudo_with_password():
    ssh, t = _ready("rot-sudo-pw")
    ssh.sudo_nopasswd = False
    assert _rotate(t["id"])["ok"]
    assert "sudo -S -p '' chpasswd" in ssh.commands and ssh.password == _stored(t["id"])


def test_change_refused_keeps_old_password():
    ssh, t = _ready("rot-refuse")
    ssh.fail_change = True
    out = _rotate(t["id"])
    assert out["ok"] is False and "menolak" in out["error"], out
    assert _stored(t["id"]) == SECRET and ssh.password == SECRET
    assert pam_rotation._pending(t["id"]) is None
    got = pam_access.get_target("default", t["id"])
    assert got["rotate_last_ok"] == 0 and "menolak" in got["rotate_last_error"]
    with events.db() as c:
        assert c.execute("SELECT 1 FROM siem_detections WHERE rule_id=? AND entity=?",
                         (pam_rotation.ALERT_RULE, "rot-refuse")).fetchone(), "failure raises an alert"


def test_change_claims_success_but_verify_fails_keeps_old():
    ssh, t = _ready("rot-lie")
    ssh.lie_change = True  # exits 0 without changing anything
    out = _rotate(t["id"])
    assert out["ok"] is False and "password lama tetap" in out["error"], out
    assert _stored(t["id"]) == SECRET and ssh.password == SECRET
    assert pam_rotation._pending(t["id"]) is None


def test_verify_login_fails_keeps_old_mocked_paramiko():
    """The change succeeds on the server but the new login is refused (e.g. a PAM rule):
    paramiko's connect is patched to refuse the new password once."""
    ssh, t = _ready("rot-verify")
    real = paramiko.SSHClient.connect

    def connect(self, *a, **kw):
        if kw.get("password") not in (None, SECRET):
            raise paramiko.AuthenticationException("refused")
        return real(self, *a, **kw)
    paramiko.SSHClient.connect = connect
    ssh_pw_before = ssh.password
    try:
        out = _rotate(t["id"])
    finally:
        paramiko.SSHClient.connect = real
    # the server did take the new one: the old one no longer works, so the new one is
    # kept as pending and the next run adopts it
    assert ssh.password != ssh_pw_before
    assert out["ok"] is False and "cadangan" in out["error"], out
    assert _stored(t["id"]) == SECRET and pam_rotation._pending(t["id"]) == ssh.password
    out = _rotate(t["id"])
    assert out["ok"] is True, out
    assert _stored(t["id"]) == ssh.password and pam_rotation._pending(t["id"]) is None
    rows = [a for a in pam_access.audit_log("default") if a["action"] == "PAM_PASSWORD_ROTATE"]
    assert rows[0]["detail"]["recovered"] is True


def test_verify_fails_old_still_works_mocked():
    ssh, t = _ready("rot-verify2")
    real_change = pam_rotation._change
    pam_rotation._change = lambda *a, **kw: 0  # "changed" without touching the server
    try:
        out = _rotate(t["id"])
    finally:
        pam_rotation._change = real_change
    assert out["ok"] is False and "password lama tetap" in out["error"]
    assert _stored(t["id"]) == SECRET and pam_rotation._pending(t["id"]) is None


def test_login_failure_and_lost_connection():
    ssh, t = _ready("rot-down")
    ssh.password = "diganti-orang-lain"
    out = _rotate(t["id"])
    assert out["ok"] is False and "login" in out["error"] and _stored(t["id"]) == SECRET
    ssh.password = SECRET
    real_change = pam_rotation._change

    def boom(*a, **kw):
        raise EOFError("connection lost")
    pam_rotation._change = boom  # outcome unknown: verify decides; old still works
    try:
        out = _rotate(t["id"])
    finally:
        pam_rotation._change = real_change
    assert out["ok"] is False and _stored(t["id"]) == SECRET


def test_not_applicable_targets():
    admin = _admin()
    text, _key = new_client_key()
    key = client.post("/api/pam/targets", headers=admin, json={
        "name": "rot-key", "host": "127.0.0.1", "port": 22, "login_user": "u", "auth_kind": "key",
        "secret": text}).json()["target"]
    assert "private key" in key["rotate_reason"]
    r = client.post("/api/pam/targets/%d/rotate" % key["id"], headers=admin)
    assert r.status_code == 400 and "private key" in r.json()["detail"]
    r = client.put("/api/pam/targets/%d" % key["id"], headers=admin, json={"rotate_schedule": "weekly"})
    assert r.status_code == 400
    rdp = client.post("/api/pam/targets", headers=admin, json={
        "name": "rot-rdp", "host": "10.0.0.7", "protocol": "rdp"}).json()["target"]
    assert "RDP" in rdp["rotate_reason"]
    assert client.post("/api/pam/targets/%d/rotate" % rdp["id"], headers=admin).status_code == 400
    assert client.put("/api/pam/targets/%d" % rdp["id"], headers=admin,
                      json={"rotate_schedule": "monthly"}).status_code == 400
    assert client.put("/api/pam/targets/%d" % rdp["id"], headers=admin,
                      json={"rotate_schedule": "daily"}).status_code == 400
    # only admins rotate
    if not auth.get_user_by_username("rot-user"):
        auth.create_user("rot-user", PW, "user", actor="admin")
    user = {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username("rot-user"))["token"]}
    assert client.post("/api/pam/targets/%d/rotate" % key["id"], headers=user).status_code == 403


def test_one_run_at_a_time():
    ssh, t = _ready("rot-lease")
    with events.db() as c:
        c.execute("UPDATE pam_targets SET rotate_lease=? WHERE id=?", (time.time(), t["id"]))
    r = client.post("/api/pam/targets/%d/rotate" % t["id"], headers=_admin())
    assert r.status_code == 409
    assert pam_access.get_target("default", t["id"])["rotate_running"] is True
    # a restart clears a lease (nothing runs after a restart)
    pam_access.init_db()
    assert _rotate(t["id"])["ok"]


def test_schedule_and_scheduler():
    ssh, t = _ready("rot-sched")
    admin = _admin()
    before = time.time()
    r = client.put("/api/pam/targets/%d" % t["id"], headers=admin, json={"rotate_schedule": "weekly"})
    assert r.status_code == 200, r.text
    got = r.json()["target"]
    assert got["rotate_schedule"] == "weekly" and got["has_credential"]
    assert before + 7 * 86400 - 5 < got["rotate_next_at"] < time.time() + 7 * 86400 + 5
    assert any(a["action"] == "PAM_ROTATE_SCHEDULE" for a in pam_access.audit_log("default"))
    # not due yet
    assert (t["tenant_id"], t["id"]) not in pam_rotation.due()
    # due (e.g. after a restart the stored next run is in the past)
    with events.db() as c:
        c.execute("UPDATE pam_targets SET rotate_next_at=? WHERE id=?", (time.time() - 60, t["id"]))
    assert ("default", t["id"]) in pam_rotation.due()
    out = pam_rotation.scheduler_tick(wait=True)
    assert out["due"] >= 1
    got = pam_access.get_target("default", t["id"])
    assert got["rotate_last_ok"] == 1 and ssh.password == _stored(t["id"]) != SECRET
    assert got["rotate_next_at"] > time.time() + 7 * 86400 - 60
    rows = [a for a in pam_access.audit_log("default") if a["action"] == "PAM_PASSWORD_ROTATE"]
    assert rows[0]["detail"]["trigger"] == "schedule" and rows[0]["actor"] == "scheduler"
    # a failed scheduled run is retried sooner, not a week later
    with events.db() as c:
        c.execute("UPDATE pam_targets SET rotate_next_at=? WHERE id=?", (time.time() - 1, t["id"]))
    ssh.fail_change = True
    pam_rotation.scheduler_tick(wait=True)
    got = pam_access.get_target("default", t["id"])
    assert got["rotate_last_ok"] == 0
    assert got["rotate_next_at"] < time.time() + pam_rotation.RETRY_SECONDS + 5
    # the background form starts one thread and returns at once
    with events.db() as c:
        c.execute("UPDATE pam_targets SET rotate_next_at=? WHERE id=?", (time.time() - 1, t["id"]))
    ssh.fail_change = False
    out = pam_rotation.scheduler_tick()
    assert out["due"] >= 1
    pam_rotation._worker.join(60)
    assert pam_access.get_target("default", t["id"])["rotate_last_ok"] == 1
    # off clears the next run; a move drops the login and the scheduler skips the target
    got = client.put("/api/pam/targets/%d" % t["id"], headers=admin, json={"rotate_schedule": "off"}).json()["target"]
    assert got["rotate_next_at"] is None
    client.put("/api/pam/targets/%d" % t["id"], headers=admin, json={"rotate_schedule": "monthly"})
    client.put("/api/pam/targets/%d" % t["id"], headers=admin, json={"port": 2222})
    with events.db() as c:
        c.execute("UPDATE pam_targets SET rotate_next_at=? WHERE id=?", (time.time() - 1, t["id"]))
    assert ("default", t["id"]) not in pam_rotation.due()


def test_typed_login_drops_pending():
    ssh, t = _ready("rot-typed")
    pam_rotation._set_pending(t["id"], "Pending-Pw-123!")
    assert pam_rotation._pending(t["id"]) == "Pending-Pw-123!"
    client.put("/api/pam/targets/%d" % t["id"], headers=_admin(),
               json={"secret": SECRET, "auth_kind": "password"})
    assert pam_rotation._pending(t["id"]) is None


def main() -> int:
    _boot()
    failed = 0
    try:
        for name, fn in list(globals().items()):
            if not name.startswith("test_") or not callable(fn):
                continue
            try:
                fn()
                print("PASS", name)
            except Exception:  # noqa: BLE001
                failed += 1
                print("FAIL", name)
                traceback.print_exc()
    finally:
        for s in SERVERS:
            s.close()
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
