"""CAKRA-61: operating system of a PAM target (Akses server): typed by the admin,
Windows by default for RDP, and read over SSH from /etc/os-release (uname fallback).

Run from the project root:
    PYTHONPATH=. python3 server/core/tests/test_pam_os.py
"""
from __future__ import annotations

import os
import traceback

try:  # CAKRA-57: temp dirs removed on exit
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-pam-os-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import auth, events, pam_access, secure_audit  # noqa: E402
from server.core.tests.fake_ssh import FakeSSH  # noqa: E402

PW = "Rahasia#2026x"
SECRET = "Sandi-Server-99!"
client = TestClient(webapp.app)
SSH = FakeSSH(password=SECRET)


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    pam_access.init_db()


def _head(name: str, role: str) -> dict:
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin")
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username(name))["token"]}


def _target(name: str, **extra) -> dict:
    body = {"name": name, "host": "127.0.0.1", "port": SSH.port, "login_user": "pamtest",
            "auth_kind": "password", "secret": SECRET, **extra}
    r = client.post("/api/pam/targets", headers=_head("os-admin", "admin"), json=body)
    assert r.status_code == 200, r.text
    return r.json()["target"]


def test_parse_os():
    assert pam_access.parse_os(SSH.os_release) == ("Ubuntu", "22.04")
    centos = 'NAME="CentOS Linux"\nVERSION="7 (Core)"\nID="centos"\nVERSION_ID="7"\n'
    assert pam_access.parse_os(centos) == ("CentOS", "7")
    debian = 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nID=debian\n'
    assert pam_access.parse_os(debian) == ("Debian GNU/Linux", "12")
    assert pam_access.parse_os("Linux 5.15.0-91-generic\n") == ("Linux", "5.15.0-91-generic")
    assert pam_access.parse_os("") == ("", "")


def test_manual_os_and_rdp_default():
    admin = _head("os-admin", "admin")
    t = _target("os-manual", os_name="CentOS", os_version="7.9")
    assert (t["os_name"], t["os_version"], t["os_detected_at"]) == ("CentOS", "7.9", None)
    # a free name is kept as typed (the page offers "Lainnya")
    r = client.put("/api/pam/targets/%d" % t["id"], headers=admin, json={"os_name": "  Rocky   Linux "})
    assert r.json()["target"]["os_name"] == "Rocky Linux"
    # changing the OS is not a move: the stored login stays
    assert r.json()["target"]["has_credential"] is True
    assert client.put("/api/pam/targets/%d" % t["id"], headers=admin,
                      json={"os_name": "x" * 65}).status_code == 400
    rdp = client.post("/api/pam/targets", headers=admin, json={
        "name": "os-rdp", "host": "10.0.0.9", "protocol": "rdp"}).json()["target"]
    assert rdp["os_name"] == "Windows" and rdp["port"] == 3389
    listed = {x["name"]: x for x in client.get("/api/pam/targets", headers=admin).json()["targets"]}
    assert listed["os-rdp"]["os_name"] == "Windows" and listed["os-manual"]["os_version"] == "7.9"
    # detection is SSH only
    r = client.post("/api/pam/targets/%d/detect-os" % rdp["id"], headers=admin)
    assert r.status_code == 400 and "manual" in r.json()["detail"]


def test_detect_needs_a_pinned_key_then_reads_os_release():
    admin = _head("os-admin", "admin")
    t = _target("os-detect")
    r = client.post("/api/pam/targets/%d/detect-os" % t["id"], headers=admin)
    assert r.status_code == 400 and "Uji" in r.json()["detail"], r.text
    assert client.post("/api/pam/targets/%d/test" % t["id"], headers=admin).json()["ok"]
    out = client.post("/api/pam/targets/%d/detect-os" % t["id"], headers=admin).json()
    assert out == {"ok": True, "os_name": "Ubuntu", "os_version": "22.04"}, out
    got = pam_access.get_target("default", t["id"])
    assert got["os_name"] == "Ubuntu" and got["os_detected_at"]
    assert got["tested_at"], "detection keeps the target ready"
    assert any("os-release" in cmd for cmd in SSH.commands)
    # no /etc/os-release: uname -sr
    SSH.os_release = ""
    try:
        out = client.post("/api/pam/targets/%d/detect-os" % t["id"], headers=admin).json()
        assert out == {"ok": True, "os_name": "Linux", "os_version": "5.15.0-91-generic"}, out
    finally:
        SSH.os_release = 'NAME="Ubuntu"\nVERSION_ID="22.04"\nID=ubuntu\n'
    rows = pam_access.audit_log("default")
    assert any(a["action"] == "PAM_TARGET_OS_DETECT" and a["detail"].get("ok") for a in rows)
    assert SECRET not in str(rows)


def test_detect_failure_is_a_short_message():
    admin = _head("os-admin", "admin")
    t = _target("os-wrongpw")
    assert client.post("/api/pam/targets/%d/test" % t["id"], headers=admin).json()["ok"]
    old = SSH.password
    SSH.password = "lain-lagi"
    try:
        out = client.post("/api/pam/targets/%d/detect-os" % t["id"], headers=admin).json()
    finally:
        SSH.password = old
    assert out == {"ok": False, "error": "login ditolak"}, out


def test_only_admin_detects():
    t = _target("os-perm")
    r = client.post("/api/pam/targets/%d/detect-os" % t["id"], headers=_head("os-user", "user"))
    assert r.status_code == 403
    r = client.put("/api/pam/targets/%d" % t["id"], headers=_head("os-user", "user"), json={"os_name": "x"})
    assert r.status_code == 403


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
        SSH.close()
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
