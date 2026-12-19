"""CAKRA-28/29: units and positions, access requests with one or two approval
layers, expiry, the access window, the brokered SSH terminal with recording, and
the audit trail.

Run from the project root:
    python3 -m server.core.tests.test_pam_access
"""
from __future__ import annotations

import json
import os
import socket
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time
import traceback
from concurrent.futures import CancelledError

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-pam-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ["PAM_WATCH_SECONDS"] = "0.3"

from fastapi.testclient import TestClient  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import auth, events, iam, pam_access, secure_audit, tenancy  # noqa: E402
from server.core.tests.fake_ssh import FakeSSH, new_client_key  # noqa: E402

PW = "Rahasia#2026x"
SECRET = "Sandi-Server-99!"
client = TestClient(webapp.app)
SSH = FakeSSH(password=SECRET)
_ids: dict = {}


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    pam_access.init_db()
    from server.core import siem
    siem.init_db()
    tenancy.create_tenant("acme")


def _user(name: str, role: str = "user", tenant: str = "") -> dict:
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant=tenant)
    return auth.get_user_by_username(name)


def _head(name: str, role: str = "user", tenant: str = "") -> dict:
    u = _user(name, role, tenant)
    return {"Authorization": "Bearer " + auth.create_session(u)["token"]}


def _pos(code: str, tenant: str = "default") -> int:
    return next(p["id"] for p in iam.list_positions(tenant) if p["code"] == code)


def _setup() -> None:
    """Unit tree: SATSIBER > UNIT1. Requester ss-fikri (Paunit, UNIT1), Danunit in
    UNIT1, a second Danunit, Dantim in SATSIBER, an outsider Danunit in UNIT2."""
    if _ids:
        return
    admin = _head("admin1", "admin")
    r = client.post("/api/iam/units", json={"code": "SATSIBER", "name": "Satsiber"}, headers=admin)
    assert r.status_code == 200, r.text
    top = r.json()["unit"]["id"]
    u1 = client.post("/api/iam/units", json={"code": "UNIT1", "name": "Unit 1", "parent_id": top},
                     headers=admin).json()["unit"]["id"]
    u2 = client.post("/api/iam/units", json={"code": "UNIT2", "name": "Unit 2", "parent_id": top},
                     headers=admin).json()["unit"]["id"]
    people = {"ss-fikri": (u1, "PAUNIT"), "pns-ani": (u1, "PNS"), "danunit1": (u1, "DANUNIT"),
              "danunit1b": (u1, "DANUNIT"), "dantim": (top, "DANTIM"), "danunit2": (u2, "DANUNIT"),
              "nopos": (u1, None)}
    for name, (unit, code) in people.items():
        uid = _user(name)["id"]
        r = client.put("/api/iam/members/%d" % uid, headers=admin,
                       json={"unit_id": unit, "position_id": _pos(code) if code else None})
        assert r.status_code == 200, r.text
    t1 = client.post("/api/pam/targets", headers=admin, json={
        "name": "srv-satu", "host": "127.0.0.1", "port": SSH.port, "protocol": "ssh",
        "login_user": "pamtest", "auth_kind": "password", "secret": SECRET}).json()["target"]
    t2 = client.post("/api/pam/targets", headers=admin, json={
        "name": "srv-dua", "host": "127.0.0.1", "port": SSH.port, "protocol": "ssh",
        "login_user": "pamtest", "auth_kind": "password", "secret": SECRET,
        "require_second": True}).json()["target"]
    assert client.post("/api/pam/targets/%d/test" % t1["id"], headers=admin).json()["ok"]
    assert client.post("/api/pam/targets/%d/test" % t2["id"], headers=admin).json()["ok"]
    _ids.update(top=top, u1=u1, u2=u2, t1=t1["id"], t2=t2["id"], admin=admin)


def _ask(target: str = "t1", who: str = "ss-fikri", **kw) -> dict:
    body = {"target_id": _ids[target], "reason": "perbaikan layanan", **kw}
    r = client.post("/api/pam/requests", json=body, headers=_head(who))
    assert r.status_code == 200, r.text
    return r.json()["request"]


def _decide(rid: int, who: str, approve: bool = True, note: str = "ok") -> object:
    return client.post("/api/pam/requests/%d/decision" % rid, headers=_head(who),
                       json={"approve": approve, "note": note})


def _actions(**detail) -> list[str]:
    rows = pam_access.audit_log("default", limit=1000)
    return [r["action"] for r in rows if all(r["detail"].get(k) == v for k, v in detail.items())]


# ── IAM ───────────────────────────────────────────────────────────────────
def test_positions_are_data_not_code():
    _setup()
    names = {p["code"]: (p["can_request"], p["approve_layer"]) for p in iam.list_positions("default")}
    assert names["PAUNIT"] == (1, 0) and names["DANUNIT"] == (0, 1) and names["DANTIM"] == (0, 2), names
    admin = _ids["admin"]
    r = client.post("/api/iam/positions", headers=admin,
                    json={"code": "KASI", "name": "Kepala Seksi", "can_request": True, "approve_layer": 1})
    assert r.status_code == 200 and r.json()["position"]["approve_layer"] == 1, r.text
    assert client.post("/api/iam/positions", headers=admin,
                       json={"code": "X", "name": "x", "approve_layer": 3}).status_code == 400
    pid = r.json()["position"]["id"]
    assert client.delete("/api/iam/positions/%d" % pid, headers=admin).status_code == 200
    # a position in use and a unit in use cannot be deleted
    assert client.delete("/api/iam/positions/%d" % _pos("PAUNIT"), headers=admin).status_code == 409
    assert client.delete("/api/iam/units/%d" % _ids["u1"], headers=admin).status_code == 409
    # a unit cannot become its own parent
    assert client.put("/api/iam/units/%d" % _ids["top"], headers=admin,
                      json={"parent_id": _ids["u1"]}).status_code == 400
    assert "IAM_ASSIGN" in _actions(user="ss-fikri")


def test_iam_admin_only_and_per_tenant():
    _setup()
    assert client.post("/api/iam/units", json={"code": "Z", "name": "z"},
                       headers=_head("ss-fikri")).status_code == 403
    assert client.get("/api/iam/members", headers=_head("ss-fikri")).status_code == 403
    assert client.get("/api/iam/members", headers=_head("aud", "auditor")).status_code == 200
    assert client.put("/api/iam/members/1", json={}, headers=_head("aud", "auditor")).status_code == 403
    acme = _head("admin-acme", "admin", "acme")
    # units, users and targets of another tenant are invisible
    assert client.get("/api/iam/units", headers=acme).json()["units"] == []
    assert client.get("/api/pam/targets", headers=acme).json()["targets"] == []
    uid = _user("ss-fikri")["id"]
    assert client.put("/api/iam/members/%d" % uid, json={"unit_id": None},
                      headers=acme).status_code == 404
    assert client.get("/api/iam/units", headers={**acme, "X-Garuda-Tenant": "default"}).status_code == 403
    members = client.get("/api/iam/members", headers=_ids["admin"]).json()["members"]
    fikri = next(m for m in members if m["username"] == "ss-fikri")
    assert fikri["position_name"] == "Paunit" and fikri["unit_name"] == "Unit 1", fikri


# ── approval chain ────────────────────────────────────────────────────────
def test_one_layer():
    _setup()
    req = _ask()
    assert req["status"] == "pending" and req["need_second"] == 0, req
    assert req["waiting_for"] == ["danunit1", "danunit1b"], req["waiting_for"]
    inbox = client.get("/api/pam/requests?scope=approve", headers=_head("danunit1")).json()["requests"]
    assert req["id"] in [r["id"] for r in inbox]
    r = _decide(req["id"], "danunit1")
    assert r.status_code == 200 and r.json()["request"]["status"] == "approved", r.text
    assert r.json()["request"]["phase"] == "active"
    assert {"PAM_REQUEST", "PAM_APPROVE"} <= set(_actions(request_id=req["id"]))


def test_two_layers():
    _setup()
    req = _ask("t2")
    assert req["need_second"] == 1
    assert _decide(req["id"], "dantim").status_code == 403  # layer 2 cannot go first
    r = _decide(req["id"], "danunit1")
    assert r.json()["request"]["status"] == "pending_second", r.text
    assert _decide(req["id"], "danunit1b").status_code == 403  # a layer 1 approver again
    r = _decide(req["id"], "dantim")
    assert r.status_code == 200 and r.json()["request"]["status"] == "approved", r.text
    layers = [(a["layer"], a["approver"]) for a in r.json()["request"]["approvals"]]
    assert layers == [(1, "danunit1"), (2, "dantim")], layers


def test_rejection_needs_a_reason():
    _setup()
    req = _ask("t2")
    assert _decide(req["id"], "danunit1", False, "").status_code == 400
    r = _decide(req["id"], "danunit1", False, "tidak mendesak")
    assert r.json()["request"]["status"] == "rejected"
    assert _decide(req["id"], "danunit1b").status_code == 403  # closed
    assert "PAM_REJECT" in _actions(request_id=req["id"])


def test_wrong_approvers():
    _setup()
    req = _ask()
    for who in ("ss-fikri",   # own request
                "pns-ani",    # a requester position
                "danunit2",   # Danunit of another unit
                "nopos",      # no position
                "dantim"):    # layer 2 position on a layer 1 step
        assert _decide(req["id"], who).status_code == 403, who
    assert _decide(req["id"], "admin1").status_code == 403  # a login role alone is not enough
    # a Danunit cannot approve their own request even in their unit
    iam.update_position("default", _pos("DANUNIT"), can_request=True)
    try:
        own = _ask(who="danunit1")
        assert _decide(own["id"], "danunit1").status_code == 403
        assert _decide(own["id"], "danunit1b").status_code == 200
    finally:
        iam.update_position("default", _pos("DANUNIT"), can_request=False)
    assert "PAM_APPROVE_DENIED" in _actions(request_id=req["id"])


def test_other_tenant():
    _setup()
    req = _ask()
    acme = _head("danunit-acme", "user", "acme")
    r = client.post("/api/pam/requests/%d/decision" % req["id"], headers=acme, json={"approve": True})
    assert r.status_code == 404, r.text
    assert client.post("/api/pam/requests", headers=acme,
                       json={"target_id": _ids["t1"], "reason": "coba coba"}).status_code == 403
    assert client.get("/api/pam/requests?scope=all", headers=_head("aud-acme", "auditor", "acme")
                      ).json()["requests"] == []


def test_requester_needs_position_and_unit():
    _setup()
    for who in ("nopos", "danunit1"):
        r = client.post("/api/pam/requests", headers=_head(who),
                        json={"target_id": _ids["t1"], "reason": "perlu akses"})
        assert r.status_code == 403, (who, r.text)
    assert client.post("/api/pam/requests", headers=_head("ss-fikri"),
                       json={"target_id": _ids["t1"], "reason": "x"}).status_code == 400


def test_expiry():
    _setup()
    req = _ask()
    with events.db() as c:
        c.execute("UPDATE pam_requests SET expires_at=? WHERE id=?", (time.time() - 1, req["id"]))
    assert _decide(req["id"], "danunit1").status_code == 403
    assert pam_access.get_request("default", req["id"])["status"] == "expired"
    assert "PAM_EXPIRE" in _actions(request_id=req["id"])
    # ttl is the smaller of the setting and the window end
    short = _ask(hours=0.5)
    assert abs(short["expires_at"] - short["end_at"]) < 1, short


def test_default_window_and_settings():
    _setup()
    req = _ask()
    assert abs((req["end_at"] - req["start_at"]) - 8 * 3600) < 2, req
    admin = _ids["admin"]
    assert client.put("/api/pam/settings", headers=_head("ss-fikri"), json={"default_hours": 2}).status_code == 403
    assert client.put("/api/pam/settings", headers=admin, json={"default_hours": 100}).status_code == 400
    r = client.put("/api/pam/settings", headers=admin, json={"default_hours": 4, "max_hours": 12})
    assert r.status_code == 200, r.text
    try:
        req = _ask()
        assert abs((req["end_at"] - req["start_at"]) - 4 * 3600) < 2
        r = client.post("/api/pam/requests", headers=_head("ss-fikri"),
                        json={"target_id": _ids["t1"], "reason": "lama sekali", "hours": 13})
        assert r.status_code == 400, r.text
    finally:
        client.put("/api/pam/settings", headers=admin, json={"default_hours": 8, "max_hours": 72})


# ── credentials ───────────────────────────────────────────────────────────
def test_credentials_never_reach_the_browser():
    _setup()
    admin = _ids["admin"]
    texts = [client.get("/api/pam/targets", headers=admin).text,
             client.get("/api/pam/targets", headers=_head("ss-fikri")).text,
             client.put("/api/pam/targets/%d" % _ids["t1"], headers=admin, json={"note": "x"}).text,
             client.get("/api/pam/audit", headers=admin).text,
             client.get("/api/pam/requests?scope=all", headers=admin).text]
    for t in texts:
        assert SECRET not in t, t[:200]
    target = client.get("/api/pam/targets", headers=admin).json()["targets"][0]
    assert target["has_credential"] is True and "secret" not in target and "blob" not in target
    with events.db() as c:
        raw = b"".join(bytes(r["blob"]) for r in c.execute("SELECT blob FROM pam_secrets"))
        dump = "\n".join(c.iterdump())
    assert SECRET.encode() not in raw and SECRET not in dump
    assert SECRET not in open(os.path.join(os.environ["DATA_DIR"], "audit.jsonl")).read()
    # only an admin stores a credential
    r = client.put("/api/pam/targets/%d" % _ids["t1"], headers=_head("ss-fikri"),
                   json={"secret": "x", "auth_kind": "password"})
    assert r.status_code == 403


def test_key_login_and_host_key_pin():
    _setup()
    text, key = new_client_key()
    ssh = FakeSSH(pubkey=key)
    try:
        admin = _ids["admin"]
        t = client.post("/api/pam/targets", headers=admin, json={
            "name": "srv-key", "host": "127.0.0.1", "port": ssh.port, "login_user": "pamtest",
            "auth_kind": "key", "secret": text}).json()["target"]
        assert t["auth_kind"] == "key" and t["host_key_fp"] is None
        out = client.post("/api/pam/targets/%d/test" % t["id"], headers=admin).json()
        assert out["ok"] and out["pinned_now"] and ssh.logins == ["key"], out
        bad = client.post("/api/pam/targets", headers=admin, json={
            "name": "srv-bad", "host": "127.0.0.1", "port": 22, "auth_kind": "key", "secret": "bukan key"})
        assert bad.status_code == 400
    finally:
        ssh.close()
    # another server answering on a pinned address is refused (host key changed)
    other = FakeSSH(password=SECRET)
    try:
        # a moved target loses its stored secret: it is typed again with the change
        client.put("/api/pam/targets/%d" % _ids["t1"], headers=admin,
                   json={"port": other.port, "secret": SECRET, "auth_kind": "password"})
        out = client.post("/api/pam/targets/%d/test" % _ids["t1"], headers=admin).json()
        assert out["ok"] is False and "berubah" in out["error"], out
    finally:
        client.put("/api/pam/targets/%d" % _ids["t1"], headers=admin,
                   json={"port": SSH.port, "secret": SECRET, "auth_kind": "password"})
        other.close()
        # moving it back makes it untested again: one Uji koneksi makes it ready
        assert client.post("/api/pam/targets/%d/test" % _ids["t1"], headers=admin).json()["ok"]


def test_moving_a_target_drops_its_secret():
    _setup()
    admin = _ids["admin"]
    t = client.post("/api/pam/targets", headers=admin, json={
        "name": "srv-move", "host": "127.0.0.1", "port": SSH.port, "login_user": "pamtest",
        "auth_kind": "password", "secret": SECRET}).json()["target"]
    url = "/api/pam/targets/%d" % t["id"]
    assert t["has_credential"] is True
    # harmless edits keep it
    r = client.put(url, headers=admin, json={"note": "x", "host": "127.0.0.1", "port": SSH.port}).json()["target"]
    assert r["has_credential"] is True
    for change in ({"host": "localhost"}, {"port": SSH.port + 1}, {"login_user": "lain"},
                   {"reset_host_key": True}):
        client.put(url, headers=admin, json={"secret": SECRET, "auth_kind": "password"})
        assert client.get("/api/pam/targets", headers=admin).json()["targets"]
        r = client.put(url, headers=admin, json=change).json()["target"]
        assert r["has_credential"] is False, change
        out = client.post(url + "/test", headers=admin).json()
        assert out["ok"] is False and "belum diisi" in out["error"], out
    assert "PAM_CREDENTIAL_CLEARED" in _actions(target_id=t["id"])


def test_untested_target_cannot_be_used():
    """CAKRA-41 U5: a server is "belum diuji" until Uji koneksi succeeds. Until then it is
    not ready: no new request, no approval, and the terminal says one plain sentence."""
    _setup()
    admin = _ids["admin"]
    t = client.post("/api/pam/targets", headers=admin, json={
        "name": "srv-baru", "host": "127.0.0.1", "port": SSH.port, "login_user": "pamtest",
        "auth_kind": "password", "secret": SECRET}).json()["target"]
    assert t["ready"] is False and t["tested_at"] is None, t
    listed = client.get("/api/pam/targets", headers=_head("ss-fikri")).json()["targets"]
    assert next(x for x in listed if x["id"] == t["id"])["ready"] is False
    assert next(x for x in listed if x["id"] == _ids["t1"])["ready"] is True
    r = client.post("/api/pam/requests", headers=_head("ss-fikri"),
                    json={"target_id": t["id"], "reason": "perbaikan layanan"})
    assert r.status_code == 409 and "belum siap" in r.json()["detail"], r.text
    # a test makes it ready; a request made then cannot be approved once the server moves
    assert client.post("/api/pam/targets/%d/test" % t["id"], headers=admin).json()["ok"]
    assert client.get("/api/pam/targets", headers=admin).json()["targets"]
    _ids["t-baru"] = t["id"]
    req = _ask("t-baru")
    assert req["target_ready"] is True, req
    for key in ("target_auth", "target_fp", "target_tested"):
        assert key not in req
    client.put("/api/pam/targets/%d" % t["id"], headers=admin,
               json={"login_user": "lain", "secret": SECRET, "auth_kind": "password"})
    moved = client.get("/api/pam/targets", headers=admin).json()["targets"]
    assert next(x for x in moved if x["id"] == t["id"])["ready"] is False
    inbox = client.get("/api/pam/requests?scope=approve", headers=_head("danunit1")).json()["requests"]
    row = next(x for x in inbox if x["id"] == req["id"])
    assert row["target_ready"] is False  # still listed, so it can be rejected
    r = _decide(req["id"], "danunit1")
    assert r.status_code == 409 and "Uji koneksi" in r.json()["detail"], r.text
    assert pam_access.get_request("default", req["id"])["status"] == "pending"
    assert "PAM_APPROVE_DENIED" in _actions(request_id=req["id"])
    assert _decide(req["id"], "danunit1", False, "server belum siap").status_code == 200
    # a request approved earlier: the terminal refuses with one plain sentence
    client.put("/api/pam/targets/%d" % t["id"], headers=admin,
               json={"login_user": "pamtest", "secret": SECRET, "auth_kind": "password"})
    assert client.post("/api/pam/targets/%d/test" % t["id"], headers=admin).json()["ok"]
    req = _ask("t-baru")
    assert _decide(req["id"], "danunit1").status_code == 200
    client.put("/api/pam/targets/%d" % t["id"], headers=admin, json={"reset_host_key": True})
    seen = b""
    try:
        with _ws(req["id"], "ss-fikri") as ws:
            while True:
                seen += ws.receive_bytes()
    except WebSocketDisconnect as exc:
        assert exc.code == 4403, exc.code
    assert seen.count(b"Server belum siap dipakai. Hubungi admin.") == 1, seen
    assert b"host key" not in seen
    whys = [r["detail"]["why"] for r in pam_access.audit_log("default", limit=1000)
            if r["action"] == "PAM_LOGIN_DENIED" and r["detail"].get("request_id") == req["id"]]
    assert whys and "host key" in whys[0], whys  # the log keeps the technical reason
    # the same password typed again keeps the server ready
    client.put("/api/pam/targets/%d" % _ids["t1"], headers=admin,
               json={"secret": SECRET, "auth_kind": "password"})
    assert next(x for x in client.get("/api/pam/targets", headers=admin).json()["targets"]
                if x["id"] == _ids["t1"])["ready"] is True


def test_new_secret_needs_a_new_test():
    """A new password or key on the same host, port and login has not been tried yet:
    the server goes back to "belum diuji" until Uji koneksi passes again."""
    _setup()
    admin = _ids["admin"]
    t = client.post("/api/pam/targets", headers=admin, json={
        "name": "srv-sandi", "host": "127.0.0.1", "port": SSH.port, "login_user": "pamtest",
        "auth_kind": "password", "secret": SECRET}).json()["target"]
    url = "/api/pam/targets/%d" % t["id"]

    def state() -> dict:
        return next(x for x in client.get("/api/pam/targets", headers=admin).json()["targets"]
                    if x["id"] == t["id"])

    assert client.post(url + "/test", headers=admin).json()["ok"]
    assert state()["ready"] is True and state()["tested_at"]
    r = client.put(url, headers=admin, json={"secret": SECRET + "-baru", "auth_kind": "password"})
    assert r.status_code == 200, r.text
    assert state()["ready"] is False and state()["tested_at"] is None, state()
    assert state()["has_credential"] is True
    r = client.post("/api/pam/requests", headers=_head("ss-fikri"),
                    json={"target_id": t["id"], "reason": "perbaikan layanan"})
    assert r.status_code == 409, r.text
    # the old password is right again: one test makes it ready
    client.put(url, headers=admin, json={"secret": SECRET, "auth_kind": "password"})
    assert state()["tested_at"] is None
    assert client.post(url + "/test", headers=admin).json()["ok"]
    assert state()["ready"] is True


def test_old_pinned_targets_count_as_tested():
    """init_db adds tested_at to an existing database: pinned targets with a credential
    passed a test before and stay ready, the others wait for Uji koneksi."""
    _setup()
    with events.db() as c:
        c.execute("ALTER TABLE pam_targets DROP COLUMN tested_at")
    pam_access.init_db()
    by_name = {t["name"]: t for t in pam_access.list_targets("default")}
    assert by_name["srv-satu"]["ready"] is True, by_name["srv-satu"]
    assert by_name["srv-baru"]["ready"] is False  # its pin was reset above
    pam_access.init_db()  # a second start changes nothing
    assert pam_access.list_targets("default")


def test_test_target_hides_errors_and_honours_the_allowlist():
    _setup()
    admin = _ids["admin"]
    dead = socket.socket()
    dead.bind(("127.0.0.1", 0))
    port = dead.getsockname()[1]
    dead.close()  # nothing listens here now
    t = client.post("/api/pam/targets", headers=admin, json={
        "name": "srv-dead", "host": "127.0.0.1", "port": port, "login_user": "pamtest",
        "auth_kind": "password", "secret": SECRET}).json()["target"]
    out = client.post("/api/pam/targets/%d/test" % t["id"], headers=admin).json()
    assert out == {"ok": False, "error": "tidak bisa tersambung"}, out
    bad = client.post("/api/pam/targets", headers=admin, json={
        "name": "srv-pw", "host": "127.0.0.1", "port": SSH.port, "login_user": "pamtest",
        "auth_kind": "password", "secret": "salah"}).json()["target"]
    assert client.post("/api/pam/targets/%d/test" % bad["id"], headers=admin).json()["error"] == "login ditolak"
    os.environ["PAM_TARGET_ALLOW_CIDRS"] = "10.0.0.0/8, 192.168.0.0/16"
    try:
        out = client.post("/api/pam/targets/%d/test" % t["id"], headers=admin).json()
        assert out["ok"] is False and "luar" in out["error"], out
        os.environ["PAM_TARGET_ALLOW_CIDRS"] = "127.0.0.0/8"
        out = client.post("/api/pam/targets/%d/test" % t["id"], headers=admin).json()
        assert out["error"] == "tidak bisa tersambung", out
    finally:
        os.environ.pop("PAM_TARGET_ALLOW_CIDRS", None)


def test_full_recording_ends_the_session():
    _setup()
    req = _ask()
    assert _decide(req["id"], "danunit1").status_code == 200
    old = pam_access.REC_MAX_BYTES
    pam_access.REC_MAX_BYTES = 2500
    try:
        with _ws(req["id"], "ss-fikri") as ws:
            _read_until(ws, b"$ ")
            seen = b""
            try:
                for _ in range(60):
                    ws.send_bytes(b"x" * 200 + b"\r")
                    seen += ws.receive_bytes()
                    if b"Rekaman penuh" in seen:
                        break
                seen += _read_until(ws, b"Rekaman penuh")
            except WebSocketDisconnect:
                pass
            assert b"Rekaman penuh, sesi ditutup" in seen, seen[-200:]
    finally:
        pam_access.REC_MAX_BYTES = old
    for _ in range(50):
        sessions = client.get("/api/pam/sessions", headers=_ids["admin"]).json()["sessions"]
        s = next(x for x in sessions if x["request_id"] == req["id"])
        if s["ended_at"]:
            break
        time.sleep(0.1)
    assert s["ended_at"] and s["end_reason"] == "RECORDING_FULL", s
    assert "PAM_RECORDING_FULL" in _actions(session_id=s["id"])


# ── login through the PAM ─────────────────────────────────────────────────
def _ws(rid: int, who: str):
    token = _head(who)["Authorization"].split()[1]
    return client.websocket_connect("/ws/pam/%d" % rid, headers={
        "cookie": "garuda_token=" + token, "origin": "http://testserver"})


def _refused(rid: int, who: str) -> int | None:
    try:
        with _ws(rid, who) as ws:
            while True:
                ws.receive_bytes()
    except WebSocketDisconnect as exc:
        return exc.code
    except CancelledError:
        return None


def _read_until(ws, word: bytes, limit: int = 40) -> bytes:
    seen = b""
    for _ in range(limit):
        seen += ws.receive_bytes()
        if word in seen:
            return seen
    raise AssertionError(seen)


def test_session_inside_the_window_is_recorded():
    _setup()
    req = _ask()
    assert _decide(req["id"], "danunit1").status_code == 200
    with _ws(req["id"], "ss-fikri") as ws:
        _read_until(ws, b"$ ")
        ws.send_bytes(b"whoami\r")
        _read_until(ws, b"out:whoami")
        ws.send_bytes(b"exit\r")
        _read_until(ws, b"sesi ditutup")
    for _ in range(50):  # the handler closes the session row just after the socket
        sessions = client.get("/api/pam/sessions", headers=_ids["admin"]).json()["sessions"]
        s = next(x for x in sessions if x["request_id"] == req["id"])
        if s["ended_at"]:
            break
        time.sleep(0.1)
    assert s["ended_at"] and s["end_reason"] == "shell selesai" and s["has_recording"], s
    assert s["bytes_in"] >= 12 and s["bytes_out"] > 0, s
    raw = (pam_access.rec_dir() / ("%d.rec" % s["id"])).read_bytes()
    assert b"whoami" not in raw  # sealed on disk
    r = client.get("/api/pam/sessions/%d/recording" % s["id"], headers=_head("aud", "auditor"))
    assert r.status_code == 200, r.text
    lines = r.text.strip().splitlines()
    assert json.loads(lines[0])["version"] == 2
    events_ = [json.loads(x) for x in lines[1:]]
    assert any(e[1] == "i" and "whoami" in e[2] for e in events_)
    assert any(e[1] == "o" and "out:whoami" in e[2] for e in events_)
    assert SECRET not in r.text
    # the requester sees their session but not the recording
    assert client.get("/api/pam/sessions/%d/recording" % s["id"], headers=_head("ss-fikri")).status_code == 403
    mine = client.get("/api/pam/sessions", headers=_head("ss-fikri")).json()["sessions"]
    assert {x["username"] for x in mine} == {"ss-fikri"}
    acts = _actions(request_id=req["id"])
    assert {"PAM_SESSION_START", "PAM_SESSION_END"} <= set(acts), acts
    assert "PAM_RECORDING_VIEW" in _actions(session_id=s["id"])


def test_no_session_outside_the_window():
    _setup()
    pending = _ask()
    assert _refused(pending["id"], "ss-fikri") == 4403  # not approved yet
    later = _ask(start_at=time.time() + 3600)
    assert _decide(later["id"], "danunit1").status_code == 200
    assert _refused(later["id"], "ss-fikri") == 4403  # window not started
    over = _ask()
    assert _decide(over["id"], "danunit1").status_code == 200
    with events.db() as c:
        c.execute("UPDATE pam_requests SET end_at=? WHERE id=?", (time.time() - 1, over["id"]))
    assert _refused(over["id"], "ss-fikri") == 4403  # window ended
    assert _refused(over["id"], "pns-ani") == 4403   # someone else's request
    whys = [r["detail"]["why"] for r in pam_access.audit_log("default", limit=1000)
            if r["action"] == "PAM_LOGIN_DENIED"]
    assert any("belum mulai" in w for w in whys) and any("sudah berakhir" in w for w in whys), whys
    assert any("milik user lain" in w for w in whys) and any("pending" in w for w in whys), whys


def test_session_ends_with_the_window_and_on_revoke():
    _setup()
    req = _ask()
    assert _decide(req["id"], "danunit1").status_code == 200
    with _ws(req["id"], "ss-fikri") as ws:
        _read_until(ws, b"$ ")
        with events.db() as c:
            c.execute("UPDATE pam_requests SET end_at=? WHERE id=?", (time.time(), req["id"]))
        _read_until(ws, "jendela akses berakhir".encode())
    req = _ask()
    assert _decide(req["id"], "danunit1").status_code == 200
    with _ws(req["id"], "ss-fikri") as ws:
        _read_until(ws, b"$ ")
        r = client.post("/api/pam/requests/%d/revoke" % req["id"], headers=_ids["admin"], json={"note": "uji"})
        assert r.status_code == 200 and r.json()["request"]["status"] == "revoked"
        _read_until(ws, "dicabut".encode())
    assert "PAM_REVOKE" in _actions(request_id=req["id"])


def _direct(target_id: int, who: str, role: str = "admin", note: str = "cek log setelah gangguan"):
    return client.post("/api/pam/targets/%d/direct" % target_id, headers=_head(who, role),
                       json={"note": note})


def test_direct_terminal_for_admins_only():
    """CAKRA-73: Buka terminal on the Server tab, without a request."""
    _setup()
    # a user, an auditor and an approver keep the request flow
    for who, role in (("ss-fikri", "user"), ("aud", "auditor"), ("danunit1", "user")):
        r = _direct(_ids["t1"], who, role)
        assert r.status_code == 403, (who, r.status_code, r.text)
    denied = [r for r in pam_access.audit_log("default", limit=1000) if r["action"] == "PAM_DIRECT_DENIED"]
    assert {r["actor"] for r in denied} >= {"ss-fikri", "aud", "danunit1"}, denied
    # a reason is required
    assert _direct(_ids["t1"], "admin1", note="").status_code == 400
    assert _direct(_ids["t1"], "admin1", note="  ab ").status_code == 400
    # RDP: no web desktop yet
    rdp = client.post("/api/pam/targets", headers=_ids["admin"], json={
        "name": "srv-rdp", "host": "127.0.0.1", "port": 3389, "protocol": "rdp",
        "login_user": "Administrator", "auth_kind": "password", "secret": SECRET}).json()["target"]
    r = _direct(rdp["id"], "admin1")
    assert r.status_code == 400 and r.json()["detail"] == pam_access.DIRECT_RDP, r.text
    # another tenant's server is not found
    r = client.post("/api/pam/targets/%d/direct" % _ids["t1"], headers=_head("adm-acme", "admin", "acme"),
                    json={"note": "cek layanan acme"})
    assert r.status_code == 404, r.text
    assert not any(x["action"] == "PAM_DIRECT_OPEN" for x in pam_access.audit_log("default", limit=1000))


def test_direct_terminal_is_recorded_and_audited():
    _setup()
    before = time.time()
    r = _direct(_ids["t1"], "admin1", note="cek log layanan")
    assert r.status_code == 200, r.text
    req = r.json()["request"]
    assert req["status"] == "approved" and req["direct"] == 1 and req["phase"] == "active", req
    assert req["reason"] == "cek log layanan" and req["username"] == "admin1"
    hours = pam_access.settings("default")["default_hours"]
    assert abs(req["end_at"] - req["start_at"] - hours * 3600) < 2 and req["start_at"] >= before - 1, req
    assert req["approvals"][0]["decision"] == "direct", req
    assert SECRET not in r.text and "secret" not in req
    # another admin cannot ride on it
    assert _refused(req["id"], "admin2") == 4403
    token = _head("admin1", "admin")
    with _ws(req["id"], "admin1") as ws:
        _read_until(ws, b"$ ")
        ws.send_bytes(b"uptime\r")
        _read_until(ws, b"out:uptime")
        ws.send_bytes(b"exit\r")
        _read_until(ws, b"sesi ditutup")
    for _ in range(50):
        sessions = client.get("/api/pam/sessions", headers=token).json()["sessions"]
        s = next(x for x in sessions if x["request_id"] == req["id"])
        if s["ended_at"]:
            break
        time.sleep(0.1)
    assert s["ended_at"] and s["has_recording"] and s["direct"] == 1, s
    rec = client.get("/api/pam/sessions/%d/recording" % s["id"], headers=_head("aud", "auditor"))
    assert rec.status_code == 200 and "out:uptime" in rec.text and SECRET not in rec.text
    acts = _actions(request_id=req["id"])
    assert {"PAM_DIRECT_OPEN", "PAM_SESSION_START", "PAM_SESSION_END"} <= set(acts), acts
    row = next(x for x in pam_access.audit_log("default", limit=1000)
               if x["action"] == "PAM_DIRECT_OPEN" and x["detail"].get("request_id") == req["id"])
    assert row["actor"] == "admin1" and row["detail"]["target"] == "srv-satu"
    assert row["detail"]["reason"] == "cek log layanan"
    # one session per opening, like an approved request
    assert _refused(req["id"], "admin1") == 4403
    # it shows in the request lists too
    allr = client.get("/api/pam/requests?scope=all", headers=_head("aud", "auditor")).json()["requests"]
    assert any(x["id"] == req["id"] and x["direct"] == 1 for x in allr)


# ── CAKRA-84: review CAKRA-82 N6, N7 ─────────────────────────────────────
def _alerts(rid: int) -> list[dict]:
    with events.db() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM siem_detections WHERE rule_id='PAM-DIRECT-001'")]
    return [r for r in rows if ("#%d" % rid) in str(r.get("entity"))]


def test_n7_direct_refused_on_two_layer_and_unit_servers_and_alerted():
    _setup()
    r = _direct(_ids["t2"], "admin1", note="cek log layanan")   # require_second
    assert r.status_code == 403 and r.json()["detail"] == pam_access.DIRECT_TWO_LAYER, r.text
    admin = _ids["admin"]
    t3 = client.post("/api/pam/targets", headers=admin, json={
        "name": "srv-unit", "host": "127.0.0.1", "port": SSH.port, "protocol": "ssh",
        "login_user": "pamtest", "auth_kind": "password", "secret": SECRET,
        "unit_id": _ids["u1"]}).json()["target"]
    assert client.post("/api/pam/targets/%d/test" % t3["id"], headers=admin).json()["ok"]
    r = _direct(t3["id"], "admin1")
    assert r.status_code == 403 and r.json()["detail"] == pam_access.DIRECT_UNIT, r.text
    listed = client.get("/api/pam/targets", headers=admin).json()["targets"]
    why = {x["id"]: x.get("direct_block") for x in listed}
    assert why[_ids["t2"]] == pam_access.DIRECT_TWO_LAYER and why[t3["id"]] == pam_access.DIRECT_UNIT
    assert not why[_ids["t1"]]
    # an allowed server: every direct open is an alert (PAM-DIRECT-001)
    r = _direct(_ids["t1"], "admin1")
    assert r.status_code == 200, r.text
    rid = r.json()["request"]["id"]
    al = _alerts(rid)
    assert al and al[0]["severity"] in ("medium", "high") and "admin1" in al[0]["title"], al


def test_n6_direct_request_dies_with_the_admin_role():
    """PoC poc_d_direct_after_demotion.py: a direct request made while admin still
    gave a shell after the demotion."""
    _setup()
    _user("admin-turun", "admin")
    r = _direct(_ids["t1"], "admin-turun")
    assert r.status_code == 200, r.text
    rid = r.json()["request"]["id"]
    uid = auth.get_user_by_username("admin-turun")["id"]
    auth.update_user(uid, role="user", actor="admin")
    assert _refused(rid, "admin-turun") == 4403
    assert "PAM_LOGIN_DENIED" in _actions(request_id=rid)
    # a live direct shell ends when the role changes
    auth.update_user(uid, role="admin", actor="admin")
    rid = _direct(_ids["t1"], "admin-turun").json()["request"]["id"]
    with _ws(rid, "admin-turun") as ws:
        _read_until(ws, b"$ ")
        auth.update_user(uid, role="user", actor="admin")
        _read_until(ws, "peran pemilik akses langsung berubah".encode())


def test_n6_direct_request_expires_fast_and_one_per_server():
    _setup()
    first = _direct(_ids["t1"], "admin1").json()["request"]["id"]
    second = _direct(_ids["t1"], "admin1").json()["request"]["id"]
    assert pam_access.get_request("default", first)["status"] == "expired"
    assert _refused(first, "admin1") == 4403
    with events.db() as c:
        c.execute("UPDATE pam_requests SET created_at=? WHERE id=?",
                  (time.time() - pam_access.DIRECT_OPEN_SECONDS - 5, second))
    assert _refused(second, "admin1") == 4403
    third = _direct(_ids["t1"], "admin1").json()["request"]["id"]
    with events.db() as c:
        c.execute("UPDATE pam_requests SET created_at=? WHERE id=?",
                  (time.time() - pam_access.DIRECT_OPEN_SECONDS - 5, third))
    assert pam_access.sweep() >= 1
    assert pam_access.get_request("default", third)["status"] == "expired"


def test_n26_recorder_failure_closes_ssh_and_session():
    _setup()
    req = _ask()
    assert _decide(req["id"], "danunit1").status_code == 200
    real = pam_access.Recorder

    def broken(*a, **kw):
        raise OSError("disk penuh")
    pam_access.Recorder = broken
    try:
        assert _refused(req["id"], "ss-fikri") == 4500
    finally:
        pam_access.Recorder = real
    with events.db() as c:
        s = c.execute("SELECT * FROM pam_sessions WHERE request_id=?", (req["id"],)).fetchone()
    assert s and s["ended_at"] and "rekaman gagal" in s["end_reason"], dict(s) if s else s
    assert pam_access.get_request("default", req["id"])["status"] == "used"


def test_wrong_password_is_logged():
    _setup()
    admin = _ids["admin"]
    # the password was changed on the server itself after the last Uji koneksi
    SSH.password = "diganti-di-server"
    try:
        req = _ask()
        assert _decide(req["id"], "danunit1").status_code == 200
        assert _refused(req["id"], "ss-fikri") == 4502
        assert "PAM_LOGIN_FAILED" in _actions(request_id=req["id"])
    finally:
        SSH.password = SECRET


def test_per_user_log():
    _setup()
    mine = client.get("/api/pam/audit", headers=_head("ss-fikri")).json()["audit"]
    assert mine and all(r["actor"] == "ss-fikri" or r["detail"].get("user") == "ss-fikri" for r in mine)
    assert {"PAM_REQUEST", "PAM_LOGIN_DENIED"} <= {r["action"] for r in mine}
    # a requester cannot read somebody else's log by asking
    other = client.get("/api/pam/audit?user=danunit1", headers=_head("ss-fikri")).json()["audit"]
    assert all(r["actor"] == "ss-fikri" or r["detail"].get("user") == "ss-fikri" for r in other)
    staff = client.get("/api/pam/audit?user=danunit1", headers=_head("aud", "auditor")).json()["audit"]
    assert staff and all(r["actor"] == "danunit1" or r["detail"].get("user") == "danunit1" for r in staff)
    acme = client.get("/api/pam/audit", headers=_head("aud-acme", "auditor", "acme")).json()["audit"]
    assert acme == []
    assert secure_audit.verify_chain(full=True)["ok"] is True


def test_page_for_every_role():
    for who, role in (("ss-fikri", "user"), ("aud", "auditor"), ("admin1", "admin")):
        r = client.get("/akses.html", headers=_head(who, role), follow_redirects=False)
        assert r.status_code == 200 and "Akses Server" in r.text, (who, r.status_code)
    assert client.get("/akses", follow_redirects=False).status_code == 303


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
