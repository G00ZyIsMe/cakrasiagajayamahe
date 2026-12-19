"""CAKRA-50 (security review M1, option c): approver changes are not blocked but are
recorded and shown to superadmin, admin and auditor, with the self-approval
pattern flagged.

Run from the project root:
    PYTHONPATH=. python3 server/core/tests/test_cakra50_approver_changes.py
"""
from __future__ import annotations

import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import traceback

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra50-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import auth, events, iam, pam_access, secure_audit, tenancy  # noqa: E402

PW = "Rahasia#2026x"
client = TestClient(webapp.app)
_ids: dict = {}


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    pam_access.init_db()
    tenancy.create_tenant("acme")


def _user(name: str, role: str = "user", actor: str = "boss", tenant: str = "") -> dict:
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor=actor, tenant=tenant)
    return auth.get_user_by_username(name)


def _head(name: str, role: str = "user", tenant: str = "") -> dict:
    u = _user(name, role, actor="superadmin" if tenant else "boss", tenant=tenant)
    return {"Authorization": "Bearer " + auth.create_session(u)["token"]}


def _pos(code: str, tenant: str = "default") -> int:
    return next(p["id"] for p in iam.list_positions(tenant) if p["code"] == code)


def _put(head: dict, name: str, unit=None, code=None):
    uid = auth.get_user_by_username(name)["id"]
    r = client.put("/api/iam/members/%d" % uid, headers=head,
                   json={"unit_id": unit, "position_id": _pos(code) if code else None})
    assert r.status_code == 200, r.text
    return r.json()["profile"]


def _changes(head: dict | None = None) -> list[dict]:
    r = client.get("/api/iam/approver-changes", headers=head or _ids["admin"])
    assert r.status_code == 200, r.text
    return r.json()["changes"]


def _setup() -> None:
    if _ids:
        return
    _ids["admin"] = admin = _head("boss", "admin")
    _ids["u1"] = client.post("/api/iam/units", json={"code": "U1", "name": "Unit 1"},
                             headers=admin).json()["unit"]["id"]
    _ids["u2"] = client.post("/api/iam/units", json={"code": "U2", "name": "Unit 2"},
                             headers=admin).json()["unit"]["id"]


def test_non_approver_change_makes_no_notice():
    _setup()
    _user("staf-a", actor="superadmin")
    before = len(_changes())
    p = _put(_ids["admin"], "staf-a", _ids["u1"], "PNS")
    assert p["approver_change"] is None
    p = _put(_ids["admin"], "staf-a", _ids["u2"], "PAUNIT")  # moved, still not an approver
    assert p["approver_change"] is None
    assert len(_changes()) == before


def test_becoming_approver_makes_notice():
    _setup()
    _user("calon", actor="superadmin")
    _put(_ids["admin"], "calon", _ids["u1"], "PNS")
    p = _put(_ids["admin"], "calon", _ids["u1"], "DANUNIT")
    ch = p["approver_change"]
    assert ch and ch["username"] == "calon" and ch["actor"] == "boss"
    assert (ch["old_layer"], ch["new_layer"]) == (0, 1)
    assert ch["old_position"] == "PNS" and ch["new_position"] == "Danunit"
    assert ch["old_unit"] == ch["new_unit"] == "Unit 1"
    assert not ch["self_change"] and not ch["new_account"]  # created by superadmin
    row = _changes()[0]
    assert row["id"] == ch["id"] and row["ts"] > 0


def test_unit_move_layer_change_and_removal():
    _setup()
    _user("dan", actor="superadmin")
    _put(_ids["admin"], "dan", _ids["u1"], "DANUNIT")
    ch = _put(_ids["admin"], "dan", _ids["u2"], "DANUNIT")["approver_change"]
    assert ch and (ch["old_unit"], ch["new_unit"]) == ("Unit 1", "Unit 2")
    ch = _put(_ids["admin"], "dan", _ids["u2"], "DANTIM")["approver_change"]
    assert ch and (ch["old_layer"], ch["new_layer"]) == (1, 2)
    ch = _put(_ids["admin"], "dan", _ids["u2"], "PNS")["approver_change"]
    assert ch and (ch["old_layer"], ch["new_layer"]) == (2, 0)
    # same position, same unit: nothing new
    assert _put(_ids["admin"], "dan", _ids["u2"], "PNS")["approver_change"] is None


def test_self_change_is_flagged():
    _setup()
    head = _head("adm-self", "admin")
    ch = _put(head, "adm-self", _ids["u1"], "DANTIM")["approver_change"]
    assert ch and ch["self_change"] == 1 and ch["actor"] == "adm-self"
    assert _changes()[0]["self_change"] == 1


def test_fresh_account_by_same_actor_is_flagged():
    _setup()
    _user("boneka", actor="boss")  # boss created it just now
    ch = _put(_ids["admin"], "boneka", _ids["u1"], "DANUNIT")["approver_change"]
    assert ch and ch["new_account"] == 1 and not ch["self_change"]
    # another admin giving the same account a role is not the pattern
    other = _head("adm-other", "admin")
    ch = _put(other, "boneka", _ids["u2"], "DANUNIT")["approver_change"]
    assert ch and ch["new_account"] == 0
    # removing the role is never flagged as the new-account pattern
    ch = _put(_ids["admin"], "boneka", _ids["u2"], "PNS")["approver_change"]
    assert ch and ch["new_account"] == 0


def test_old_account_not_flagged():
    _setup()
    u = _user("lama", actor="boss")
    with events.db() as c:  # pretend the account was created two days ago
        c.execute("UPDATE audit_log SET ts=ts-172800 WHERE action='user_created' AND target=?",
                  (u["username"],))
    ch = _put(_ids["admin"], "lama", _ids["u1"], "DANUNIT")["approver_change"]
    assert ch and ch["new_account"] == 0


def test_position_layer_change_notes_every_holder():
    _setup()
    _user("kasi1", actor="superadmin")
    _user("kasi2", actor="superadmin")
    r = client.post("/api/iam/positions", headers=_ids["admin"],
                    json={"code": "KASI", "name": "Kasi", "can_request": True, "approve_layer": 0})
    assert r.status_code == 200, r.text
    pid = r.json()["position"]["id"]
    _put(_ids["admin"], "kasi1", _ids["u1"], "KASI")
    _put(_ids["admin"], "kasi2", _ids["u2"], "KASI")
    before = len(_changes())
    r = client.put("/api/iam/positions/%d" % pid, headers=_ids["admin"], json={"approve_layer": 1})
    assert r.status_code == 200, r.text
    rows = _changes()
    assert len(rows) == before + 2
    assert {x["username"] for x in rows[:2]} == {"kasi1", "kasi2"}
    assert all(x["cause"] == "position" and x["new_layer"] == 1 for x in rows[:2])
    # renaming only: no notice
    client.put("/api/iam/positions/%d" % pid, headers=_ids["admin"], json={"name": "Kepala Seksi"})
    assert len(_changes()) == before + 2


def test_iam_assign_audit_kept():
    _setup()
    rows = secure_audit.list_log(limit=50, action="IAM_ASSIGN")
    assert rows and any((r.get("detail") or {}).get("user") == "dan" for r in rows), rows[:2]


def test_roles_that_may_see_it():
    _setup()
    for role in ("superadmin", "admin", "auditor"):
        name = "see-" + role
        if role == "superadmin":
            head = {"Authorization": "Bearer " + auth.create_session(
                auth.get_user_by_username("superadmin"))["token"]}
        else:
            head = _head(name, role)
        r = client.get("/api/iam/approver-changes", headers=head)
        assert r.status_code == 200, (role, r.text)
        assert r.json()["changes"], role
    for role in ("operator", "supervisor", "investigator", "user"):
        r = client.get("/api/iam/approver-changes", headers=_head("no-" + role, role))
        assert r.status_code == 403, (role, r.status_code)


def test_tenant_isolation():
    _setup()
    head = _head("acme-aud", "auditor", tenant="acme")
    r = client.get("/api/iam/approver-changes", headers=head)
    assert r.status_code == 200 and r.json()["changes"] == [], r.text


def test_old_rows_drop_out_of_window():
    _setup()
    with events.db() as c:
        c.execute("UPDATE iam_approver_changes SET ts=ts-40*86400 WHERE username='calon'")
    assert all(x["username"] != "calon" for x in _changes())
    assert any(x["username"] == "calon" for x in iam.approver_changes("default", days=60))


def test_pages_show_the_card():
    admin = page_source(webapp.UI_TPL_PATH / "admin.html")
    akses = page_source(webapp.UI_TPL_PATH / "akses.html")
    js = (webapp.UI_TPL_PATH.parent.parent / "ui" / "assets" / "js" / "garuda.js").read_text()
    for page in (admin, akses):
        assert "Perubahan penyetuju" in page and "/api/iam/approver-changes" in page
        assert "Cakra.approverChangeRows" in page and "garuda.js?v=11" in page
    assert "approverChangeRows" in js and "mengubah diri sendiri" in js
    assert "akun baru buatan pelaku" in js
    assert 'staff-only hidden" id="approver-card"' in akses
    panduan = page_source(webapp.UI_TPL_PATH / "panduan.html")
    assert panduan.count("Perubahan penyetuju") >= 3


def _run() -> None:
    _boot()
    fails = 0
    tests = [(k, v) for k, v in globals().items() if k.startswith("test_") and callable(v)]
    for name, fn in tests:
        try:
            fn()
            print("ok  ", name)
        except Exception:
            fails += 1
            print("FAIL", name)
            traceback.print_exc()
    print("%d passed, %d failed" % (len(tests) - fails, fails))
    raise SystemExit(1 if fails else 0)


if __name__ == "__main__":
    _run()
