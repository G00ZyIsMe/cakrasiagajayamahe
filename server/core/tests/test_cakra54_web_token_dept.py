"""CAKRA-54 (CAKRA-40 M7): one browser-extension (web) token per department.

- a web token needs a department, a unit of the tenant (API and module);
- events sent with it carry the token's department in their signals, never the
  one in the payload; endpoint tokens and the panel add none;
- the token list, the flow page (filter + detail) and browser/config show it;
- a renamed unit shows its new name; a unit used by a token is not deleted;
- old web tokens without a department keep working ("Tanpa departemen (lama)");
- revoking (e.g. a PC was lost) refuses the token and is audited with the reason;
- the upgrade adds the columns at startup;
- Pengaturan > Koneksi, Panduan and docs describe it.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra54_web_token_dept.py
"""
from __future__ import annotations

import json
import os
import time
try:  # CAKRA-57: temp dirs removed on exit
    from _pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra54-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import (auth, dlp, dlp_token_bind, events, iam,  # noqa: E402
                         secure_audit, siem, soar, tenancy)

ROOT = Path(__file__).resolve().parents[3]
UI = ROOT / "server" / "web" / "templates" / "ui"
PW = "Rahasia#2026x"
client = TestClient(webapp.app)
UNITS: dict[str, int] = {}


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    for mod in (siem, soar, dlp, iam):
        mod.init_db()
    auth.ensure_superadmin()
    tenancy.create_tenant("lain")
    UNITS["KEU"] = iam.create_unit("default", "KEU", "Keuangan", actor="test")["id"]
    UNITS["SDM"] = iam.create_unit("default", "SDM", "SDM", actor="test")["id"]
    UNITS["LAIN"] = iam.create_unit("lain", "OPS", "Operasi", actor="test")["id"]


def _head(role: str, tenant: str = "default") -> dict:
    name = "%s-c54-%s" % (role, tenant)
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant=tenant)
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username(name))["token"]}


def _web_event(n: str, **over) -> dict:
    ev = {"channel": "web", "user": "budi", "host": "WS-%s" % n, "policy": "BROWSER-UPLOAD",
          "action": "report", "severity": "low", "activity": "upload",
          "url": "https://drive.example.com/c54-%s-%s" % (n, time.time()),
          "path": "c54-%s.xlsx" % n}
    ev.update(over)
    return ev


def _ingest(token: str, body: dict):
    return client.post("/api/dlp/ingest", json=body, headers={"X-DLP-Token": token})


def _signals(marker: str) -> list[dict]:
    with events.db() as c:
        return [json.loads(r["signals_json"] or "{}") for r in c.execute(
            "SELECT signals_json FROM siem_events WHERE raw_json LIKE ?", ("%" + marker + "%",))]


def _tok(tid: int, tenant: str | None = None) -> dict:
    return next(t for t in dlp.list_ingest_tokens(tenant) if t["id"] == tid)


def _audits(action: str) -> list[str]:
    with events.db() as c:
        return [r["detail"] for r in c.execute("SELECT detail FROM audit WHERE action=?", (action,))]


# ── making a web token ──────────────────────────────────────────────────────
def test_web_token_needs_a_department() -> None:
    op = _head("operator")
    r = client.post("/api/dlp/tokens", headers=op, json={"channel": "web", "name": "x"})
    assert r.status_code == 400 and "departemen" in r.json()["detail"].lower(), r.text
    r = client.post("/api/dlp/tokens", headers=op, json={"channel": "web", "unit_id": 999999})
    assert r.status_code == 400 and "tidak ditemukan" in r.json()["detail"], r.text
    # a unit of another tenant is not a department of this one
    r = client.post("/api/dlp/tokens", headers=op, json={"channel": "web", "unit_id": UNITS["LAIN"]})
    assert r.status_code == 400, r.text
    r = client.post("/api/dlp/tokens", headers=op, json={"channel": "web", "unit_id": UNITS["KEU"]})
    assert r.status_code == 200, r.text
    made = r.json()
    assert made["department"] == {"id": UNITS["KEU"], "code": "KEU", "name": "Keuangan"}, made
    t = _tok(made["id"])
    assert t["binding"] == "dept" and t["name"] == "Keuangan", t
    assert t["department"]["code"] == "KEU" and t["dept_unit_id"] == UNITS["KEU"], t
    assert any("#%d web" % made["id"] in a and "dept=KEU" in a for a in _audits("DLP_TOKEN_ADD"))
    # the module says the same to every caller
    try:
        dlp.create_ingest_token("web", "cli")
        raise AssertionError("web token without a department")
    except ValueError as e:
        assert "departemen" in str(e).lower()
    # endpoint tokens need no department and get none
    ep = dlp.create_ingest_token("endpoint", "pc", host="PC-C54", unit_id=UNITS["KEU"])
    assert _tok(ep["id"])["binding"] == "pc" and _tok(ep["id"])["department"] is None


def test_departments_list() -> None:
    r = client.get("/api/dlp/departments", headers=_head("auditor"))
    assert r.status_code == 200, r.text
    codes = {d["code"] for d in r.json()["departments"]}
    assert {"KEU", "SDM"} <= codes and "OPS" not in codes, codes
    assert client.get("/api/dlp/departments").status_code == 401


# ── ingest ──────────────────────────────────────────────────────────────────
def test_events_tagged_with_token_department() -> None:
    keu = dlp.create_ingest_token("web", "", unit_id=UNITS["KEU"])["token"]
    sdm = dlp.create_ingest_token("web", "", unit_id=UNITS["SDM"])["token"]
    # the payload claims another department: the token wins
    r = _ingest(keu, {"events": [_web_event("k1", department="SDM", department_code="SDM"),
                                 _web_event("k2")]})
    assert r.status_code == 200 and r.json()["accepted"] == 2, r.text
    r = _ingest(sdm, {"events": [_web_event("s1")]})
    assert r.status_code == 200 and r.json()["accepted"] == 1, r.text
    for marker, code, name in (("c54-k1", "KEU", "Keuangan"), ("c54-k2", "KEU", "Keuangan"),
                               ("c54-s1", "SDM", "SDM")):
        sig = _signals(marker)
        assert len(sig) == 1 and sig[0]["department_code"] == code \
            and sig[0]["department"] == name, (marker, sig)
    # text lines too
    line = json.dumps(_web_event("k3"))
    r = client.post("/api/dlp/ingest", headers={"X-DLP-Token": keu}, json={"text": line})
    assert r.status_code == 200 and r.json()["accepted"] == 1, r.text
    assert _signals("c54-k3")[0]["department_code"] == "KEU"


def test_no_department_from_payload_without_dept_token() -> None:
    old = dlp.create_ingest_token("web", "lama", shared=True)["token"]
    r = _ingest(old, {"events": [_web_event("o1", department="KEU", department_code="KEU")]})
    assert r.status_code == 200 and r.json()["accepted"] == 1, r.text
    sig = _signals("c54-o1")[0]
    assert "department" not in sig and "department_code" not in sig, sig
    r = client.post("/api/dlp/ingest", headers=_head("operator"),
                    json={"channel": "web", "events": [_web_event("p1", department_code="KEU")]})
    assert r.status_code == 200, r.text
    assert "department_code" not in _signals("c54-p1")[0]


def test_flow_shows_and_filters_department() -> None:
    keu = dlp.create_ingest_token("web", "", unit_id=UNITS["KEU"])["token"]
    assert _ingest(keu, {"events": [_web_event("f1")]}).status_code == 200
    aud = _head("auditor")
    o = client.get("/api/dlp/flow?days=1&department=keu", headers=aud).json()
    assert o["events"] and all(e["details"].get("department_code") == "KEU" for e in o["events"]), o
    assert any(e["details"].get("department") == "Keuangan" for e in o["events"])
    o = client.get("/api/dlp/flow?days=1&department=SDM", headers=aud).json()
    assert all(e["details"].get("department_code") == "SDM" for e in o["events"]), o
    o = client.get("/api/dlp/flow?days=1&department=NOPE", headers=aud).json()
    assert o["total"] == 0 and not o["events"], o
    # browser/config tells the extension its department
    r = client.get("/api/dlp/browser/config", headers={"X-DLP-Token": keu})
    assert r.status_code == 200 and r.json()["department"] == "Keuangan", r.text


def test_renamed_unit_and_unit_in_use() -> None:
    uid = iam.create_unit("default", "HUK", "Hukum", actor="test")["id"]
    made = dlp.create_ingest_token("web", "", unit_id=uid)
    iam.update_unit("default", uid, name="Hukum & Kepatuhan", actor="test")
    assert _tok(made["id"])["department"]["name"] == "Hukum & Kepatuhan"
    assert _ingest(made["token"], {"events": [_web_event("h1")]}).status_code == 200
    assert _signals("c54-h1")[0]["department"] == "Hukum & Kepatuhan"
    try:
        iam.delete_unit("default", uid, actor="test")
        raise AssertionError("unit with a web token deleted")
    except Exception as e:  # HTTPException 409
        assert getattr(e, "status_code", 0) == 409 and "token web" in str(e.detail), e
    dlp.revoke_ingest_token(made["id"], "test", "default")
    iam.delete_unit("default", uid, actor="test")  # free again


# ── old tokens and revoking ─────────────────────────────────────────────────
def test_old_web_token_keeps_working_and_is_marked() -> None:
    old = dlp.create_ingest_token("web", "lama-web", shared=True)
    t = _tok(old["id"])
    assert t["binding"] == "nodept" and t["department"] is None, t
    assert _ingest(old["token"], {"events": [_web_event("l1")]}).status_code == 200
    r = client.get("/api/dlp/browser/config", headers={"X-DLP-Token": old["token"]})
    assert r.status_code == 200 and r.json()["department"] == "", r.text


def test_upgrade_adds_columns() -> None:
    old = dlp.create_ingest_token("web", "pra-c54", shared=True)
    with events.db() as c:
        for col in ("dept_unit_id", "dept_code", "dept_name"):
            c.execute("ALTER TABLE dlp_ingest_tokens DROP COLUMN %s" % col)
    dlp.init_db()
    dlp.init_db()  # idempotent
    t = _tok(old["id"])
    assert t["binding"] == "nodept" and t["dept_unit_id"] is None, t
    assert _ingest(old["token"], {"events": [_web_event("u1")]}).status_code == 200
    assert dlp.create_ingest_token("web", "", unit_id=UNITS["SDM"])["department"]["code"] == "SDM"


def test_revoke_lost_pc_is_audited() -> None:
    made = dlp.create_ingest_token("web", "", unit_id=UNITS["KEU"])
    assert _ingest(made["token"], {"events": [_web_event("r1")]}).status_code == 200
    r = client.delete("/api/dlp/tokens/%d?reason=PC%%20hilang" % made["id"], headers=_head("operator"))
    assert r.status_code == 200 and r.json()["revoked"], r.text
    assert _ingest(made["token"], {"events": [_web_event("r2")]}).status_code == 401
    assert client.get("/api/dlp/browser/config",
                      headers={"X-DLP-Token": made["token"]}).status_code == 401
    assert any("#%d web" % made["id"] in a and "dept=KEU" in a and "alasan=PC hilang" in a
               for a in _audits("DLP_TOKEN_DEL")), _audits("DLP_TOKEN_DEL")
    # readers cannot revoke; another tenant's admin cannot reach it
    other = dlp.create_ingest_token("web", "", unit_id=UNITS["SDM"])
    assert client.delete("/api/dlp/tokens/%d" % other["id"], headers=_head("auditor")).status_code == 403
    r = client.delete("/api/dlp/tokens/%d" % other["id"], headers=_head("admin", "lain"))
    assert r.status_code == 200 and not r.json()["revoked"], r.text
    assert _ingest(other["token"], {"events": [_web_event("r3")]}).status_code == 200


# ── UI and docs ─────────────────────────────────────────────────────────────
def test_token_card_in_pengaturan() -> None:
    html = with_scripts(client.get("/pengaturan.html", headers=_head("admin")).text)
    for need in ('id="tok-dept"', "/api/dlp/departments", "Tanpa departemen (lama)",
                 "Ganti per departemen", "<th>PC / Departemen</th>", "Satu token untuk satu departemen",
                 "Pilih departemen", "PC hilang", "reason=", "akses.html#org"):
        assert need in html, need
    script = page_script("pengaturan")
    for bad in ("confirm(", "alert(", "prompt("):
        assert all(seg.endswith(("Cakra.", ".")) for seg in script.split(bad)[:-1]), bad


def test_dlp_page_shows_department() -> None:
    html = page_source(UI / "dlp.html")
    assert 'id="f-department"' in html and "'department'" in html and "Departemen: " in html


def test_panduan_and_docs() -> None:
    g = page_source(UI / "panduan.html")
    assert 'id="token-web"' in g and "satu token untuk satu departemen" in g.lower()
    assert "Tanpa departemen (lama)" in g and "Ganti per departemen" in g
    d = (ROOT / "docs" / "DLP-INTEGRASI.md").read_text()
    assert "CAKRA-54" in d and "unit_id" in d and "department_code" in d and "reason=" in d
    assert "/api/dlp/departments" in (ROOT / "docs" / "DLP.md").read_text()


def main() -> int:
    _boot()
    failed = 0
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
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
