"""CAKRA-49 (CAKRA-41 U3): "Jadikan insiden" on DLP event and alert rows.

The incident is created through POST /api/siem/incidents with the same role
check as the "Buka insiden" form (access.CASE), keeps a reference to the row it
came from (source_ref), and a second request for the same row returns the
incident that already exists instead of a duplicate. The page shows the button
only to those roles, and "Lihat insiden" once an incident exists.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra49_incident_from_row.py
"""
from __future__ import annotations

import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time
import traceback

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra49-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import access, auth, dlp, dlp_flow, events, siem, soar  # noqa: E402

PW = "Rahasia#2026x"
client = TestClient(webapp.app)
_HEADS: dict[tuple, dict] = {}
CASE = ("superadmin", "admin", "operator", "supervisor", "investigator")


def _boot() -> None:
    for mod in (events, siem, soar, auth, dlp):
        mod.init_db()
    auth.ensure_superadmin()


def _head(role: str, tenant: str = "") -> dict:
    key = (role, tenant)
    if key not in _HEADS:
        name = "%s-c49%s" % (role, ("-" + tenant) if tenant else "")
        if not auth.get_user_by_username(name):
            auth.create_user(name, PW, role, actor="admin", tenant=tenant)
        _HEADS[key] = {"Authorization": "Bearer " +
                       auth.create_session(auth.get_user_by_username(name))["token"]}
    return _HEADS[key]


def _event(tenant: str = "default") -> int:
    ev = {"channel": "endpoint", "ts": time.time(), "host": "PC-01", "user": "budi",
          "policy": "USB", "action": "report", "severity": "high", "data_class": "PII",
          "destination": "E:", "destination_type": "removable",
          "path": "E:\\data\\gaji-%d.xlsx" % time.time_ns(), "bytes": 10, "confidence": 0.98,
          "validators": ["nik"], "match_count": 2, "evidence": "NIK ****01"}
    assert dlp.ingest("endpoint", [ev], actor="test", tenant=tenant)["accepted"] == 1
    return max(e["id"] for e in dlp_flow.search(tenant)["events"])


def _detection(tenant: str = "default") -> int:
    with events.db(write=True) as c:
        return siem._insert_detection(c, {
            "ts": time.time(), "rule_id": "DLP-ENDPOINT-001", "category": "dlp",
            "severity": "high", "confidence": 0.99, "entity": "PC-%d" % time.time_ns(),
            "title": "Data sensitif keluar", "description": "x",
            "evidence": {"user": "budi", "host": "PC-01", "policy": "USB"}, "mitre": []},
            "dlp", tenant)


def _post(body: dict, role: str = "investigator", tenant: str = ""):
    return client.post("/api/siem/incidents", json={"title": "t", "summary": "s", **body},
                       headers=_head(role, tenant))


def test_roles_are_the_buka_insiden_roles() -> None:
    assert set(access.CASE) == set(CASE)
    ev = _event()
    for role in ("auditor", "user"):
        assert _post({"event_id": ev}, role).status_code == 403, role
        assert _post({"detection_ids": [_detection()]}, role).status_code == 403, role
    for role in CASE:
        r = _post({"event_id": _event()}, role)
        assert r.status_code == 200, (role, r.status_code, r.text[:200])
        assert r.json()["source_ref"].startswith("dlp_event:")


def test_event_reference_and_no_duplicate() -> None:
    ev = _event()
    r = _post({"event_id": ev, "title": "USB · budi @ PC-01", "summary": "Sumber: event DLP #%d" % ev})
    assert r.status_code == 200, r.text[:200]
    inc = r.json()
    assert inc["source_ref"] == "dlp_event:%d" % ev and not inc.get("existing")
    assert inc["title"] == "USB · budi @ PC-01" and inc["status"] == "open"
    again = _post({"event_id": ev, "title": "lagi"}, "operator").json()
    assert (again["id"], again["existing"]) == (inc["id"], True)
    # the flow list tells the page which events already have an incident
    fresh = _event()
    rows = {e["id"]: e for e in dlp_flow.search("default")["events"]}
    assert rows[ev]["incident_id"] == inc["id"]
    assert rows[fresh]["incident_id"] is None


def test_detection_reference_and_no_duplicate() -> None:
    det = _detection()
    inc = _post({"detection_ids": [det]}).json()
    assert inc["source_ref"] == "detection:%d" % det and inc["detection_ids"] == [det]
    assert siem.get_detection(det)["incident_id"] == inc["id"]
    again = _post({"detection_ids": [det]}, "supervisor").json()
    assert (again["id"], again["existing"]) == (inc["id"], True)
    # the alert list on the Ringkasan tab carries the incident id
    assert {d["id"]: d for d in dlp._dlp_detections(tenant="default")}[det]["incident_id"] == inc["id"]


def test_unknown_or_foreign_event_is_404() -> None:
    assert _post({"event_id": 99999999}).status_code == 404
    foreign = _event("acme49")
    assert _post({"event_id": foreign}, "investigator").status_code == 404
    assert _post({"detection_ids": [_detection("acme49")]}, "investigator").status_code == 404
    # the tenant's own investigator can, and the incident lands in that tenant
    r = _post({"event_id": foreign}, "investigator", "acme49")
    assert r.status_code == 200, r.text[:200]
    assert r.json()["tenant_id"] == "acme49"
    # a superadmin working in default opens it in the tenant of the event
    other = _event("beta49")
    assert _post({"event_id": other}, "superadmin").json()["tenant_id"] == "beta49"


def test_plain_form_still_works() -> None:
    a = _post({}, "investigator").json()
    b = _post({}, "investigator").json()
    assert a["id"] != b["id"] and not a.get("source_ref")


def test_page_button_and_roles() -> None:
    html = with_scripts(client.get("/dlp.html", headers=_head("superadmin")).text)
    assert "Jadikan insiden" in html and "Lihat insiden" in html
    assert "can(CASE_ROLES)?`<button class=\"btn small\" type=\"button\" data-on-click=\"${fn}\" data-args=\"${CakraAct.args(Number(rowId))}\"" in html
    assert "const FLOW_ROLES=['superadmin','admin','operator','supervisor'],CASE_ROLES=[...FLOW_ROLES,'investigator'];" in html
    assert "Cakra.ask({title:'Jadikan insiden'" in html
    for native in ("prompt(", "alert(", "confirm("):
        assert native not in html.replace("Cakra.confirm(", ""), native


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
