"""CAKRA-34: the endpoint team's JSON (agent ref-py 2.4.0) through POST /api/dlp/ingest.

The agent's own verdict (risk_score, risk_breakdown, recommended_action,
risk_reasons, incident, incident_id) is stored as agent_* signals for display
only; the server's own scoring stays in charge. Dropped events and rejected
fields are named in the reply.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra34_ingest_api.py
"""
from __future__ import annotations

import copy
import json
import os
import sys
try:  # CAKRA-57: temp dirs removed on exit
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra34-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ.setdefault("GARUDA_DEMO_MODE", "1")

ROOT = Path(__file__).resolve().parents[3]

from server.core import (auth, dlp, dlp_agent_verdict, dlp_flow, dlp_playbooks,  # noqa: E402
                         events, secure_audit, siem, tenancy)

PW = "Rahasia#2026x"
_CLIENT = []
_HEADS: dict = {}

# The team's sample (docs/INGEST-API.md), ts set at send time
SAMPLE = {
    "channel": "endpoint", "source": "ref-py",
    "events": [{
        "ts": 1765682400, "channel": "endpoint", "host": "LENOVO-PC", "user": "lenovo",
        "policy": "endpoint-usb-write", "action": "report", "severity": "high",
        "data_class": "PII", "destination": "E:\\", "destination_type": "removable",
        "path": "E:\\Payroll_2026.csv", "bytes": 18432, "confidence": 0.97,
        "validators": ["nik"], "match_count": 1, "evidence": "NIK 3273********0002",
        "agent": "ref-py/2.4.0", "risk_score": 64,
        "risk_breakdown": {"S": 80, "J": 80, "P": 0, "W": 80},
        "recommended_action": "minta_justifikasi",
        "risk_reasons": ["label=Rahasia", "channel=usb", "validators=nik",
                         "outside_work_hours"],
        "incident": True, "incident_id": "INC-20261213-220000-a1b2c3d4"}],
}
AGENT_KEYS = ("risk_score", "risk_breakdown", "recommended_action", "risk_reasons",
              "incident", "incident_id")


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    siem.init_db()
    dlp.init_db()
    dlp_playbooks.init_db()
    for t in ("acme", "beta", "gamma", "delta"):
        tenancy.create_tenant(t)


def _client():
    if not _CLIENT:
        from starlette.testclient import TestClient
        from server import app as appmod
        _CLIENT.append(TestClient(appmod.app))
    return _CLIENT[0]


def _head(role: str = "superadmin", tenant: str = "") -> dict:
    key = (role, tenant)
    if key not in _HEADS:
        name = "c34-%s-%s" % (role, tenant or "default")
        if not auth.get_user_by_username(name):
            auth.create_user(name, PW, role, actor="admin", tenant=tenant)
        _HEADS[key] = {"Authorization": "Bearer "
                       + auth.create_session(auth.get_user_by_username(name))["token"]}
    return _HEADS[key]


def _token(tenant: str, host: str = "LENOVO-PC") -> str:
    return dlp.create_ingest_token("endpoint", host.lower(), actor="t", tenant=tenant,
                                   host=host)["token"]


def _sample(**over) -> dict:
    body = copy.deepcopy(SAMPLE)
    body["events"][0]["ts"] = int(time.time())
    body["events"][0].update(over)
    return body


def _post(body: dict, tok: str):
    return _client().post("/api/dlp/ingest", json=body, headers={"X-DLP-Token": tok})


def test_team_sample_round_trip():
    tok = _token("acme")
    body = _sample()
    r = _post(body, tok)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["accepted"] == 1 and out["skipped"] == 0, out
    assert "field_errors" not in out and "skipped_events" not in out, out
    ev = dlp_flow.search("acme")["events"][0]
    d = ev["details"]
    assert d["agent_risk_score"] == 64
    assert d["agent_risk_breakdown"] == {"S": 80, "J": 80, "P": 0, "W": 80}
    assert d["agent_recommended_action"] == "minta_justifikasi"
    assert d["agent_risk_reasons"] == ["label=Rahasia", "channel=usb", "validators=nik",
                                       "outside_work_hours"]
    assert d["agent_incident"] is True
    assert d["agent_incident_id"] == "INC-20261213-220000-a1b2c3d4"
    # the server's own risk is not the agent's
    assert ev["risk_score"] != 64 and ev["risk_score"] >= 80, ev["risk_score"]
    assert ev["host"] == "LENOVO-PC" and ev["action"] == "report"
    # the case id slot is the server's, never the agent's string
    assert ev.get("incident_id") in (None, 0) or isinstance(ev["incident_id"], int)
    # the agent's retry of the same body is a duplicate, not a second row
    again = _post(body, tok).json()
    assert again["accepted"] == 0 and again["duplicates"] == 1, again


def test_alert_carries_agent_verdict():
    tok = _token("beta")
    out = _post(_sample(), tok).json()
    dets = out["detections"]
    assert dets, out
    det = next(d for d in dets if d.get("rule_id") == "DLP-ENDPOINT-001")
    ev = det["evidence"]
    assert ev["agent_risk_score"] == 64
    assert ev["agent_recommended_action"] == "minta_justifikasi"
    assert ev["agent_incident_id"] == "INC-20261213-220000-a1b2c3d4"
    assert ev["risk_score"] != 64


def test_agent_values_do_not_change_server_decisions():
    base = _sample()["events"][0]
    plain = {k: v for k, v in base.items() if k not in AGENT_KEYS}
    loud = dict(base, risk_score=100, recommended_action="block",
                risk_breakdown={"S": 100, "J": 100, "P": 100, "W": 100},
                incident=True)
    quiet = dict(base, risk_score=0, recommended_action="pantau",
                 risk_breakdown={"S": 0, "J": 0, "P": 0, "W": 0}, incident=False)
    now = time.time()
    rows = [dlp._normalize("endpoint", e, now) for e in (plain, loud, quiet)]
    for key in ("risk_score", "action", "severity", "status"):
        assert len({r["event"][key] for r in rows}) == 1, (key, [r["event"][key] for r in rows])
    # a weak event stays dropped whatever the agent says
    weak = {"channel": "endpoint", "host": "X", "policy": "p", "action": "report",
            "destination_type": "local", "path": "C:\\a.txt", "data_class": "Public"}
    for extra in ({}, {"risk_score": 100, "recommended_action": "block", "incident": True,
                       "incident_id": "INC-1"}):
        why: list = []
        assert dlp._normalize("endpoint", dict(weak, **extra), now, why=why) is None
        assert why == ["endpoint_weak"], why
    # no incident is opened from the agent's flag
    before = len(siem.list_incidents(1000, "gamma"))
    _post(_sample(incident=True, incident_id="INC-auto-check"), _token("gamma"))
    assert len(siem.list_incidents(1000, "gamma")) == before


def test_field_limits():
    v = dlp_agent_verdict.clean
    errs: list = []
    out = v({"risk_score": 150, "risk_breakdown": "S=80", "recommended_action": "hapus_file",
             "risk_reasons": "x", "incident": "yes", "incident_id": "INC 1; DROP"}, errs)
    assert out == {}, out
    assert {f for f, _ in errs} == {"risk_score", "risk_breakdown", "recommended_action",
                                    "risk_reasons", "incident", "incident_id"}, errs
    assert v({"risk_score": True}) == {}
    assert v({"risk_score": float("nan")}) == {}
    assert v({"risk_score": 64.4})["agent_risk_score"] == 64
    errs = []
    out = v({"risk_breakdown": {"S": 80, "J": -1, "bad key": 5, "W": "80"}}, errs)
    assert out == {"agent_risk_breakdown": {"S": 80}}, out
    assert len(errs) == 3, errs
    errs = []
    assert v({"risk_breakdown": {"K%d" % i: 1 for i in range(9)}}, errs) == {}
    assert errs and errs[0][0] == "risk_breakdown"
    errs = []
    out = v({"risk_reasons": ["r%d" % i for i in range(12)]}, errs)
    assert len(out["agent_risk_reasons"]) == dlp_agent_verdict.MAX_REASONS and errs
    assert v({"risk_reasons": ["<script>"]}) == {}
    assert v({"risk_reasons": ["a" * 81]}) == {}
    assert v({"incident_id": "I" * 64})["agent_incident_id"] == "I" * 64
    assert v({"incident_id": "I" * 65}) == {}
    assert v({"incident_id": "-INC"}) == {}
    assert v({"recommended_action": " Block "})["agent_recommended_action"] == "block"
    assert v({"recommended_action": ""}) == {}       # what the agent sends without a score
    assert v({"incident": False}) == {"agent_incident": False}


def test_reply_names_field_errors_and_skips():
    tok = _token("delta", "PC-DELTA")
    body = _sample(host="PC-DELTA", risk_score="tinggi", incident_id="x" * 200)
    body["events"].append({"channel": "endpoint", "host": "PC-DELTA", "action": "report",
                           "destination_type": "local", "path": "C:\\a.txt"})
    body["events"].append({"channel": "endpoint", "host": "PC-DELTA", "policy": "p",
                           "action": "report", "destination_type": "local",
                           "path": "C:\\b.txt", "data_class": "Public"})
    body["events"].append({"channel": "endpoint", "host": "PC-DELTA", "policy": "p",
                           "action": "report", "destination_type": "removable",
                           "validators": ["nik"], "confidence": 0.5, "path": "E:\\c.txt"})
    r = _post(body, tok)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["accepted"] == 1 and out["skipped"] == 3, out
    fields = {(e["index"], e["field"]) for e in out["field_errors"]}
    assert fields == {(0, "risk_score"), (0, "incident_id")}, out["field_errors"]
    skips = {e["index"]: e["reason"] for e in out["skipped_events"]}
    assert skips == {1: "endpoint_weak", 2: "endpoint_weak", 3: "confidence_low"}, skips
    assert all(e["detail"] for e in out["skipped_events"])
    # bad ts: still stored, the reply says so
    out = _post(_sample(host="PC-DELTA", ts="kemarin", path="E:\\d.csv"), tok).json()
    assert out["accepted"] == 1 and out["field_errors"][0]["field"] == "ts", out
    # the agent's bad fields are not stored
    stored = [e["details"] for e in dlp_flow.search("delta")["events"]]
    assert all("agent_risk_score" not in d and "agent_incident_id" not in d
               for d in stored if d.get("path") != "E:\\d.csv"), stored


def test_request_errors():
    c = _client()
    tok = _token("acme", "PC-ERR")
    assert c.post("/api/dlp/ingest", json=SAMPLE).status_code in (401, 403)
    assert c.post("/api/dlp/ingest", json=SAMPLE,
                  headers={"X-DLP-Token": "cakra_dlp_salah"}).status_code == 401
    r = c.post("/api/dlp/ingest", json={"events": "bukan daftar"},
               headers={"X-DLP-Token": tok})
    assert r.status_code == 422 and "events" in json.dumps(r.json()), r.text
    r = c.post("/api/dlp/ingest", json={"channel": "endpoint"}, headers={"X-DLP-Token": tok})
    assert r.status_code == 400, r.text
    r = c.post("/api/dlp/ingest", json=dict(SAMPLE, channel="email"),
               headers={"X-DLP-Token": tok})
    assert r.status_code == 403, r.text
    r = _post(_sample(host="PC-LAIN"), tok)   # a per-PC token speaks for its own PC only
    assert r.status_code == 403, r.text


def test_group_by_agent_incident():
    tenant = "acme"
    tok = _token(tenant, "PC-GRP")
    gid = "INC-20261219-100000-deadbeef"
    for i in range(3):
        _post(_sample(host="PC-GRP", path="E:\\grp-%d.csv" % i, incident_id=gid), tok)
    _post(_sample(host="PC-GRP", path="E:\\other.csv", incident_id="INC-other"), tok)
    got = dlp_flow.search(tenant, agent_incident=gid)
    assert got["total"] == 3, got["total"]
    assert all(e["agent_group"] == 3 for e in got["events"])
    # one event becomes a case: its siblings link to it, nothing new is created
    first = got["events"][-1]
    r = _client().post("/api/siem/incidents", headers=_head("admin", "acme"),
                       json={"title": "grp", "severity": "high", "event_id": first["id"]})
    assert r.status_code == 200, r.text
    case = r.json()["id"]
    n_cases = len(siem.list_incidents(1000, tenant))
    evs = dlp_flow.search(tenant, agent_incident=gid)["events"]
    assert all(e["incident_id"] == case for e in evs), evs
    assert [bool(e.get("incident_shared")) for e in evs].count(False) == 1
    other = dlp_flow.search(tenant, agent_incident="INC-other")["events"][0]
    assert not other.get("incident_id") and other["agent_group"] == 1
    assert len(siem.list_incidents(1000, tenant)) == n_cases
    # tenant bound: another tenant with the same agent id sees nothing of acme
    _post(_sample(host="PC-B2", incident_id=gid, path="E:\\beta.csv"), _token("beta", "PC-B2"))
    b = dlp_flow.search("beta", agent_incident=gid)["events"]
    assert len(b) == 1 and b[0]["agent_group"] == 1 and not b[0].get("incident_id")
    # the API filter
    r = _client().get("/api/dlp/flow", params={"agent_incident": gid}, headers=_head("admin", "acme"))
    assert r.status_code == 200 and r.json()["total"] == 3, r.text


def test_display():
    js = (ROOT / "server/web/ui/assets/js/pages/dlp.js").read_text()
    html = (ROOT / "server/web/templates/ui/dlp.html").read_text()
    assert "Menurut agen" in js and "insiden agen" in js
    assert "minta_justifikasi:'Minta justifikasi'" in js
    for part in ("Sensitivitas", "Jalur tujuan", "Profil pengguna", "Waktu"):
        assert part in js, part
    assert "agentLine(e)" in js and "agentText(d.evidence)" in js
    assert "'agent_incident'" in js and 'id="f-agent_incident"' in html
    assert '"agentIncident"' in js        # registered with CakraAct
    assert "dlp.js?v=5" in html
    for k in ("agent_risk_score", "agent_risk_breakdown", "agent_recommended_action",
              "agent_incident_id"):
        assert k in dlp_flow._VIEW_SIGNALS, k
    doc = (ROOT / "docs/INGEST-API.md").read_text()
    for word in ("X-DLP-Token", "event_id", "field_errors", "skipped_events", "429",
                 "risk_breakdown", "minta_justifikasi"):
        assert word in doc, word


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
