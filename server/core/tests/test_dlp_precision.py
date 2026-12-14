"""CAKRA-39: precision pipeline on the server side.

Policy keys (exclusions with reason, thresholds, audit mode), idempotent ingest on
event_id, decision_stats storage and the "Alasan keputusan" summary.

Run from the project root:
    python3 -m server.core.tests.test_dlp_precision
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time
import traceback

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-dlp-precision-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ.setdefault("GARUDA_DEMO_MODE", "1")

from server.core import (auth, dlp, dlp_playbooks, dlp_policy, events,  # noqa: E402
                         secure_audit, siem, soar, tenancy)

PW = "Rahasia#2026x"
_CLIENT = []


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    siem.init_db()
    soar.init_db()
    dlp.init_db()
    dlp_playbooks.init_db()
    tenancy.create_tenant("acme")


def _client():
    if not _CLIENT:
        from starlette.testclient import TestClient
        from server import app as appmod
        _CLIENT.append(TestClient(appmod.app))
    return _CLIENT[0]


def _head(role: str, tenant: str = "") -> dict:
    name = "prec-%s-%s" % (role, tenant or "default")
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant=tenant)
    return {"Authorization": "Bearer "
            + auth.create_session(auth.get_user_by_username(name))["token"]}


def _raises(exc, fn, *a, **kw):
    try:
        fn(*a, **kw)
    except exc as e:  # noqa: BLE001
        return e
    raise AssertionError("no %s from %s" % (exc.__name__, getattr(fn, "__name__", fn)))


def _hex(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _event(n: str = "1", **over) -> dict:
    """An event as agent 2.6.0 sends it: passed all four checks, no validators."""
    ev = {
        "channel": "endpoint", "user": "budi", "host": "WS-PREC-01",
        "policy": "ENDPOINT-PII", "action": "report", "severity": "high",
        "data_class": "PII", "destination": "E:\\", "path": "C:\\Data\\nasabah-%s.xlsx" % n,
        "event_id": _hex("event-" + n), "content_sha256": _hex("content-" + n),
        "activity": "removable", "score": 0.97, "strength": "strong",
        "reason_codes": ["PASS_STRONG"],
        "checks": {"data": "nik", "valid": True, "context": True, "not_sample": True},
        "pipeline_version": "2", "audit": False,
    }
    ev.update(over)
    return ev


def _stats(start: float, **over) -> dict:
    st = {"window_start": start, "window_end": start + 300,
          "counts": {"PATH_EXCLUDED": 7, "SCORE_LT_090": 3, "DUP_HASH": 2},
          "samples": [{"reason_codes": ["SCORE_LT_090"], "path_hash": _hex("p"),
                       "ext": ".pdf", "score": 0.71}]}
    st.update(over)
    return st


def _signals(tenant: str = "default") -> list[dict]:
    with events.db() as c:
        rows = c.execute("SELECT signals_json FROM siem_events WHERE type='dlp_endpoint' "
                         "AND tenant_id=? ORDER BY id", (tenant,)).fetchall()
    return [json.loads(r["signals_json"]) for r in rows]


# ── policy ───────────────────────────────────────────────────────────────────
def test_policy_defaults_and_old_stored_policy() -> None:
    # A policy stored before CAKRA-39 has none of the new keys.
    old = {k: v for k, v in dlp_policy.DEFAULT_POLICY.items()
           if k in ("channels", "watch_paths", "allowed_paths", "cloud_paths",
                    "network_paths", "file_types", "max_file_mb", "scan_interval",
                    "prevent_destinations", "report_destinations")}
    with events.db(write=True) as c:
        c.execute("INSERT INTO dlp_agent_policy(tenant_id,version,policy_json,updated_by,"
                  "updated_at) VALUES('acme',3,?,'x',?)", (json.dumps(old), time.time()))
    dlp_policy._signed.clear()
    pol = dlp_policy.get("acme")["policy"]
    assert pol["confidence_min"] == 0.90 and pol["confidence_strong"] == 0.97, pol
    assert pol["audit_mode"] is False and pol["fail_mode"] == {"default": "open"}
    assert pol["source_code_skip"]["enabled"] and ".py" in pol["source_code_skip"]["extensions"]
    out = dlp_policy.signed("acme")
    body = json.loads(base64.b64decode(out["policy_payload"]))
    assert body["version"] == 3 and body["policy"]["dedup_window_seconds"] == 3600, body
    # Old agent check (agent_policy.check_policy) only reads the old keys: still valid.
    assert dlp_policy.destinations("acme")[0] == old["prevent_destinations"]
    # Saving the same policy again from the new page is not a new version.
    same = dlp_policy.save(pol, "admin", "acme", 3)
    assert same["version"] == 3 and same["changed"] == {}, same


def test_policy_new_keys_validate() -> None:
    v = dlp_policy.validate({
        "path_exclusions": [{"path": "C:\\Publik", "reason": "folder publik, tidak rahasia"},
                            {"path": "c:\\publik", "reason": "duplikat"}],
        "audit_hosts": ["WS-01", "ws-01", "LAPTOP-RANGGA"],
        "fail_mode": {"default": "open", "removable": "closed"},
        "confidence_min": 0.92, "confidence_strong": 0.98,
        "audit_mode": True, "cpu_max_percent": 30,
    })
    assert v["path_exclusions"] == [{"path": "C:\\Publik", "reason": "folder publik, tidak rahasia"}]
    assert v["audit_hosts"] == ["WS-01", "LAPTOP-RANGGA"], v["audit_hosts"]
    assert v["fail_mode"] == {"default": "open", "removable": "closed"}
    assert v["confidence_min"] == 0.92 and v["audit_mode"] is True
    bad = [
        {"path_exclusions": [{"path": "C:\\Publik"}]},                     # no reason
        {"path_exclusions": [{"path": "C:\\Publik", "reason": "ok"}]},      # too short
        {"path_exclusions": [{"path": "C:\\Publik", "reason": "x" * 201}]},
        {"path_exclusions": [{"path": "..\\x", "reason": "alasan cukup"}]},
        {"path_exclusions": [{"path": "C:\\A", "reason": "alasan", "x": 1}]},
        {"path_exclusions": [{"path": "C:\\D%d" % i, "reason": "alasan"} for i in range(51)]},
        {"source_code_skip": {"enabled": True, "extensions": [".py"], "reason": ""}},
        {"source_code_skip": {"enabled": True, "extensions": ["py!"], "reason": "kode"}},
        {"confidence_min": 0.3}, {"confidence_min": 1.0}, {"confidence_min": True},
        {"confidence_min": "abc"}, {"confidence_min": float("nan")},
        {"confidence_min": 0.95, "confidence_strong": 0.9},
        {"dedup_window_seconds": 10}, {"per_file_timeout_seconds": 0},
        {"cpu_max_percent": 95}, {"audit_mode": "yes"},
        {"audit_hosts": ["bad host"]}, {"audit_hosts": ["h%d" % i for i in range(501)]},
        {"fail_mode": {"default": "maybe"}}, {"fail_mode": {"usb": "open"}},
        {"fail_mode": "open"},
    ]
    for values in bad:
        _raises(dlp_policy.PolicyError, dlp_policy.validate, values)
    # source code skip may be switched off without a reason
    off = dlp_policy.validate({"source_code_skip": {"enabled": False, "extensions": []}})
    assert off["source_code_skip"] == {"enabled": False, "extensions": [], "reason": ""}


def test_policy_save_via_api_and_reaches_agent_payload() -> None:
    cli = _client()
    cur = cli.get("/api/dlp/agent/policy", headers=_head("admin")).json()
    pol = dict(cur["policy"])
    pol.update({"path_exclusions": [{"path": "%USERPROFILE%\\Downloads\\Installer",
                                     "reason": "installer vendor, bukan data"}],
                "audit_mode": False, "audit_hosts": ["WS-PILOT-1", "WS-PILOT-2"]})
    r = cli.put("/api/dlp/agent/policy", headers=_head("admin"),
                json={"policy": pol, "expected_version": cur["version"]})
    assert r.status_code == 200, r.text
    assert "audit_hosts" in r.json()["changed"]
    r = cli.put("/api/dlp/agent/policy", headers=_head("admin"),
                json={"policy": {**pol, "path_exclusions": [{"path": "C:\\X", "reason": ""}]},
                      "expected_version": r.json()["version"]})
    assert r.status_code == 400 and "alasan" in r.json()["detail"], r.text
    body = json.loads(base64.b64decode(dlp_policy.signed("default")["policy_payload"]))
    assert body["policy"]["audit_hosts"] == ["WS-PILOT-1", "WS-PILOT-2"]
    assert body["policy"]["path_exclusions"][0]["reason"] == "installer vendor, bukan data"


# ── ingest ───────────────────────────────────────────────────────────────────
def test_event_fields_stored_and_retry_is_duplicate() -> None:
    ev = _event("dup")
    out = dlp.ingest("endpoint", [ev], actor="test", tenant="acme")
    assert out["accepted"] == 1 and out["duplicates"] == 0, out
    again = dlp.ingest("endpoint", [ev, dict(ev)], actor="test", tenant="acme")
    assert again["accepted"] == 0 and again["duplicates"] == 2, again
    sig = [s for s in _signals("acme") if s.get("event_id") == ev["event_id"]]
    assert len(sig) == 1, sig
    s = sig[0]
    assert s["reason_codes"] == ["PASS_STRONG"] and s["pipeline_version"] == "2"
    assert s["checks"]["data"] == "nik" and s["destination_type"] == "removable", s
    assert s["content_sha256"] == ev["content_sha256"] and s["strength"] == "strong"
    from server.core import dlp_flow
    shown = [e for e in dlp_flow.search("acme", 7)["events"]
             if (e.get("details") or {}).get("reason_codes")]
    assert shown and shown[0]["details"]["reason_codes"] == ["PASS_STRONG"], shown[:1]
    # Same event_id in another tenant is another event.
    other = dlp.ingest("endpoint", [ev], actor="test", tenant="default")
    assert other["accepted"] == 1, other


def test_same_file_twice_with_new_event_id_is_not_hidden() -> None:
    """Dedup must not hide exfiltration: a new window bucket gives a new event_id."""
    a = _event("exfil", path="C:\\Data\\x.xlsx")
    b = _event("exfil", path="C:\\Data\\x.xlsx", event_id=_hex("exfil-next-window"))
    out = dlp.ingest("endpoint", [a, b], actor="test", tenant="acme")
    assert out["accepted"] == 2 and out["duplicates"] == 0, out


def test_malformed_new_fields_are_dropped_not_fatal() -> None:
    ev = _event("bad", event_id="xyz", content_sha256="nothex", activity="teleport",
                score=7, strength="huge", reason_codes=["ok", "PASS_SCORE", "X" * 40, 5],
                checks={"data": "<script>", "valid": "yes"}, pipeline_version="v2!",
                audit="true", validators=["nik"], confidence=0.98)
    out = dlp.ingest("endpoint", [ev], actor="test", tenant="acme")
    assert out["accepted"] == 1, out
    s = [x for x in _signals("acme") if x.get("path") == ev["path"]][0]
    for k in ("event_id", "content_sha256", "activity", "strength", "checks",
              "pipeline_version", "audit"):
        assert k not in s, (k, s)
    assert s["reason_codes"] == ["PASS_SCORE"], s


def test_old_agent_event_unchanged() -> None:
    old = {"channel": "endpoint", "user": "sari", "host": "WS-OLD", "policy": "ENDPOINT-USB",
           "action": "block", "severity": "high", "data_class": "PII",
           "destination": "E:\\", "destination_type": "removable",
           "path": "E:\\old.xlsx", "confidence": 0.98, "validators": ["nik"]}
    out = dlp.ingest("endpoint", [old], actor="test", tenant="acme")
    assert out["accepted"] == 1 and "decision_stats" not in out, out
    again = dlp.ingest("endpoint", [old], actor="test", tenant="acme")
    assert again["duplicates"] == 1, again   # old fingerprint dedup still works


def test_pipeline_v2_needs_all_four_checks() -> None:
    weak = _event("weak", data_class="internal", checks={"data": "nik", "valid": True, "context": False,
                                  "not_sample": True})
    out = dlp.ingest("endpoint", [weak], actor="test", tenant="acme")
    assert out["accepted"] == 0 and out["skipped"] == 1, out


def test_audit_event_never_blocks() -> None:
    ev = _event("audit", action="block", audit=True)
    out = dlp.ingest("endpoint", [ev], actor="test", tenant="acme")
    assert out["accepted"] == 1, out
    s = [x for x in _signals("acme") if x.get("event_id") == ev["event_id"]][0]
    assert s["action"] == "report" and s["audit"] is True, s


def test_decision_stats_stored_once_and_validated() -> None:
    now = time.time()
    st = _stats(now - 900)
    out = dlp.ingest("endpoint", [], actor="test", tenant="acme", decision_stats=st,
                     host="WS-PREC-01")
    assert out["decision_stats"] == {"stored": True, "duplicate": False,
                                     "host": "WS-PREC-01"}, out
    again = dlp.ingest("endpoint", [], actor="test", tenant="acme", decision_stats=st,
                       host="WS-PREC-01")
    assert again["decision_stats"]["duplicate"] is True, again
    bad = [
        "x", {**st, "extra": 1}, {**st, "window_end": st["window_start"] - 1},
        {**st, "window_end": st["window_start"] + 8 * 86400},
        {**st, "window_start": now - 200 * 86400, "window_end": now - 199 * 86400},
        {**st, "counts": {"lower": 1}}, {**st, "counts": {"A" * 33: 1}},
        {**st, "counts": {"OK": -1}}, {**st, "counts": {"OK": True}},
        {**st, "counts": {"OK": 1.5}}, {**st, "counts": {"C%d" % i: 1 for i in range(65)}},
        {**st, "samples": [{"reason_codes": ["A"]}] * 21},
        {**st, "samples": [{"reason_codes": ["A"], "path": "C:\\secret"}]},
        {**st, "samples": [{"reason_codes": ["A"], "path_hash": "abc"}]},
        {**st, "samples": [{"reason_codes": ["A"], "ext": "pdf!"}]},
        {**st, "samples": [{"reason_codes": ["A"], "score": 2}]},
        {**st, "samples": [{"reason_codes": "A"}]},
    ]
    for b in bad:
        _raises(ValueError, dlp.parse_decision_stats, b, now)
    # Malformed stats never lose the events of the same request.
    out = dlp.ingest("endpoint", [_event("with-bad-stats")], actor="test", tenant="acme",
                     decision_stats={**st, "counts": {"bad code": 1}})
    assert out["accepted"] == 1 and out["decision_stats"]["stored"] is False, out


def test_ingest_api_and_reason_summary() -> None:
    cli = _client()
    # an old shared token (CAKRA-53): the PC name still comes from the payload
    tok = dlp.create_ingest_token("endpoint", "pc", actor="test", tenant="acme",
                                  shared=True)["token"]
    now = time.time()
    body = {"events": [_event("api-1", reason_codes=["PASS_SCORE"], audit=True),
                       _event("api-2")],
            "decision_stats": _stats(now - 600, counts={"NO_CONTEXT": 4, "PATH_EXCLUDED": 1})}
    r = cli.post("/api/dlp/ingest", json=body,
                 headers={"X-DLP-Token": tok, "X-Cakra-Host": "WS-API-1"})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["accepted"] == 2 and j["decision_stats"]["host"] == "WS-API-1", j
    r = cli.post("/api/dlp/ingest", json=body,
                 headers={"X-DLP-Token": tok, "X-Cakra-Host": "WS-API-1"})
    assert r.json()["duplicates"] == 2 and r.json()["decision_stats"]["duplicate"], r.text
    # stats alone (no drops pending events) are accepted
    r = cli.post("/api/dlp/ingest", headers={"X-DLP-Token": tok},
                 json={"decision_stats": _stats(now - 300, counts={"DUP_HASH": 9},
                                                host="WS-API-2")})
    assert r.status_code == 200 and r.json()["decision_stats"]["stored"], r.text
    # empty body still refused
    assert cli.post("/api/dlp/ingest", headers={"X-DLP-Token": tok}, json={}).status_code == 400

    r = cli.get("/api/dlp/reasons?period=24h", headers=_head("auditor", "acme"))
    assert r.status_code == 200, r.text
    s = r.json()
    by = {x["code"]: x for x in s["reasons"]}
    assert by["NO_CONTEXT"]["drops"] >= 4 and by["DUP_HASH"]["drops"] >= 9, by
    assert by["PASS_SCORE"]["events"] >= 1 and by["PASS_STRONG"]["events"] >= 1, by
    assert s["events"]["audit"] >= 2 and s["drops"]["hosts"] >= 2, s
    # tenant isolation: default tenant sees none of acme's drops
    d = cli.get("/api/dlp/reasons?period=7d", headers=_head("auditor")).json()
    assert "NO_CONTEXT" not in {x["code"] for x in d["reasons"]}, d
    assert cli.get("/api/dlp/reasons?period=1y",
                   headers=_head("auditor", "acme")).status_code == 400
    assert cli.get("/api/dlp/reasons").status_code == 401


def test_old_stats_window_drops_out_of_24h() -> None:
    now = time.time()
    dlp.ingest("endpoint", [], actor="test", tenant="acme", host="WS-OLDWIN",
               decision_stats=_stats(now - 3 * 86400, counts={"FILE_TIMEOUT": 5}))
    day = {x["code"]: x for x in dlp.reason_summary("acme", "24h")["reasons"]}
    week = {x["code"]: x for x in dlp.reason_summary("acme", "7d")["reasons"]}
    assert "FILE_TIMEOUT" not in day and week["FILE_TIMEOUT"]["drops"] == 5, (day, week)


def test_pages_have_new_controls() -> None:
    from pathlib import Path
    ui = Path(__file__).resolve().parents[2] / "web" / "templates" / "ui"
    pg = page_source(ui / "pengaturan.html")
    for needle in ("pol-excl", "pol-audit", "pol-audit-hosts", "pol-conf-min",
                   "path_exclusions", "audit_hosts", "fail_mode"):
        assert needle in pg, needle
    dl = page_source(ui / "dlp.html")
    assert "/api/dlp/reasons" in dl and "Alasan keputusan" in dl and "reason_codes" in dl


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
