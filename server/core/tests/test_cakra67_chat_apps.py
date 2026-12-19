"""CAKRA-67: desktop chat apps (WhatsApp Desktop, Zoom) as a DLP destination: policy
validation and signed delivery, events, stats and the pages.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra67_chat_apps.py
"""
from __future__ import annotations

import base64
import json
import os
import sys
try:  # CAKRA-57: temp dirs removed on exit
    from _pagesrc import page_source  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import page_source  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra67-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ.setdefault("GARUDA_DEMO_MODE", "1")

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "agent" / "python"))

import agent_policy  # noqa: E402
from server.core import (auth, dlp, dlp_flow, dlp_playbooks, dlp_policy,  # noqa: E402
                         events, secure_audit, siem, summary, tenancy)

PW = "Rahasia#2026x"
_CLIENT = []
_HEADS: dict = {}


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    siem.init_db()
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
    key = (role, tenant)
    if key not in _HEADS:
        name = "c67-%s-%s" % (role, tenant or "default")
        if not auth.get_user_by_username(name):
            auth.create_user(name, PW, role, actor="admin", tenant=tenant)
        _HEADS[key] = {"Authorization": "Bearer "
                       + auth.create_session(auth.get_user_by_username(name))["token"]}
    return _HEADS[key]


def _reset(tenant: str) -> None:
    with events.db(write=True) as c:
        for t in ("dlp_agent_policy", "dlp_agent_policy_history", "dlp_agent_status"):
            c.execute("DELETE FROM %s WHERE tenant_id=?" % t, (tenant,))
    dlp_policy._signed.clear()


def _raises(exc, fn, *a, **kw):
    try:
        fn(*a, **kw)
    except exc as e:  # noqa: BLE001
        return e
    raise AssertionError("no %s" % exc.__name__)


def _body(tenant="default") -> dict:
    return json.loads(base64.b64decode(dlp_policy.signed(tenant)["policy_payload"]))


# ── policy ──────────────────────────────────────────────────────────────────
def test_default_reports_whatsapp_and_zoom() -> None:
    d = dlp_policy.validate({})
    assert d["chat_apps"]["action"] == "report", d["chat_apps"]
    assert "WhatsApp.exe" in d["chat_apps"]["processes"]
    assert "Zoom.exe" in d["chat_apps"]["processes"]
    # never in the old lists: agents up to 2.9.0 refuse unknown destinations there
    assert "chatapp" not in d["prevent_destinations"] + d["report_destinations"]
    assert "chatapp" not in dlp_policy.BLOCKABLE and "chatapp" not in dlp_policy.CHANNELS


def test_validation() -> None:
    ok = dlp_policy.validate({"chat_apps": {"action": "BLOCK",
                                            "processes": ["Telegram", "zoom.exe", "Zoom.exe"]}})
    assert ok["chat_apps"] == {"action": "block", "processes": ["Telegram.exe", "zoom.exe"]}, ok
    off = dlp_policy.validate({"chat_apps": {"action": "off", "processes": []}})
    assert off["chat_apps"]["processes"] == []
    for bad in ({"chat_apps": {"action": "kill"}},
                {"chat_apps": "block"},
                {"chat_apps": {"action": "block", "processes": "Zoom.exe"}},
                {"chat_apps": {"action": "block", "processes": ["..\\evil.exe"]}},
                {"chat_apps": {"action": "block", "processes": ["a/b.exe"]}},
                {"chat_apps": {"action": "block", "processes": []}},
                {"chat_apps": {"action": "block", "extra": 1}},
                {"chat_apps": {"action": "block",
                               "processes": ["p%d.exe" % i for i in range(21)]}}):
        _raises(dlp_policy.PolicyError, dlp_policy.validate, bad)
    err = _raises(dlp_policy.PolicyError, dlp_policy.validate, {"chat_apps": {"action": "x"}})
    assert "Aplikasi chat" in str(err) and err.field == "chat_apps", (str(err), err.field)


def test_old_stored_policy_gets_the_default() -> None:
    assert dlp_policy.complete({"max_file_mb": 9})["chat_apps"]["action"] == "report"


def test_signed_policy_is_accepted_by_the_agent() -> None:
    _reset("default")
    dlp_policy.save({"chat_apps": {"action": "block", "processes": ["WhatsApp.Root.exe"]}},
                    "pol-admin", "default")
    body = _body("default")
    assert body["policy"]["chat_apps"]["action"] == "block"
    d = tmpdir(prefix="c67-store-")
    os.makedirs(os.path.join(d, "state"))
    store = agent_policy.PolicyStore(os.path.join(d, "state"), {}, log_fn=lambda *a: None)
    assert store.offer({**dlp_policy.signed("default"), "tenant": "default"}), store.error
    cfg = agent_policy.apply_to_config({}, {}, store.policy)
    assert cfg["chat_apps"] == {"action": "block", "processes": ["WhatsApp.Root.exe"]}, cfg
    # an agent that does not know chat_apps (2.9.0) still accepts this policy: the
    # destination lists only hold the values it knows
    assert set(body["policy"]["prevent_destinations"]) <= {"removable", "clipboard", "print"}


def test_policy_api_round_trip_and_admin_only() -> None:
    _reset("acme")
    c = _client()
    r = c.get("/api/dlp/agent/policy", headers=_head("admin", "acme"))
    assert r.status_code == 200, r.text
    pol = r.json()["policy"]
    assert pol["chat_apps"]["action"] == "report"
    assert r.json()["chat_actions"] == ["block", "report", "local", "off"]
    pol["chat_apps"] = {"action": "block", "processes": ["WhatsApp.exe", "Zoom.exe"]}
    r = c.put("/api/dlp/agent/policy", headers=_head("admin", "acme"),
              json={"policy": pol, "expected_version": 0})
    assert r.status_code == 200, r.text
    assert "chat_apps" in r.json()["changed"], r.json()
    assert dlp_policy.get("acme")["policy"]["chat_apps"]["action"] == "block"
    pol["chat_apps"] = {"action": "block", "processes": ["bad name!"]}
    r = c.put("/api/dlp/agent/policy", headers=_head("admin", "acme"),
              json={"policy": pol, "expected_version": 1})
    assert r.status_code == 400, r.text


# ── events ──────────────────────────────────────────────────────────────────
def _event(action: str, **extra) -> dict:
    ev = {"channel": "endpoint", "ts": time.time(), "host": "PC-01", "user": "budi",
          "policy": "endpoint-chatapp-clipboard", "action": action, "severity": "high",
          "data_class": "PII", "destination": "WhatsApp Desktop",
          "destination_type": "chatapp", "path": "clipboard://text", "bytes": 30,
          "confidence": 0.98, "validators": ["nik"], "match_count": 1,
          "evidence": "NIK ****01", "dest_provider": "WhatsApp Desktop", **extra}
    assert dlp.ingest("endpoint", [ev], actor="test", tenant="default")["accepted"] == 1
    return ev


def test_chatapp_event_is_stored_counted_and_shown() -> None:
    with events.db(write=True) as c:
        c.execute("DELETE FROM siem_events")
    _event("block")
    _event("report", path="C:\\Users\\budi\\Documents\\nasabah-%d.xlsx" % time.time_ns(),
           policy="endpoint-chatapp-open", destination="Zoom", activity="chatapp")
    evs = dlp_flow.search("default")["events"]
    kinds = sorted((e["dest_type"], e["action"], e["dest"]) for e in evs)
    assert kinds == [("chatapp", "block", "WhatsApp Desktop"),
                     ("chatapp", "report", "Zoom")], kinds
    assert all(e["direction"] == "out" for e in evs), [e["direction"] for e in evs]
    vec = dlp.stats("default")["endpoint_vectors"]
    assert vec["chatapp"] == 2 and vec["local"] == 0, vec
    s = summary.counts("default")
    assert s["blocked_24h"] == 1 and s["reported_24h"] == 1, s
    # the flow filter on the destination
    only = dlp_flow.search("default", dest_type="chatapp")["events"]
    assert len(only) == 2


def test_chatapp_event_with_only_an_activity_keeps_its_destination() -> None:
    with events.db(write=True) as c:
        c.execute("DELETE FROM siem_events")
    ev = {"channel": "endpoint", "ts": time.time(), "host": "PC-02", "user": "sari",
          "policy": "endpoint-chatapp-cache", "action": "report", "data_class": "PII",
          "destination": "WhatsApp Desktop", "path": "C:\\x\\transfers\\a.docx",
          "confidence": 0.99, "validators": ["nik"], "match_count": 1,
          "activity": "chatapp", "event_id": "e" * 64, "content_sha256": "d" * 64,
          "score": 0.99, "strength": "strong", "reason_codes": ["PASS"], "checks": {},
          "pipeline_version": "2"}
    assert dlp.ingest("endpoint", [ev], actor="test", tenant="default")["accepted"] == 1
    e = dlp_flow.search("default")["events"][0]
    assert e["dest_type"] == "chatapp", e


# ── pages ───────────────────────────────────────────────────────────────────
def test_pages_label_and_offer_the_option() -> None:
    peng = page_source("pengaturan")
    assert "Aplikasi chat (WhatsApp, Zoom)" in peng and "pol-chat-procs" in peng
    assert "chat_apps" in peng and "Tidak dipantau" in peng
    for native in ("prompt(", "alert(", "confirm("):
        assert native not in peng.replace("Cakra.confirm(", ""), native
    dlp_page = page_source("dlp")
    assert "vec-chatapp" in dlp_page and "chatapp:'Aplikasi chat'" in dlp_page
    assert "chatapp:'Aplikasi chat'" in page_source("index")
    assert "chatapp:'Aplikasi chat'" in page_source("report")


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
