"""CAKRA-85: agent health events (scan incomplete, scanner stuck, watermark gone).

- hash lists + switches: admin only, audited, signed for the agents (the agent's own
  HashListStore accepts them, rejects replay / wrong kind / other tenant);
- malware event from an agent: ingested, becomes a DLP-MALWARE-001 alert, counted
  on the Dashboard (/api/summary), never stored with file content;
- old endpoint events still behave as before.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra79_malware.py
"""
from __future__ import annotations

import os
import sys
try:
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra85-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ.setdefault("GARUDA_DEMO_MODE", "1")

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "agent" / "python"))

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import (auth, dlp, dlp_playbooks, events, iam, secure_audit,  # noqa: E402
                         siem)

PW = "Rahasia#2026x"
client = TestClient(webapp.app)


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    iam.init_db()
    dlp.init_db()
    dlp_playbooks.init_db()
    siem.init_db()
    from server.core import dspm, ueba
    dspm.init_db()
    ueba.init_db()


def _head(role: str) -> dict:
    name = "c85-%s" % role
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant="default")
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username(name))["token"]}


def _token(host: str) -> dict:
    t = dlp.create_ingest_token("endpoint", name="c85-" + host, actor="t")
    return {"X-DLP-Token": t["token"], "X-Cakra-Host": host}


class _Ship:
    host, user, agent_tag, agent_version = "PC-USB-01", "budi", "ref-py", "2.12.0"


def test_agent_health_event_is_stored_as_report() -> None:
    import agent_health
    admin, tok = _head("admin"), _token("PC-USB-01")
    ev = agent_health.health_event(_Ship(), "malware_scan_partial",
                                   "Pemindaian virus USB tidak lengkap", "batas 3000 file",
                                   destination="SanDisk", dest_type="removable", path="/media/u/USB",
                                   extra={"files": 3000})
    ev["action"] = "block"                      # an agent cannot make it a block
    out = client.post("/api/dlp/ingest", headers=tok, json={"events": [ev]}).json()
    assert out["accepted"] == 1, out
    assert not [d for d in out["detections"] if d["rule_id"] == "DLP-MALWARE-001"], out
    state = client.get("/api/dlp/state", headers=admin).json()
    row = next(e for e in state["events"]
               if e["signals"].get("policy") == "Pemindaian virus USB tidak lengkap")
    assert row["action"] == "report" and row["signals"]["data_class"] == "AGENT_HEALTH", row


def test_watermark_missing_event_is_stored() -> None:
    import agent_health
    tok = _token("PC-WM-02")
    s = _Ship()
    s.host = "PC-WM-02"
    ev = agent_health.health_event(s, "watermark_missing", "Watermark layar tidak berjalan",
                                   "overlay tidak berjalan", severity="medium")
    out = client.post("/api/dlp/ingest", headers=tok, json={"events": [ev]}).json()
    assert out["accepted"] == 1, out


def test_plain_weak_endpoint_event_still_dropped() -> None:
    tok = _token("PC-X-09")
    plain = {"ts": int(__import__("time").time()), "channel": "endpoint", "host": "PC-X-09",
             "policy": "p", "action": "report", "severity": "low", "destination_type": "local",
             "confidence": 0.3, "event_id": "9" * 64, "kind": "other"}
    out = client.post("/api/dlp/ingest", headers=tok, json={"events": [plain]}).json()
    assert out["accepted"] == 0 and out["skipped"] == 1, out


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
