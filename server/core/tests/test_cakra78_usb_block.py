"""CAKRA-78: events of a USB blocked by the panel reach Event DLP, alerts and the
Dashboard "Diblokir" count, with PC, user, device and file name.

The events are built with the agent's own code (usb_block_events.to_event +
CakraShipper.build_event), so a change on either side breaks this test.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra78_usb_block.py
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

try:
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra78-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

AGENT = Path(__file__).resolve().parents[3] / "agent" / "python"
sys.path.insert(0, str(AGENT))

import usb_block_events  # noqa: E402
from cakra_shipper import CakraShipper  # noqa: E402

from server.core import auth, dlp, dlp_flow, events, siem, soar, summary  # noqa: E402

_N = iter(range(10**6))


class Shipper:
    build_event = CakraShipper.build_event

    def __init__(self, host="LAPTOP-VCI872R0"):
        self.host, self.user = host, "SYSTEM"
        self.agent_tag, self.agent_version = "cakra-dlp-py", "2.8.4"


def _boot() -> None:
    for mod in (events, siem, soar, auth, dlp):
        mod.init_db()
    auth.ensure_superadmin()


def _tenant() -> str:
    return "t78-%d" % next(_N)


def _connect(**over) -> dict:
    rec = {"kind": "usb_connect", "ts": time.time(), "policy": "usb-policy:pol-usb-1",
           "drive": "E:", "destination": "E:\\", "path": "", "user": "rangga", "process": "",
           "dest_device_name": "KINGSTON (DataTraveler 3.0)", "dest_device_serial": "60A44C42",
           "key": "dev:60A44C42:%d" % next(_N)}
    rec.update(over)
    return usb_block_events.to_event(Shipper(), rec)


def _denied(**over) -> dict:
    return _connect(kind="write_denied", path="E:\\laporan\\gaji.xlsx",
                    process="C:\\Windows\\explorer.exe",
                    key="rec:%d:e:\\laporan\\gaji.xlsx" % next(_N), **over)


def test_events_are_accepted_as_blocked_and_counted() -> None:
    t = _tenant()
    out = dlp.ingest("endpoint", [_connect(), _denied()], actor="test", tenant=t)
    assert out["accepted"] == 2 and out["skipped"] == 0, out
    rules = {d.get("rule_id") for d in out["detections"]}
    assert "DLP-ENDPOINT-001" in rules, out["detections"]
    with events.db() as c:
        counts = summary.dlp_counts(c, t)
    assert counts["blocked_24h"] == 2, counts
    assert counts["events_24h"] == 2, counts
    assert counts["alerts_open"] >= 1, counts
    st = dlp.stats(t)
    assert st["blocked_24h"] == 2 and st["endpoint_vectors"]["removable"] == 2, st


def test_flow_shows_pc_user_device_and_file() -> None:
    t = _tenant()
    dlp.ingest("endpoint", [_connect(), _denied()], actor="test", tenant=t)
    evs = dlp_flow.search(t)["events"]
    assert len(evs) == 2, evs
    by_kind = {e["details"].get("policy") and (e["file_name"] or "connect"): e for e in evs}
    f = by_kind["gaji.xlsx"]
    assert f["action"] == "block", f
    assert (f["host"], f["user"]) == ("LAPTOP-VCI872R0", "rangga"), f
    assert f["dest_type"] == "removable" and f["direction"] == "out", f
    assert f["dest"] == "KINGSTON (DataTraveler 3.0) (SN 60A44C42)", f["dest"]
    assert f["details"]["path"] == "E:\\laporan\\gaji.xlsx", f["details"]
    assert f["details"]["policy"] == "usb-policy:pol-usb-1", f["details"]
    assert f["details"]["origin_app"] == "explorer.exe", f["details"]
    assert "USB_WRITE_DENIED" in f["details"]["reason_codes"], f["details"]
    d = by_kind["connect"]
    assert d["action"] == "block" and d["dest"].startswith("KINGSTON"), d
    assert d["details"]["reason_codes"] == ["USB_POLICY_BLOCK"], d["details"]
    # filters of the Alur Data tab
    assert len(dlp_flow.search(t, dest_type="removable")["events"]) == 2
    assert len(dlp_flow.search(t, person="rangga")["events"]) == 2


def test_agent_retry_is_a_duplicate() -> None:
    t = _tenant()
    ev = _denied()
    assert dlp.ingest("endpoint", [ev], actor="test", tenant=t)["accepted"] == 1
    again = dlp.ingest("endpoint", [ev], actor="test", tenant=t)
    assert (again["accepted"], again["duplicates"]) == (0, 1), again


def test_audit_mode_pc_still_counts_as_blocked() -> None:
    """A panel USB block holds on an audit-mode PC too (CAKRA-63), so the agent sends
    audit=False and the server must not turn it into a report."""
    t = _tenant()
    dlp.ingest("endpoint", [_denied()], actor="test", tenant=t)
    e = dlp_flow.search(t)["events"][0]
    assert e["action"] == "block", e


def test_state_lists_the_event() -> None:
    t = _tenant()
    dlp.ingest("endpoint", [_denied(user="sinta")], actor="test", tenant=t)
    evs = [e for e in dlp._events(60, t) if e.get("type") == "dlp_endpoint"]
    assert evs and evs[0]["action"] == "block", evs
    sig = evs[0]["signals"]
    assert (sig["destination_type"], sig["path"], sig["sender"]) == (
        "removable", "E:\\laporan\\gaji.xlsx", "sinta"), sig


def main() -> int:
    _boot()
    failed = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print("PASS", name)
        except AssertionError as exc:
            failed += 1
            print("FAIL", name, "->", exc)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print("ERROR", name, "->", type(exc).__name__, exc)
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
