"""Endpoint DLP (Windows agent) precision tests.

Run from the project root:
    .venv/bin/python -m server.core.tests.test_dlp_endpoint
"""
from __future__ import annotations

import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-dlp-endpoint-test-")

from server.core import detect, dlp, dlp_playbooks, events, siem, soar  # noqa: E402


def _boot() -> None:
    events.init_db()
    siem.init_db()
    soar.init_db()
    dlp.init_db()
    dlp_playbooks.init_db()
    siem.register_hook(soar.on_detection)


def _event(**over):
    ev = {
        "channel": "endpoint",
        "user": "budi",
        "host": "WS-BUDI-01",
        "policy": "ENDPOINT-USB-EXFIL",
        "action": "block",
        "severity": "high",
        "data_class": "PII",
        "destination": "E:\\backup",
        "destination_type": "removable",
        "path": "E:\\backup\\nasabah.xlsx",
        "confidence": 0.98,
        "validators": ["nik"],
        "match_count": 3,
        "bytes": 51200,
        "evidence": "NIK ****0101 x3",
    }
    ev.update(over)
    return ev


def _rules(out: dict) -> list[str]:
    return [d["rule_id"] for d in out.get("detections") or []]


def test_valid_endpoint_event_detects() -> None:
    out = dlp.ingest("endpoint", [_event(host="WS-VALID-01")], actor="test")
    assert out["accepted"] == 1, out
    assert "DLP-ENDPOINT-001" in _rules(out), out


def test_keyword_only_endpoint_dropped() -> None:
    out = dlp.ingest("endpoint", [_event(
        policy="ENDPOINT-KEYWORD", action="report", severity="low",
        data_class="internal", validators=[], confidence=0.9,
    )], actor="test")
    assert out["accepted"] == 0 and out["skipped"] == 1, out


def test_low_confidence_dropped() -> None:
    out = dlp.ingest("endpoint", [_event(
        policy="ENDPOINT-WEAK", action="report", validators=["email"],
        confidence=0.42,
    )], actor="test")
    assert out["accepted"] == 0 and out["skipped"] == 1, out


def test_monitored_local_path_is_reported_as_internal() -> None:
    out = dlp.ingest("endpoint", [_event(
        policy="ENDPOINT-LOCAL-SCAN", action="report",
        destination="C:\\Users\\budi\\Documents", destination_type="local",
        validators=["credit_card"], confidence=0.99,
    )], actor="test")
    assert out["accepted"] == 1, out
    assert out["detections"][0]["evidence"]["external"] is False


def test_endpoint_dedup_and_destination_scope() -> None:
    first = dlp.ingest("endpoint", [_event(
        host="WS-DEDUP-01", policy="ENDPOINT-DEDUP")], actor="test")
    second = dlp.ingest("endpoint", [_event(
        host="WS-DEDUP-01", policy="ENDPOINT-DEDUP")], actor="test")
    other = dlp.ingest("endpoint", [_event(
        host="WS-DEDUP-01", policy="ENDPOINT-DEDUP", destination="F:\\lain",
        path="F:\\lain\\nasabah.xlsx",
    )], actor="test")
    assert first["accepted"] == 1
    assert second["duplicates"] == 1 and second["accepted"] == 0
    assert other["accepted"] == 1


def test_network_destination_is_external() -> None:
    out = dlp.ingest("endpoint", [_event(
        host="WS-NET-01", policy="ENDPOINT-SMB-EXFIL", action="report",
        destination_type="network",
        destination="\\\\fileserver\\share", path="\\\\fileserver\\share\\dump.csv",
        validators=["api_key"], confidence=0.96,
    )], actor="test")
    assert out["accepted"] == 1, out
    det = [d for d in out["detections"] if d["rule_id"] == "DLP-ENDPOINT-001"][0]
    ev = det.get("evidence") or {}
    assert ev.get("external") is True, ev
    assert ev.get("destination_type") == "network", ev


def test_volume_rule_includes_endpoint() -> None:
    now = dlp.time.time()
    evs = [_event(
        user="vol-endpoint", policy="ENDPOINT-VOL-%d" % i, action="report",
        destination="E:\\vol%d" % i, path="E:\\vol%d\\f.txt" % i,
        validators=["nik"], confidence=0.9, ts=now - i,
    ) for i in range(3)]
    out = dlp.ingest("endpoint", evs, actor="test")
    assert out["accepted"] == 3, out
    assert "DLP-VOLUME-001" in _rules(out), out


def test_suppression_endpoint() -> None:
    dlp.add_suppression("user", "fp-endpoint", note="uji", actor="test")
    out = dlp.ingest("endpoint", [_event(
        user="fp-endpoint", policy="ENDPOINT-FP",
    )], actor="test")
    assert out["suppressed"] == 1 and out["accepted"] == 0, out


def test_agent_config() -> None:
    conf = dlp.agent_config({"tenant_id": "acme"})
    assert conf["channel"] == "endpoint"
    assert conf["tenant"] == "acme"
    assert conf["confidence_min"] == 0.85
    assert "removable" in conf["prevent_destinations"]


def main() -> int:
    _boot()
    failed = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print("PASS", name)
        except AssertionError as e:
            failed += 1
            print("FAIL", name, "->", e)
        except Exception as e:  # noqa: BLE001
            failed += 1
            print("ERROR", name, "->", type(e).__name__, e)
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
