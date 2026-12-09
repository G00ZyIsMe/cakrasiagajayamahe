"""DLP playbook engine tests.

Run from the project root:
    python3 -m server.core.tests.test_dlp_playbooks
"""
from __future__ import annotations

import base64
import os
import tempfile

os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="garuda-playbook-test-")
os.environ["ENABLE_PLAYBOOKS"] = "true"

from server.core import detect, dlp, dlp_playbooks, events, secure_audit, siem  # noqa: E402


def _boot() -> None:
    events.init_db()
    siem.init_db()
    dlp.init_db()
    secure_audit.init_db()
    dlp_playbooks.init_db()


def _pb(name: str = "PII NIK") -> dict:
    return dlp_playbooks.create_playbook({
        "name": name,
        "description": "deteksi NIK pada file keluar",
        "label": "PII",
        "mode": "warn",
        "rules": [{
            "rule_type": "keyword",
            "name": "NIK keyword",
            "config": {"keywords": ["NIK", "nomor induk"], "match": "any"},
        }],
    }, actor="tester")


def test_create_activate_payload() -> None:
    pb = _pb()
    assert pb["version"] == 1 and pb["rule_count"] == 1, pb
    active = dlp_playbooks.activate(pb["id"], 1, "tester", "go")
    assert active["status"] == "active" and active["version_status"] == "active", active
    test = dlp_playbooks.test_playbook(pb["id"], text="NIK 3171010101010001")
    assert test["matched"] is True, test
    payload = dlp_playbooks.agent_payload("default")
    assert payload["playbook_count"] == 1, payload
    assert payload["playbook_payload"] and payload["playbook_signature"], payload
    raw = base64.b64decode(payload["playbook_payload"])
    pub = dlp_playbooks.public_key()
    assert dlp_playbooks.verify_bytes(raw, payload["playbook_signature"], pub) is True


def test_new_version_and_rollback() -> None:
    pb = _pb("Playbook rollback")
    dlp_playbooks.activate(pb["id"], 1, "tester", "v1")
    updated = dlp_playbooks.add_rule(pb["id"], {
        "rule_type": "regex", "name": "email",
        "config": {"pattern": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"},
    }, "tester")
    assert updated["version"] == 2, updated
    dlp_playbooks.activate(pb["id"], 2, "tester", "v2")
    hist = dlp_playbooks.history(pb["id"])
    assert [v["version"] for v in hist[:2]] == [2, 1], hist
    diff = dlp_playbooks.diff_versions(pb["id"], 1, 2)
    assert diff["added"], diff
    rb = dlp_playbooks.rollback(pb["id"], 1, "tester")
    assert rb["version"] == 3 and rb["status"] == "active", rb
    assert len(dlp_playbooks.history(pb["id"])) == 3


def test_fingerprint_and_scope() -> None:
    fp = dlp_playbooks.fingerprint_bytes(b"hello world", "a.txt")
    assert len(fp["sha256"]) == 64 and fp["stored"] is False
    pb = _pb("Fingerprint")
    dlp_playbooks.add_rule(pb["id"], {
        "rule_type": "fingerprint", "name": "sample hash",
        "config": {"sha256": fp["sha256"], "size": fp["size"]},
    }, "tester")
    dlp_playbooks.activate(pb["id"], None, "tester", "fp")
    hit = dlp_playbooks.test_playbook(pb["id"], sha256=fp["sha256"], size=fp["size"],
                                      filename="a.txt", path="C:\\tmp\\a.txt")
    assert hit["matched"] is True, hit


def test_audit_chain() -> None:
    _pb("Audit seed")
    assert secure_audit.verify_chain()["ok"] is True
    rows = secure_audit.list_log(50)
    assert any(r["action"].startswith("PLAYBOOK_") for r in rows), rows[:3]


def test_dlp_playbook_strong_signal() -> None:
    ev = {
        "channel": "endpoint", "host": "WS-PB-01", "user": "budi",
        "policy": "ENDPOINT-PLAYBOOK", "action": "report", "severity": "medium",
        "data_class": "PII", "destination": "E:\\out", "destination_type": "removable",
        "path": "E:\\out\\nik.txt", "confidence": 0.4, "validators": [],
        "match_count": 2, "playbook_id": 99, "playbook_name": "PII NIK",
        "playbook_version": 1, "playbook_rule": "NIK keyword",
    }
    out = dlp.ingest("endpoint", [ev], actor="test")
    assert out["accepted"] == 1, out
    assert any(d["rule_id"] == "DLP-ENDPOINT-001" for d in out["detections"]), out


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
