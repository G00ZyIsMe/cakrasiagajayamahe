"""DLP playbook engine tests.

Run from the project root:
    python3 -m server.core.tests.test_dlp_playbooks
"""
from __future__ import annotations

import base64
import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import threading
import time

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-playbook-test-")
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


# ── P4: ReDoS guard ──────────────────────────────────────────
EVIL_PATTERNS = [
    r"(a|aa)+$", r"(a|a?)+", r"(.*)*", r"(\w+\s?)*$", r"(a+)+$", r"(a*)*b",
    r"(\w\w|\d\d)+$", r"(\d+)*$", r"([a-z]+)*@", r"(\w+)\1+", r"((ab)*)+c",
]
SAFE_PATTERNS = [
    (r"\b\d{16}\b", "NIK 3171010101010001"),
    (r"(\d{1,3}\.){3}\d{1,3}", "host 10.20.30.40"),
    (r"(?:\d{3}[- ]?)+", "123-456 789"),
    (r"(\.\w+)+", "file .tar.gz"),
    (r"(cat|dog)+", "catdog"),
    (r"\b[\w.+-]+@[\w-]+\.[\w.]+\b", "kirim ke budi@contoh.co.id"),
    (r"(?>a+)+$", "aaa"),
]
# Passes the structural check (no unbounded loop) yet backtracks for seconds.
SLOW_ALLOWED = r"((a|aa){9}){9}$"


def _regex_rule(pattern: str, flags=None) -> dict:
    return {"rule_type": "regex", "name": "r", "config": {"pattern": pattern, "flags": flags or []}}


def test_redos_patterns_rejected_at_save() -> None:
    pb = _pb("Playbook redos")
    for pat in EVIL_PATTERNS:
        try:
            dlp_playbooks.add_rule(pb["id"], _regex_rule(pat), "tester")
        except dlp_playbooks.RuleError as exc:
            assert "ReDoS" in str(exc), (pat, exc)
        else:
            raise AssertionError("pola ReDoS diterima: %s" % pat)
    for rtype, cfg in (("classification", {"label": "X", "patterns": [r"(a|aa)+$"]}),
                       ("custom", {"pattern": r"(\w+\s?)*$"})):
        try:
            dlp_playbooks.create_playbook({"name": "bad " + rtype, "rules": [{
                "rule_type": rtype, "name": rtype, "config": cfg,
                "positive_examples": ["aaa"]}]}, actor="tester")
        except dlp_playbooks.RuleError as exc:
            assert "ReDoS" in str(exc), (rtype, exc)
        else:
            raise AssertionError("pola ReDoS diterima di %s" % rtype)


def test_safe_patterns_still_match() -> None:
    for pat, sample in SAFE_PATTERNS:
        dlp_playbooks._compile(pat)
        assert dlp_playbooks._safe_search(pat, sample, 0, 250), (pat, sample)
    pb = dlp_playbooks.create_playbook({"name": "Email regex", "rules": [
        _regex_rule(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b", ["i"])]}, actor="tester")
    out = dlp_playbooks.test_playbook(pb["id"], text="a@b.id dan c@d.co.id")
    assert out["matched"] is True, out


def _timed_with_ticker(fn):
    ticks: list[float] = []
    stop = threading.Event()

    def ticker():
        while not stop.is_set():
            ticks.append(time.monotonic())
            time.sleep(0.02)

    th = threading.Thread(target=ticker, daemon=True)
    th.start()
    time.sleep(0.1)
    t0 = time.monotonic()
    try:
        fn()
        raised = None
    except dlp_playbooks.RuleTimeout as exc:
        raised = exc
    took = time.monotonic() - t0
    stop.set()
    th.join(1)
    gaps = [b - a for a, b in zip(ticks, ticks[1:])]
    return raised, took, max(gaps or [0.0])


def test_regex_timeout_does_not_freeze_process() -> None:
    assert dlp_playbooks._rx is not None, "modul regex wajib terpasang (server/requirements.txt)"
    # A slow-but-allowed pattern and a legacy evil pattern already stored in the DB.
    for pat, text in ((SLOW_ALLOWED, "a" * 120 + "b"), (r"(a|aa)+$", "a" * 40 + "b")):
        raised, took, gap = _timed_with_ticker(
            lambda: dlp_playbooks._safe_search(pat, text, 0, 300))
        assert raised is not None, "harus RuleTimeout: %s" % pat
        assert took < 2.0, ("timeout terlambat", pat, took)
        assert gap < 0.5, ("thread lain beku (GIL ditahan)", pat, gap)
    # The match path skips the rule instead of raising.
    rule = {"rule_type": "regex", "name": "slow",
            "config": {"pattern": SLOW_ALLOWED, "timeout_ms": 200}}
    t0 = time.monotonic()
    assert dlp_playbooks._match_rule(rule, {"text": "a" * 120 + "b"}) is None
    assert time.monotonic() - t0 < 2.0


def test_fallback_without_regex_module_refuses_risky() -> None:
    saved = dlp_playbooks._rx
    dlp_playbooks._rx = None
    try:
        t0 = time.monotonic()
        try:
            dlp_playbooks._safe_search(r"(a|aa)+$", "a" * 40 + "b", 0, 250)
        except dlp_playbooks.RuleTimeout as exc:
            assert "ReDoS" in str(exc), exc
        else:
            raise AssertionError("pola berisiko dijalankan tanpa modul regex")
        assert time.monotonic() - t0 < 0.5
        assert dlp_playbooks._safe_search(r"\d{16}", "NIK 3171010101010001", 0, 250)
        assert dlp_playbooks._scan(r"\d", "a1b2c3", 0, 250) == ((1, 2), 3)
    finally:
        dlp_playbooks._rx = saved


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
