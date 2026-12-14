"""DLP / DSPM / SOAR-DLP / UEBA-DLP engine test.

Run from the project root:
    python3 -m server.core.tests.test_dlp
"""
from __future__ import annotations

import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-dlp-test-")

from server.core import detect, dlp, dlp_connectors, dspm, events, siem, soar, ueba  # noqa: E402


def _boot() -> None:
    events.init_db()
    siem.init_db()
    soar.init_db()
    dlp.init_db()
    dspm.init_db()
    dlp_connectors.init_db()
    ueba.init_db()
    siem.register_hook(soar.on_detection)


def _dets() -> list[dict]:
    return siem.list_detections(limit=500)


def test_benign_dlp_is_silent() -> None:
    out = dlp.ingest("email", [{
        "user": "ani", "sender": "ani@corp.id", "recipient": "teman@corp.id",
        "policy": "PII", "action": "allow", "severity": "low",
        "message_id": "benign-1", "data_class": "PUBLIC",
    }], actor="test")
    assert out["accepted"] == 1
    assert not [d for d in out["detections"] if d["rule_id"].startswith("DLP-")]


def test_email_detection_and_dedup() -> None:
    ev = {
        "user": "budi", "sender": "budi@corp.id", "recipient": "x@gmail.com",
        "policy": "PII", "action": "block", "severity": "high",
        "message_id": "msg-budi-1", "subject": "laporan",
        "data_class": "PII", "bytes": 900000,
    }
    first = dlp.ingest("email", [ev], actor="test")
    ids = [d["rule_id"] for d in first["detections"]]
    assert "DLP-EMAIL-001" in ids
    second = dlp.ingest("email", [ev], actor="test")
    assert second["accepted"] == 0 and second["duplicates"] == 1


def test_web_detection() -> None:
    out = dlp.ingest("web", [{
        "user": "sari", "url": "https://pastebin.com/abc",
        "policy": "SOURCE_CODE", "action": "block", "severity": "high",
        "data_class": "CONFIDENTIAL", "bytes": 2048,
    }], actor="test")
    assert any(d["rule_id"] == "DLP-WEB-001" for d in out["detections"])


def test_suppression_blocks_future_event() -> None:
    dlp.add_suppression("user", "citra", note="uji false positive", actor="test")
    out = dlp.ingest("email", [{
        "user": "citra", "sender": "citra@corp.id", "recipient": "y@outlook.com",
        "policy": "FINANCE", "action": "block", "severity": "high",
        "message_id": "citra-unique-1", "data_class": "FINANCE",
    }], actor="test")
    assert out["suppressed"] == 1 and out["accepted"] == 0


def test_volume_rule() -> None:
    now = time.time()
    evs = []
    for i, policy in enumerate(("PII", "FINANCE", "SOURCE_CODE")):
        evs.append({
            "user": "vol-user", "sender": "vol-user@corp.id",
            "recipient": "drop%d@gmail.com" % i, "policy": policy,
            "action": "block" if i == 0 else "report", "severity": "high",
            "message_id": "vol-%d" % i, "data_class": "PII" if i == 0 else "",
            "ts": now - i,
        })
    out = dlp.ingest("email", evs, actor="test")
    ids = [d["rule_id"] for d in out["detections"]]
    assert "DLP-VOLUME-001" in ids


def test_suppress_detection_feedback() -> None:
    det = next(d for d in _dets()
               if d["rule_id"] == "DLP-EMAIL-001" and d["status"] == "open")
    out = dlp.suppress_detection(det["id"], actor="test")
    assert out["ok"] and out["value"]
    statuses = {d["id"]: d["status"] for d in _dets()}
    assert statuses[det["id"]] == "false_positive"


def test_dspm_detectors() -> None:
    kinds = {k for k, _s, _c, _v in dspm._detect_line(
        'aws = "AKIA' + "A" * 16 + '"')}
    assert "aws_access_key" in kinds

    kinds = {k for k, _s, _c, _v in dspm._detect_line(
        "-----BEGIN RSA PRIVATE KEY-----")}
    assert "private_key" in kinds

    kinds = {k for k, _s, _c, _v in dspm._detect_line("nik 3273010101900001")}
    assert "nik_id" in kinds

    kinds = {k for k, _s, _c, _v in dspm._detect_line("card 4111 1111 1111 1111")}
    assert "credit_card" in kinds

    # nomor acak yang gagal Luhn tidak boleh jadi temuan kartu kredit
    kinds = {k for k, _s, _c, _v in dspm._detect_line("card 4111 1111 1111 1112")}
    assert "credit_card" not in kinds


def test_dspm_scan_emits_siem() -> None:
    root = tmpdir(prefix="garuda-dspm-repo-")
    with open(os.path.join(root, "config.py"), "w", encoding="utf-8") as f:
        f.write('aws_access_key = "AKIA' + "B" * 16 + '"\n')
    repo = dspm.add_repo("unit-repo", root, actor="test")
    assert repo["id"] > 0
    scan = dspm.start_scan(repo["id"], actor="test")
    scan_id = scan["scan_id"]
    assert scan_id > 0
    deadline = time.time() + 8
    state = {}
    while time.time() < deadline:
        state = dspm.state()
        scans = [s for s in state["scans"] if s["id"] == scan_id]
        if scans and scans[0]["status"] in ("done", "error"):
            break
        time.sleep(0.2)
    assert any(f["kind"] == "aws_access_key" for f in state["findings"])
    assert any(d["rule_id"] == "DSPM-SECRET-001" for d in _dets())


def test_soar_dlp_seed_and_simulate() -> None:
    first = soar.ensure_dlp_playbooks(actor="test")
    assert first >= 4
    assert soar.ensure_dlp_playbooks(actor="test") == 0
    names = {p["name"] for p in soar.list_playbooks()}
    assert "DLP Email Containment" in names and "DSPM Secret Triage" in names
    sim = soar.simulate_playbook([
        {"kind": "create_incident", "severity": "high", "title": "DLP {entity}"},
        {"kind": "quarantine_email"},
        {"kind": "notify_email", "to": "{sender}"},
        {"kind": "apply_label", "label": "{data_class}"},
    ], det={"id": 1, "rule_id": "DLP-EMAIL-001", "severity": "high",
            "entity": "budi", "evidence": {"sender": "budi@corp.id",
                                           "data_class": "PII"}})
    trail = sim.get("trail") or []
    skipped = {t["step"] for t in trail if t.get("status") == "skipped"}
    assert {"quarantine_email", "notify_email", "apply_label"} <= skipped


def test_ueba_dlp_multisignal() -> None:
    now = time.time()
    auth = [{"type": "auth", "user": "insider", "src_ip": "10.0.0.5",
             "action": "success", "ts": now - i * 3600} for i in range(20)]
    siem.ingest("unit-auth", auth, actor="test")
    dlp.ingest("email", [{
        "user": "insider", "sender": "insider@corp.id",
        "recipient": "drop@gmail.com", "policy": "PII",
        "action": "block", "severity": "high", "message_id": "ins-%d" % i,
        "data_class": "PII", "bytes": 1000, "ts": now - i,
    } for i in range(3)], actor="test")
    out = ueba.recompute(actor="test")
    assert out["ok"]
    row = next(r for r in ueba.users(200) if r["user"] == "insider")
    assert float(row["score"]) >= 70
    assert "DLP" in (row["reasons"] or "") or "sensitif" in (row["reasons"] or "")
    assert any(d["rule_id"] == "UEBA-ANOMALY-001" for d in _dets())


def test_mode_and_ingest_token() -> None:
    assert dlp.mode() in ("detect", "prevent")
    dlp.set_mode("prevent", actor="test")
    assert dlp.mode() == "prevent"
    try:
        soar._run_step("quarantine_email", {},
                       {"id": 99, "rule_id": "DLP-EMAIL-001",
                        "severity": "high", "entity": "x"},
                       {"message_id": "prevent-check", "tenant": "default"})
        raise AssertionError("mode prevent tidak mewajibkan hub IMAP")
    except ValueError as e:
        assert "prevent" in str(e)
    finally:
        dlp.set_mode("detect", actor="test")

    made = dlp.create_ingest_token("email", "unit-token", actor="test",
                                   tenant="tenant-a", allow_legacy=True)
    assert made["token"].startswith("cakra_dlp_")
    tok = dlp.verify_ingest_token(made["token"])
    assert tok and tok["channel"] == "email" and tok["tenant_id"] == "tenant-a"
    assert dlp.verify_ingest_token("salah") is None

    dlp.set_setting("ingest_rpm", "1", actor="test")
    dlp.check_ingest_rate(made["id"], 1)
    try:
        dlp.check_ingest_rate(made["id"], 1)
        raise AssertionError("rate limit tidak menolak")
    except dlp.RateLimitError:
        pass
    finally:
        dlp.set_setting("ingest_rpm", str(dlp.DEFAULT_INGEST_RPM), actor="test")
    dlp.revoke_ingest_token(made["id"], actor="test", tenant="tenant-a")


def test_suppression_scope_and_tenant() -> None:
    det = next(d for d in _dets()
               if d["rule_id"] == "DLP-EMAIL-001" and d["status"] == "open")
    out = dlp.suppress_detection(det["id"], actor="test", tenant="default",
                                 scope="auto")
    assert out["kind"] == "user"

    dlp.add_suppression("user", "tenant-only", actor="test", tenant="tenant-a")
    out_a = dlp.ingest("email", [{
        "sender": "tenant-only@corp.id", "recipient": "x@gmail.com",
        "policy": "PII", "action": "block", "severity": "high",
        "message_id": "tenant-a-1", "data_class": "PII",
    }], actor="test", tenant="tenant-a")
    out_b = dlp.ingest("email", [{
        "sender": "tenant-only@corp.id", "recipient": "x@gmail.com",
        "policy": "PII", "action": "block", "severity": "high",
        "message_id": "tenant-b-1", "data_class": "PII",
    }], actor="test", tenant="tenant-b")
    assert out_a["suppressed"] == 1
    assert out_b["suppressed"] == 0


def test_dspm_tenant_isolation() -> None:
    root = tmpdir(prefix="garuda-dspm-tenant-")
    with open(os.path.join(root, "x.py"), "w", encoding="utf-8") as f:
        f.write('aws_access_key = "AKIA' + "C" * 16 + '"\n')
    repo = dspm.add_repo("tenant-repo", root, actor="test", tenant="tenant-a")
    assert repo["id"] > 0
    assert not [r for r in dspm.list_repos("tenant-b") if r["id"] == repo["id"]]
    assert dspm.get_repo(repo["id"], "tenant-b") is None
    assert dspm.get_repo(repo["id"], "tenant-a") is not None


def test_casb_webhook_connector() -> None:
    import hashlib
    import hmac
    import json

    made = dlp_connectors.add_connector(
        "unit-casb", "casb_webhook",
        {"secret": "unit-secret", "channel": "web"}, actor="test",
        tenant="tenant-a")
    cid = made["id"]
    cfg = dlp_connectors.list_connectors("tenant-a")[0]["config"]
    assert cfg.get("secret") == "***"

    body = json.dumps({"events": [{
        "user": "web-user", "url": "https://pastebin.com/unit",
        "policy": "SOURCE_CODE", "action": "block", "severity": "high",
        "data_class": "CONFIDENTIAL", "message_id": "casb-unit-1",
    }]}).encode()
    sig = "sha256=" + hmac.new(b"unit-secret", body, hashlib.sha256).hexdigest()
    out = dlp_connectors.webhook_ingest(cid, body, sig, tenant="tenant-a")
    assert out["accepted"] == 1
    try:
        dlp_connectors.webhook_ingest(cid, body, "sha256=bad", tenant="tenant-a")
        raise AssertionError("HMAC salah diterima")
    except ValueError:
        pass
    dlp_connectors.delete_connector(cid, actor="test", tenant="tenant-a")


def test_dspm_docx_pdf_extraction() -> None:
    import zipfile
    root = tmpdir(prefix="garuda-dspm-doc-")
    docx = os.path.join(root, "laporan.docx")
    with zipfile.ZipFile(docx, "w") as z:
        z.writestr("word/document.xml",
                   "<w:document><w:body><w:p><w:r><w:t>"
                   "AKIA" + "D" * 16 + "</w:t></w:r></w:p></w:body></w:document>")
    text = dspm._read_docx(docx)
    assert "AKIA" in text
    pdf = os.path.join(root, "scan.pdf")
    with open(pdf, "wb") as f:
        f.write(b"%PDF-1.4\n1 0 obj\nstream\n(secret AKIA" + b"E" * 16 +
                b") Tj\nendstream\nendobj\n%%EOF")
    assert "AKIA" in dspm._read_pdf(pdf)
    repo = dspm.add_repo("doc-repo", root, actor="test", scan_interval=60)
    assert int(dspm.get_repo(repo["id"]).get("scan_interval") or 0) == 60
    dspm.set_schedule(repo["id"], 0, actor="test")
    assert int(dspm.get_repo(repo["id"]).get("scan_interval") or 0) == 0


def test_dspm_github_iteration() -> None:
    import base64
    import json
    orig = dspm._gh_json
    def fake(url: str, token: str = "") -> dict:
        if "/git/trees/" in url:
            return {"tree": [{"type": "blob", "path": "src/key.py",
                              "sha": "abc", "size": 40}]}
        if "/git/blobs/" in url:
            body = 'aws = "AKIA' + "G" * 16 + '"'
            return {"content": base64.b64encode(body.encode()).decode()}
        return {"default_branch": "main"}
    dspm._gh_json = fake
    try:
        items = list(dspm._iter_github({
            "config_json": json.dumps({"owner": "o", "repo": "r"})}))
        assert len(items) == 1 and "AKIA" in items[0][0]
        assert items[0][1] == "src/key.py"
    finally:
        dspm._gh_json = orig


def test_state_shape() -> None:
    st = dlp.state()
    for key in ("stats", "events", "detections", "suppressions", "labels",
                "actions", "playbooks", "runs", "dspm", "ueba", "mode",
                "tokens", "settings"):
        assert key in st
    assert "DSPM-SECRET-001" in detect.RULES


def main() -> None:
    _boot()
    test_benign_dlp_is_silent()
    test_email_detection_and_dedup()
    test_web_detection()
    test_suppression_blocks_future_event()
    test_volume_rule()
    test_suppress_detection_feedback()
    test_dspm_detectors()
    test_dspm_scan_emits_siem()
    test_soar_dlp_seed_and_simulate()
    test_ueba_dlp_multisignal()
    test_mode_and_ingest_token()
    test_suppression_scope_and_tenant()
    test_dspm_tenant_isolation()
    test_dspm_docx_pdf_extraction()
    test_dspm_github_iteration()
    test_casb_webhook_connector()
    test_state_shape()
    print("DLP/DSPM/SOAR/UEBA OK")


if __name__ == "__main__":
    main()
