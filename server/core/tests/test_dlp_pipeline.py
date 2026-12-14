"""CAKRA-39: gated detection pipeline of the Python agent (2.6.0).

Run from the project root:
    python3 -m server.core.tests.test_dlp_pipeline
Covers the context matcher, validators, sample detection, dedup key, reason
codes, audit mode, fail open, decision log/stats, the new policy keys and the
document extractor's safety limits. All numbers are synthetic.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import sys
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import run_case, tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import run_case, tmpdir  # noqa: E402
import traceback
import zipfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
AGENT = ROOT / "agent" / "python"
sys.path.insert(0, str(AGENT))

import agent_policy  # noqa: E402
import dlp_detect as dd  # noqa: E402
import dlp_document  # noqa: E402
import endpoint_vectors  # noqa: E402
from server.core.tests import test_python_agent_flow as flow  # noqa: E402

NIK = "3201011505900001"          # province 32, born 15-05-1990
NIK_F = "3273024107850002"        # female: day 41 -> 1 July 1985
CARD = "4532015112830366"         # Luhn valid, Visa prefix, not a test card
ROWS = "nama,nik\nAndi Wibowo,%s\nSari Lestari,%s\n" % (NIK, NIK_F)


class Skip(Exception):
    pass


def _det(**cfg):
    return dd.Detector(cfg)


# ── context matcher ─────────────────────────────────────────────────────────
def test_nik_label_variants() -> None:
    det = _det()
    for label in ("NIK:", "NIK", "nik :", "NIK=", "N.I.K.", "No. KTP", "No KTP", "Nomor KTP",
                  "no.ktp:", "NOMOR INDUK KEPENDUDUKAN", "Nomor Induk\nKependudukan :",
                  "Nomor  Induk   Kependudukan -", "No. KK", "Nomor Kartu Keluarga:",
                  "NIK:\n", "No. KTP\t", "(NIK)"):
        r = det.inspect("Data warga %s %s" % (label, NIK))
        assert r["passed"] and r["validators"] == ["nik"], (label, r)
    r = det.inspect("%s (NIK pemohon)" % NIK)
    assert r["passed"], ("label after the value", r)


def test_other_label_variants() -> None:
    det = _det()
    for label in ("Kartu Kredit:", "No. Kartu", "Nomor kartu kredit", "Card Number:",
                  "CC number", "credit card #", "Kartu Debit"):
        r = det.inspect("%s %s" % (label, CARD))
        assert r["passed"] and r["validators"] == ["kartu_kredit"], (label, r)
    for label in ("NPWP:", "npwp", "Nomor Pokok Wajib Pajak"):
        r = det.inspect("%s 012345678901000" % label)
        assert r["passed"] and r["validators"] == ["npwp"], (label, r)
    r = det.inspect("NPWP 01.234.567.8-901.000")
    assert r["passed"], r
    for label in ("No. Rek:", "Nomor Rekening", "rekening BCA", "Account Number:"):
        r = det.inspect("%s 1234509876" % label)
        assert r["passed"] and r["validators"] == ["rekening"], (label, r)


def test_table_header_and_key_value_cells() -> None:
    det = _det()
    assert det.inspect(ROWS)["match_count"] == 2
    assert det.inspect("Nama\tNIK\tAlamat\nAndi\t%s\tJl. A\n" % NIK)["passed"]
    assert det.inspect("NIK\t%s\nNama\tAndi\n" % NIK)["passed"]
    # product sheet: the 16-digit codes sit under "Kode Produk"
    r = det.inspect("Kode Produk\tNama\tHarga\n%s\tBarang\t1000\n" % NIK)
    assert not r["passed"] and r["primary"] == dd.NO_CONTEXT, r


def test_nearest_label_wins_and_negative_labels() -> None:
    det = _det()
    r = det.inspect("NIK: %s\nNo. Invoice: %s\n" % (NIK, NIK_F))
    assert r["passed"] and r["match_count"] == 1, r
    for neg in ("No. Invoice:", "Order ID", "No Resi", "SKU", "txid=", "request id:",
                "hash:", "timestamp", "Ref."):
        r = det.inspect("%s %s" % (neg, NIK))
        assert not r["passed"] and r["primary"] == dd.NO_CONTEXT, (neg, r)
    r = det.inspect("nomor %s tercatat" % NIK)
    assert r["primary"] == dd.NO_CONTEXT, r
    ktp = ("%s\nNama : Andi\nTempat/Tgl Lahir : BANDUNG, 15-05-1990\nJenis Kelamin : LAKI\n"
           "Alamat : JL. A\nAgama : ISLAM\n" % NIK)
    r = det.inspect(ktp)
    assert r["passed"] and r["strength"] == "normal", ("KTP fields without the word NIK", r)


def test_context_labels_from_config() -> None:
    r = _det(context_labels={"nik": ["no identitas"]}).inspect("No identitas: %s" % NIK)
    assert r["passed"], r
    r = _det(context_negative_labels=["kode member"]).inspect("NIK kode member %s" % NIK)
    assert not r["passed"], r


# ── validators ──────────────────────────────────────────────────────────────
def test_validators() -> None:
    assert dd.nik_check(NIK) is None and dd.nik_check(NIK_F) is None
    for bad in ("0001011505900001",   # province 00
                "3200011505900001",   # district 00
                "3201001505900001",   # sub-district 00
                "3201013002900001",   # 30 February
                "3201011513900001",   # month 13
                "3201011505900000",   # serial 0000
                "320101150590000"):   # 15 digits
        assert dd.nik_check(bad) == dd.INVALID_FORMAT, bad
    # born 31-12-2026: in the future on 13-12-2026, plausible a year later
    assert dd.nik_check("3201013112260001", today=date(2026, 12, 13)) == dd.INVALID_FORMAT
    assert dd.nik_check("3201013112260001", today=date(2027, 12, 13)) is None
    assert dd.card_check(CARD) is None
    assert dd.card_check(CARD[:-1] + str((int(CARD[-1]) + 1) % 10)) == dd.INVALID_CHECKSUM
    assert dd.card_check("9999015112830366") == dd.INVALID_FORMAT, "unknown IIN"
    assert dd.card_check("378282246310005") is None and dd.card_network("378282246310005") == "amex"
    assert dd.npwp_check("012345678901000") is None and dd.npwp_check("000000000000000")
    assert dd.phone_check("081234567890") is None and dd.phone_check("+6281234567890") is None
    assert dd.phone_check("021555") == dd.INVALID_FORMAT
    assert dd.email_check("a.b@contoh.co.id") is None and dd.email_check("a@b") is not None
    assert dd.aws_key_check("AKIAIOSFODNN7EXAMPLE") == dd.SAMPLE_DATA
    assert dd.aws_key_check("AKIAZ2QW3E4R5T6Y7U8I") is None
    assert dd.password_check("password = Zx9!kLm2#Qw8") is None
    assert dd.password_check("password = changeme") == dd.SAMPLE_DATA
    assert dd.password_check("password = ${DB_PASS}") == dd.SAMPLE_DATA
    assert dd.jwt_check("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln") is None
    assert dd.jwt_check("eyJub3Rqc29u.x.y") == dd.INVALID_FORMAT


def test_luhn_without_context_and_invalid_with_context() -> None:
    det = _det()
    r = det.inspect("Order 4532015112830366")
    assert r["primary"] == dd.NO_CONTEXT, r
    r = det.inspect("Nomor kartu kredit: 4532015112830367")
    assert r["primary"] == dd.INVALID_CHECKSUM, r


# ── sample / dummy ──────────────────────────────────────────────────────────
def test_sample_detection() -> None:
    for v in ("4111111111111111", "4242424242424242", "1111111111111111", "1234567890123456",
              "9876543210987654", "1234123412341234", "3201011500000000"):
        assert dd.is_sample_value(v), v
    assert not dd.is_sample_value(NIK) and not dd.is_sample_value(CARD)
    for line in ("CONTOH: NIK %s" % NIK, "NIK (contoh) %s" % NIK, "data dummy %s" % NIK,
                 "Lorem ipsum %s" % NIK, "[SAMPLE] kartu", "TEST DATA", "nomor contoh"):
        assert dd.line_is_sample(line), line
    for line in ("Andi Contoh,%s" % NIK, "Hasil tes lab normal", "Nama Budi",
                 "contohnya tidak ada"):
        assert not dd.line_is_sample(line), line
    assert dd.doc_is_sample("isi", "D:/x/template_ktp.docx")
    assert dd.doc_is_sample("isi", "sample-data.csv")
    assert not dd.doc_is_sample("isi", "latest.csv") and not dd.doc_is_sample("isi", "contest.txt")
    assert dd.doc_is_sample("CONTOH PENGISIAN FORMULIR\nNIK: 1", "form.txt")
    det = _det()
    for text in ("CONTOH:\nNIK: %s" % NIK, "Kartu kredit: 4111 1111 1111 1111",
                 "NIK: 1234567890123456"):
        r = det.inspect(text)
        assert not r["passed"], (text, r)
    assert det.inspect("Kartu kredit: 4111 1111 1111 1111")["primary"] == dd.SAMPLE_DATA
    assert _det(sample_values=[NIK]).inspect("NIK: %s" % NIK)["primary"] == dd.SAMPLE_DATA


# ── scoring and reason codes ────────────────────────────────────────────────
def test_reason_codes_and_thresholds() -> None:
    det = _det()
    assert det.inspect("Notulen rapat")["reason_codes"] == [dd.NO_MATCH]
    assert det.inspect("email budi@contoh.co.id")["primary"] == dd.WEAK_ONLY
    assert det.inspect("RAHASIA")["primary"] == dd.WEAK_ONLY
    assert det.inspect("NIK: 0001011505900001")["primary"] == dd.INVALID_FORMAT
    r = det.inspect("NIK: %s" % NIK)
    assert r["reason_codes"] == [dd.PASS_STRONG] and r["strength"] == "strong" and r["score"] >= 0.97
    assert r["checks"] == {"data": "PII", "valid": True, "context": True, "not_sample": True}
    assert "3201****0001" in r["evidence"] and NIK not in r["evidence"]
    r = det.inspect("NPWP: 012345678901000")
    assert r["reason_codes"] == [dd.PASS_SCORE] and r["strength"] == "normal", r
    r = _det(confidence_min=0.96).inspect("NPWP: 012345678901000")
    assert r["reason_codes"] == [dd.SCORE_LT_090] and not r["passed"], r
    r = _det(confidence_strong=0.99).inspect("NIK: %s" % NIK)
    assert r["reason_codes"] == [dd.PASS_SCORE], r
    # unknown custom regex from content_patterns: passes at its score
    r = _det(content_patterns={"kode_rahasia": r"\bPRJ-[0-9]{4}\b"}).inspect("PRJ-1234")
    assert r["passed"] and r["data_class"] == "CUSTOM", r
    contract = set(dd.PASS_CODES) | set(dd.DROP_CODES)
    assert len(contract) == 18 and dd.SCAN_ERROR_FAIL_CLOSED not in contract
    import re
    for code in contract | {dd.SCAN_ERROR_FAIL_CLOSED}:
        assert re.fullmatch(r"[A-Z0-9_]{1,32}", code), code


def test_scope_reason_codes() -> None:
    tmp = Path(tmpdir(prefix="scope-"))
    cfg = {"path_exclusions": [{"path": str(tmp / "build"), "reason": "build output"}],
           "allowed_paths": [str(tmp / "old")],
           "file_extensions_to_scan": [".txt", ".csv", ".py"]}
    assert dd.scope_check(cfg, str(tmp / "build" / "a.txt")) == (dd.PATH_EXCLUDED, "build output")
    assert dd.scope_check(cfg, str(tmp / "old" / "a.txt")) == (dd.PATH_EXCLUDED,
                                                               "legacy allowed_paths")
    assert dd.scope_check(cfg, str(tmp / "a.py"))[0] == dd.SOURCE_CODE_SKIP
    assert dd.scope_check(cfg, str(tmp / "a.exe"))[0] == dd.EXT_NOT_IN_SCOPE
    assert dd.scope_check(cfg, str(tmp / "a.txt")) is None
    cfg["source_code_skip"] = {"enabled": False}
    assert dd.scope_check(cfg, str(tmp / "a.py")) is None
    cfg["source_code_skip"] = {"enabled": True, "extensions": [".txt"], "reason": "x y z"}
    assert dd.scope_check(cfg, str(tmp / "a.txt")) == (dd.SOURCE_CODE_SKIP, "x y z")
    assert dd.scope_check(cfg, "clipboard://text") is None


# ── dedup ───────────────────────────────────────────────────────────────────
def test_dedup_key_and_event_id() -> None:
    h = dd.content_sha256(b"isi file")
    b = dd.window_bucket(7200, 3600)
    usb = dd.dedup_key(h, "removable", "E:\\", b)
    assert usb == dd.dedup_key(h, "removable", "e:\\", b)
    assert usb != dd.dedup_key(h, "cloud", "OneDrive", b), "USB then upload: two events"
    assert usb != dd.dedup_key(h, "removable", "E:\\", b + 1), "next window: new event"
    assert usb != dd.dedup_key(dd.content_sha256(b"lain"), "removable", "E:\\", b)
    eid = dd.event_id("PC-01", h, "removable", "E:\\", b)
    assert len(eid) == 64 and eid == dd.event_id("pc-01", h, "removable", "E:\\", b)
    assert eid != dd.event_id("PC-02", h, "removable", "E:\\", b)
    path = os.path.join(tmpdir(), "d.json")
    dup = dd.Deduper(path, 3600)
    assert not dup.check_and_mark(usb, now=1000) and dup.check_and_mark(usb, now=2000)
    assert dd.Deduper(path, 3600).check_and_mark(usb, now=2000), "kept across restarts"
    assert not dd.Deduper(path, 3600).check_and_mark(usb, now=5000), "expired after window"


# ── in the agent ────────────────────────────────────────────────────────────
def _decisions(box):
    p = Path(box.agent.state_dir) / "decisions.jsonl"
    return [json.loads(x) for x in p.read_text("utf-8").splitlines()] if p.exists() else []


def test_usb_then_cloud_two_events_and_repeat_is_dup() -> None:
    flow._fake_windows()
    box = flow.Box()
    try:
        src = box.docs / "nasabah.csv"
        src.write_text(ROWS, "utf-8")
        shutil.copy2(src, box.usb / "nasabah.csv")
        shutil.copy2(src, box.cloud / "nasabah.csv")
        box.scan()
        usb, cloud = box.event(box.usb / "nasabah.csv"), box.event(box.cloud / "nasabah.csv")
        assert usb["activity"] == "removable" and cloud["activity"] == "cloud", (usb, cloud)
        assert usb["content_sha256"] == cloud["content_sha256"] == flow._sha(src)
        assert usb["event_id"] != cloud["event_id"] and len(usb["event_id"]) == 64
        for ev in (usb, cloud):
            assert ev["pipeline_version"] == "2" and ev["audit"] is False, ev
            assert ev["reason_codes"] == ["PASS_STRONG"] and ev["strength"] == "strong", ev
            assert ev["checks"] == {"data": "PII", "valid": True, "context": True,
                                    "not_sample": True}, ev
            assert 0.97 <= ev["score"] <= 1.0 and NIK not in json.dumps(ev), ev
        n = len(box.sent)
        box.scan()
        assert len(box.sent) == n, "same content, same place, same window: one event"
        codes = [d["codes"][0] for d in _decisions(box)]
        assert codes.count("DUP_HASH") >= 3 and "PASS_STRONG" in codes, codes
    finally:
        box.close()
        flow._real_os()


def test_path_exclusions_in_scan() -> None:
    box = flow.Box({"path_exclusions": [{"path": "", "reason": "x"}]})
    try:
        box.agent.config["path_exclusions"] = [{"path": str(box.down), "reason": "unduhan"}]
        (box.down / "a.csv").write_text(ROWS, "utf-8")
        (box.docs / "b.csv").write_text(ROWS, "utf-8")
        box.scan(vectors=["local"])
        assert [e["path"] for e in box.sent] == [str(box.docs / "b.csv")], box.sent
        assert "PATH_EXCLUDED" in [d["codes"][0] for d in _decisions(box)]
        assert str(box.down) not in box.agent.watch_roots()
    finally:
        box.close()


def _prevent_box(**extra):
    flow._fake_windows()
    box = flow.Box(dict({"mode": "prevent"}, **extra))
    calls = []
    endpoint_vectors.UsbWriteProtect.set = classmethod(
        lambda cls, block: (calls.append(block), {"status": "ok", "detail": "fake"})[1])
    import dlp_agent
    dlp_agent.UsbWriteProtect = endpoint_vectors.UsbWriteProtect
    return box, calls


def test_prevent_only_strong_and_never_in_audit() -> None:
    orig = endpoint_vectors.UsbWriteProtect.set
    try:
        box, calls = _prevent_box()
        try:
            (box.usb / "a.csv").write_text(ROWS, "utf-8")
            (box.usb / "b.txt").write_text("NPWP: 012345678901000\n", "utf-8")
            box.agent.run_endpoint(ship=True, vectors=["removable"], apply_prevent=True)
            a, b = box.event(box.usb / "a.csv"), box.event(box.usb / "b.txt")
            assert a["action"] == "block" and calls == [True], (a, calls)
            assert b["action"] == "report" and b["strength"] == "normal", b
        finally:
            box.close()
        for extra in ({"audit_mode": True}, {"audit_hosts": ["x", "@HOST@"]}):
            box, calls = _prevent_box(**extra)
            try:
                if "audit_hosts" in extra:
                    box.agent.config["audit_hosts"] = ["x", box.agent.agent_host().upper()]
                assert box.agent.audit_mode()
                (box.usb / "a.csv").write_text(ROWS, "utf-8")
                box.agent.run_endpoint(ship=True, vectors=["removable"], apply_prevent=True)
                ev = box.event(box.usb / "a.csv")
                assert ev["action"] == "report" and ev["audit"] is True and not calls, (ev, calls)
            finally:
                box.close()
    finally:
        endpoint_vectors.UsbWriteProtect.set = orig
        flow._real_os()


class _Timeout(Exception):
    reason = "FILE_TIMEOUT"


def test_scan_error_fails_open() -> None:
    orig = endpoint_vectors.UsbWriteProtect.set
    try:
        box, calls = _prevent_box()
        try:
            (box.usb / "a.csv").write_text(ROWS, "utf-8")
            (box.docs / "b.csv").write_text(ROWS, "utf-8")

            def boom(path):
                raise RuntimeError("parser crashed on " + str(path))
            box.agent._extract = boom
            s = box.agent.run_endpoint(ship=True, apply_prevent=True)
            assert s["hits"] == 0 and not calls and not box.sent, (s, calls)
            codes = [d["codes"][0] for d in _decisions(box)]
            assert codes.count("SCAN_ERROR_FAIL_OPEN") == 2, codes

            def slow(path):
                raise _Timeout("lebih dari 10 detik")
            box.agent._extract = slow
            box.agent._inspected.clear()
            box.agent.run_endpoint(ship=True, apply_prevent=True)
            assert [d["codes"][0] for d in _decisions(box)].count("FILE_TIMEOUT") == 2
            box.agent.config["fail_mode"] = {"default": "open", "removable": "closed"}
            box.agent._extract = boom
            box.agent.run_endpoint(ship=True, apply_prevent=True)
            codes = [d["codes"][0] for d in _decisions(box)]
            assert "SCAN_ERROR_FAIL_CLOSED" in codes and calls == [True], (codes, calls)
        finally:
            box.close()
    finally:
        endpoint_vectors.UsbWriteProtect.set = orig
        flow._real_os()


def test_decision_log_is_masked_and_stats_go_to_shipper() -> None:
    box = flow.Box()
    try:
        (box.docs / "a.csv").write_text(ROWS, "utf-8")
        (box.docs / "b.txt").write_text("No. Invoice: %s\n" % NIK_F, "utf-8")
        (box.docs / "c.txt").write_text("notulen\n", "utf-8")
        got = []
        box.agent.shipper.set_decision_stats = got.append
        box.scan(vectors=["local"])
        assert len(got) == 1, got
        st = got[0]
        assert st["counts"].get("PASS_STRONG") == 1 and st["counts"].get("NO_CONTEXT") == 1
        assert st["counts"].get("NO_MATCH") == 1 and st["window_end"] >= st["window_start"]
        assert len(st["samples"]) == 2 and all(len(s["path_hash"]) == 64 for s in st["samples"])
        assert {s["ext"] for s in st["samples"]} == {".txt"}
        blob = (Path(box.agent.state_dir) / "decisions.jsonl").read_text("utf-8")
        for raw in (NIK, NIK_F, "Andi", str(box.docs)):
            assert raw not in blob, raw
        assert box.agent.decisions.take_stats() is None, "handed over, window restarted"
        box.scan(vectors=["local"])   # a.csv: DUP_HASH once
        n = len(_decisions(box))
        box.scan(vectors=["local"])
        assert len(_decisions(box)) == n, "unchanged files are not logged every cycle"
        # without set_decision_stats nothing is lost
        box.agent.shipper.set_decision_stats = None   # an older shipper without the hook
        (box.docs / "d.txt").write_text("notulen 2\n", "utf-8")
        box.agent.config["decision_stats_interval"] = 0
        box.scan(vectors=["local"])
        assert box.agent.decisions.take_stats()["counts"]["NO_MATCH"] >= 1
    finally:
        box.close()


def test_ingest_carries_host_everywhere() -> None:
    box = flow.Box()
    try:
        shp = box.agent.shipper
        shp.host = "WS-Ünï 01"
        sent = []
        shp._request = None   # use the real one, but stop before the network
        shp.panel_url = "https://panel.invalid"
        shp._opener = lambda: type("O", (), {"open": lambda self, req, timeout=None: (
            sent.append((req.headers, req.data)), (_ for _ in ()).throw(OSError("no net")))[1]})()
        shp._request = type(shp)._request.__get__(shp)
        try:
            shp._request("POST", "/api/dlp/ingest", payload=shp._payload([], {
                "window_start": 1, "window_end": 2, "counts": {"NO_MATCH": 1}, "samples": []}))
        except Exception:
            pass
        assert sent, "request was built"
        headers, body = sent[0]
        assert headers.get("X-cakra-host") == "WS-n01", headers
        assert json.loads(body)["decision_stats"]["host"] == "WS-n01", body
    finally:
        box.close()


def test_decision_log_rotates() -> None:
    state = tmpdir(prefix="dec-")
    rec = dd.DecisionRecorder(state, max_mb=0.001)
    for i in range(200):
        rec.record(["NO_MATCH"], path="C:/a%d.txt" % i, evidence="NIK %s" % NIK)
    files = sorted(os.listdir(state))
    assert files == ["decisions.jsonl", "decisions.jsonl.1"], files
    for f in files:
        blob = open(os.path.join(state, f), encoding="utf-8").read()
        assert os.path.getsize(os.path.join(state, f)) < 4096 and NIK not in blob
    st = rec.take_stats()
    assert st["counts"] == {"NO_MATCH": 200} and len(st["samples"]) == 20


# ── policy keys ─────────────────────────────────────────────────────────────
def _policy(**kw):
    pol = {"channels": {c: True for c in agent_policy.CHANNELS},
           "watch_paths": [], "allowed_paths": [], "cloud_paths": [], "network_paths": [],
           "file_types": [".txt", ".csv"], "max_file_mb": 8, "scan_interval": 60,
           "prevent_destinations": [], "report_destinations": list(agent_policy.CHANNELS)}
    pol.update(kw)
    return pol


def test_policy_pipeline_keys() -> None:
    agent_policy.check_policy(_policy())   # old panels send none of the keys
    good = _policy(
        path_exclusions=[{"path": "C:\\Build", "reason": "hasil build"}],
        source_code_skip={"enabled": True, "extensions": [".py"], "reason": "kode sumber"},
        confidence_min=0.9, confidence_strong=0.97, dedup_window_seconds=3600,
        per_file_timeout_seconds=10, cpu_max_percent=25, audit_mode=False,
        fail_mode={"default": "open", "removable": "closed"}, audit_hosts=["PC-01", "ws-2.lan"])
    agent_policy.check_policy(good)
    bad = [{"path_exclusions": [{"path": "C:\\x"}]},
           {"path_exclusions": [{"path": "C:\\x", "reason": "ab"}]},
           {"path_exclusions": [{"path": "C:\\..\\x", "reason": "abc"}]},
           {"path_exclusions": [{"path": "C:\\x", "reason": "abc"}] * 51},
           {"source_code_skip": {"enabled": True, "extensions": [".py"]}},
           {"source_code_skip": {"enabled": "yes"}},
           {"confidence_min": 0.3}, {"confidence_min": True},
           {"confidence_min": 0.95, "confidence_strong": 0.9},
           {"dedup_window_seconds": 10}, {"dedup_window_seconds": 60.5},
           {"per_file_timeout_seconds": 0}, {"cpu_max_percent": 95},
           {"audit_mode": 1}, {"fail_mode": {"default": "maybe"}},
           {"fail_mode": {"usb": "open"}}, {"audit_hosts": ["bad host"]},
           {"audit_hosts": ["h"] * 501}]
    for b in bad:
        try:
            agent_policy.check_policy(_policy(**b))
        except agent_policy.PolicyRejected:
            continue
        raise AssertionError("accepted %r" % b)
    local = {"allowed_paths": [], "confidence_min": 0.92}
    out = agent_policy.apply_to_config(dict(local), local, good)
    assert out["path_exclusions"] == [{"path": "C:\\Build", "reason": "hasil build"}]
    assert out["fail_mode"]["removable"] == "closed" and out["audit_hosts"] == ["PC-01", "ws-2.lan"]
    assert out["confidence_min"] == 0.9
    out = agent_policy.apply_to_config(dict(out), local, _policy())
    assert out["confidence_min"] == 0.92 and "path_exclusions" not in out, "back to local"


def test_policy_changes_apply_to_detector() -> None:
    box = flow.Box()
    try:
        assert box.agent.detector.min == 0.90 and box.agent.deduper.window == 3600
        box.agent.config.update({"confidence_min": 0.96, "dedup_window_seconds": 600})
        box.agent._build_detector()
        assert box.agent.detector.min == 0.96 and box.agent.deduper.window == 600
    finally:
        box.close()


# ── evidence mask (CAKRA-40 M9) ─────────────────────────────────────────────
def test_mask_shows_proportionally_less() -> None:
    import evidence_mask
    assert evidence_mask.mask("12345678", "rekening") == "rekening:****"
    m9 = evidence_mask.mask("123456789", "rekening")
    assert m9 == "rekening:12****89", m9
    assert evidence_mask.mask("123456789012", "telepon") == "telepon:12****12"
    assert evidence_mask.mask("1234567890123", "x") == "x:123****123"
    assert evidence_mask.mask("3201234567890001", "nik") == "nik:3201****0001"
    for n in range(9, 30):
        v = "".join(str(i % 10) for i in range(1, n + 1))
        item = evidence_mask.mask(v, "k")
        shown = len(item.split(":", 1)[1].replace("*", ""))
        assert shown <= 8 and shown * 2 <= n, (n, item)
        assert evidence_mask.safe(item) == item, item


# ── document extractor ──────────────────────────────────────────────────────
def test_office_zip_guard_is_tighter_than_archive() -> None:
    tmp = Path(tmpdir(prefix="docg-"))
    import random  # ~30 MB of varied text: over the Office entry limit, under the ratio limit
    rnd = random.Random(1)
    body = bytes(rnd.choice(b"abcdefgh <>/") for _ in range(30 * 1024 * 1024 // 8)) * 8
    office = tmp / "big.docx"
    with zipfile.ZipFile(office, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", body)
    arch = tmp / "big.zip"
    with zipfile.ZipFile(arch, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("data.txt", body)
    assert dlp_document.zip_guard(str(office)) == "zip_bomb"
    assert dlp_document.zip_guard(str(arch)) == "ok"


def test_document_extractor_limits() -> None:
    tmp = Path(tmpdir(prefix="doc-"))
    bomb = tmp / "bomb.docx"
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", b"\0" * (40 * 1024 * 1024))
    assert bomb.stat().st_size < 200 * 1024
    assert dlp_document.extract_document(str(bomb)).status == "zip_bomb"
    many = tmp / "many.zip"
    with zipfile.ZipFile(many, "w") as z:
        for i in range(dlp_document.MAX_CONTAINER_ENTRIES + 1):
            z.writestr("f%d.txt" % i, b"")
    assert dlp_document.extract_document(str(many)).status == "zip_bomb"
    ok = tmp / "ok.zip"
    with zipfile.ZipFile(ok, "w") as z:
        z.writestr("data.csv", ROWS)
        z.writestr("run.exe", b"MZ")
    doc = dlp_document.extract_document(str(ok))
    assert doc.status == "ok" and NIK in doc.text and "MZ" not in doc.text, doc
    big = tmp / "big.txt"
    big.write_bytes(b"x" * 2048)
    assert dlp_document.extract_document(str(big), max_bytes=1024).status == "too_large"
    started = []
    orig = dlp_document.subprocess.run
    dlp_document.subprocess.run = lambda *a, **k: started.append(a)
    try:
        legacy = tmp / "lama.doc"
        legacy.write_bytes(b"\xd0\xcf\x11\xe0" + b"\0" * 100)
        assert dlp_document.extract_document(str(legacy)).status == "unsupported"
        dlp_document.extract_document(str(tmp / "x.pdf"), ocr=True)
        assert not started, "no external program without allow_external_tools"
    finally:
        dlp_document.subprocess.run = orig


def test_xlsx_columns_stay_aligned() -> None:
    try:
        import openpyxl
    except ImportError:
        raise Skip("openpyxl missing")
    path = Path(tmpdir(prefix="xl-")) / "k.xlsx"
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Nama", "Kode Produk", "NIK"])
    ws.append(["Andi", None, NIK])
    ws.append([None, NIK_F, None])
    wb.save(str(path))
    doc = dlp_document.extract_document(str(path))
    assert "Andi\t\t%s" % NIK in doc.text and "\t%s" % NIK_F in doc.text, doc.text
    r = _det().inspect(doc.text)
    assert r["passed"] and r["match_count"] == 1, r


def test_golden_gate_passes() -> None:
    if os.environ.get("CAKRA_GATE1"):
        raise Skip("precision/recall is measured in Gate 2 (tools/gates.py gate2)")
    from agent.python.tests_golden import gate
    m = gate.evaluate(verbose=False)
    base = json.loads(gate.BASELINE.read_text("utf-8"))
    assert m["precision"] >= gate.PRECISION_MIN and m["fp_per_1000"] < gate.FP_PER_1000_MAX, m
    assert m["recall"] >= base["recall"], (m, base)


# ── CAKRA-40 F1: long lines stay linear ─────────────────────────────────────
def _luhn_cards(n):
    out = []
    for i in range(n):
        body = "45%013d" % (i * 7919 + 1000003)
        body = body[:15]
        total = 0
        for j, ch in enumerate(reversed(body)):
            d = int(ch)
            if j % 2 == 0:
                d = d * 2 - 9 if d * 2 > 9 else d * 2
            total += d
        out.append(body + str((10 - total % 10) % 10))
    return out


def _niks(n):
    return ["320101%02d%02d%02d%04d" % (1 + i % 28, 1 + i % 12, 80 + i % 15, 1 + i % 9999)
            for i in range(n)]


def _timed(det, text):
    import time
    t0 = time.monotonic()
    r = det.inspect(text, name="data.json")
    return time.monotonic() - t0, r


def test_long_single_line_is_linear() -> None:
    det = _det()
    cards = _luhn_cards(50000)
    assert all(dd.card_check(c) is None for c in cards[:50]), "generator must give valid cards"
    niks = _niks(50000)
    assert all(dd.nik_check(n) is None for n in niks[:50]), "generator must give valid NIKs"
    for label, values in (("cards", cards), ("niks", niks)):
        # bare numbers: nothing passes, every one is a candidate
        took, r = _timed(det, " ".join(values))
        assert took < 3.0, (label, "bare", took)
        # labelled numbers on ONE 1 MB line: a hit, capped, still fast
        word = "kartu kredit" if label == "cards" else "NIK"
        took, r = _timed(det, " ".join("%s: %s" % (word, v) for v in values))
        assert took < 3.0, (label, "labelled", took)
        assert r["passed"] and r["match_count"] <= dd.MAX_PASSED + 1, (label, r["match_count"])
        # the same data with newlines is no slower
        took, _r = _timed(det, "\n".join(values))
        assert took < 3.0, (label, "lines", took)


def test_long_line_keeps_context_at_window_edges() -> None:
    det = _det()
    for pad in (0, 4000, 4096, 8191, 8192, 9000, 20000):
        r = det.inspect(("x " * (pad // 2)) + "NIK: " + NIK)
        assert r["passed"] and r["validators"] == ["nik"], (pad, r)


def test_candidate_cap_reports_reason() -> None:
    det = _det()
    old = dd.MAX_CANDIDATES
    dd.MAX_CANDIDATES = 100
    try:
        r = det.inspect(" ".join([NIK] * 500))
    finally:
        dd.MAX_CANDIDATES = old
    assert not r["passed"] and dd.MATCH_CAP_REACHED in r["reason_codes"], r
    import re
    assert all(re.fullmatch(r"[A-Z0-9_]{1,32}", c) for c in dd.EXTRA_CODES), dd.EXTRA_CODES


def test_abandoned_workers_do_not_disable_scanning() -> None:
    import threading
    import scan_limits
    gate = threading.Event()
    held = []
    try:
        for _ in range(scan_limits.MAX_ABANDONED):
            try:
                scan_limits.run_with_timeout(gate.wait, 0.05)
            except scan_limits.ScanTimeout:
                pass
        assert scan_limits.abandoned_count() >= scan_limits.MAX_ABANDONED
        try:
            scan_limits.run_with_timeout(lambda: 1, 1.0)
            raise AssertionError("cap should refuse")
        except scan_limits.ScanTimeout as e:
            assert e.reason == "SCAN_ABANDONED", e.reason
        gate.set()                      # the stuck workers finish
        for t in list(scan_limits._abandoned):
            t.join(2)
        assert scan_limits.run_with_timeout(lambda: 7, 1.0) == 7
        held.append(1)
    finally:
        gate.set()
    assert held


def main() -> int:
    failed = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        out = io.StringIO()
        old = sys.stdout
        try:
            sys.stdout = out       # the agent prints a line per scan
            run_case(fn)  # CAKRA-57: drop this case's temp dirs right away
            sys.stdout = old
            print("PASS", name)
        except Skip as exc:
            sys.stdout = old
            print("SKIP", name, "->", exc)
        except AssertionError as exc:
            sys.stdout = old
            failed += 1
            print("FAIL", name, "line", traceback.extract_tb(exc.__traceback__)[-1].lineno, "->", exc)
        except Exception as exc:  # noqa: BLE001
            sys.stdout = old
            failed += 1
            print("ERROR", name, "->", type(exc).__name__, exc)
            traceback.print_exc()
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
