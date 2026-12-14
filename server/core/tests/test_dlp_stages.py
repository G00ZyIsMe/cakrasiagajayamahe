"""CAKRA-55 Gate 1: one test group per stage of the DLP detection pipeline.

Gate 1 (tools/gates.py gate1) runs this module next to test_dlp_pipeline and
test_dlp_precision on every commit. It checks each stage on its own and does NOT
measure precision or recall (that is Gate 2). Stages:

    extraction   DOCX/XLSX/PPTX/PDF/TXT text reaches the detector
    validation   NIK structure, Luhn, NPWP
    context      NIK / No. KTP labels in many spellings, spaces, letters, case
    scoring      pass at confidence_min (0.90), strong at confidence_strong (0.97)
    dedup        hash + activity + destination + time window; a duplicate never
                 hides an outbound activity
    exclusion    path exclusions come from config and always carry a written reason
    reasons      every reason code has a stage that produces it and reaches the
                 "Alasan keputusan" summary

Run from the project root:
    python3 -m server.core.tests.test_dlp_stages
All data is synthetic (dummy NIKs with valid structure, no real people).
"""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import sys
import time
import traceback
import zipfile
from pathlib import Path
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-dlp-stages-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ.setdefault("GARUDA_DEMO_MODE", "1")

ROOT = Path(__file__).resolve().parents[3]
AGENT = ROOT / "agent" / "python"
sys.path.insert(0, str(AGENT))

import agent_policy  # noqa: E402
import dlp_detect as dd  # noqa: E402
import dlp_document  # noqa: E402
from server.core.tests import test_python_agent_flow as flow  # noqa: E402

NIK = "3201011505900001"
NIK_F = "3273024107850002"
CARD = "4532015112830366"
TMP = Path(tmpdir(prefix="dlp-stages-"))


class Skip(Exception):
    pass


def _det(**cfg):
    return dd.Detector(cfg)


def _need(module):
    try:
        return __import__(module)
    except ImportError:
        raise Skip("%s missing in this Python (env, not a regression)" % module)


# ── stage: extraction ───────────────────────────────────────────────────────
def _minimal_pdf(text: str) -> bytes:
    """A one-page text PDF without any library (Helvetica, uncompressed)."""
    stream = ("BT /F1 12 Tf 72 720 Td (%s) Tj ET" % text.replace("(", "\\(")
              .replace(")", "\\)")).encode("latin-1")
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream"]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for off in offsets:
        out += b"%010d 00000 n \n" % off
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objs) + 1, xref)
    return bytes(out)


def _passes(path) -> dict:
    doc = dlp_document.extract_document(str(path))
    assert doc.status == "ok", (path.name, doc.status)
    r = _det().inspect(doc.text, name=str(path))
    assert r["passed"] and "nik" in r["validators"], (path.name, r)
    return r


def test_extraction_txt_and_csv() -> None:
    p = TMP / "warga.txt"
    p.write_text("Nama: Andi\nNIK: %s\n" % NIK, "utf-8")
    _passes(p)
    p = TMP / "warga.csv"
    p.write_text("nama;nik\nAndi;%s\n" % NIK, "utf-8-sig")
    _passes(p)


def test_extraction_docx_body_table_header() -> None:
    docx = _need("docx")
    d = docx.Document()
    d.add_paragraph("Formulir pelanggan")
    t = d.add_table(rows=2, cols=2)
    t.rows[0].cells[0].text, t.rows[0].cells[1].text = "Nama", "NIK"
    t.rows[1].cells[0].text, t.rows[1].cells[1].text = "Andi", NIK
    d.sections[0].header.paragraphs[0].text = "No. KTP %s" % NIK_F
    p = TMP / "form.docx"
    d.save(str(p))
    text = dlp_document.extract_document(str(p)).text
    assert NIK in text and NIK_F in text, "body table and header both extracted"
    _passes(p)


def test_extraction_xlsx_hidden_sheet_and_comment() -> None:
    openpyxl = _need("openpyxl")
    from openpyxl.comments import Comment
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Nama", "Kota"])
    ws.append(["Andi", "Bandung"])
    ws["B2"].comment = Comment("NIK %s" % NIK, "hr")
    hidden = wb.create_sheet("Arsip")
    hidden.sheet_state = "hidden"
    hidden.append(["NIK", NIK_F])
    p = TMP / "karyawan.xlsx"
    wb.save(str(p))
    text = dlp_document.extract_document(str(p)).text
    assert NIK_F in text, "hidden sheets are read"
    _passes(p)


def test_extraction_pptx_slide_table_notes() -> None:
    pptx = _need("pptx")
    from pptx.util import Inches
    prs = pptx.Presentation()
    s = prs.slides.add_slide(prs.slide_layouts[5])
    s.shapes.title.text = "Data karyawan"
    tbl = s.shapes.add_table(2, 2, Inches(1), Inches(2), Inches(4), Inches(1)).table
    tbl.cell(0, 0).text, tbl.cell(0, 1).text = "Nama", "NIK"
    tbl.cell(1, 0).text, tbl.cell(1, 1).text = "Andi", NIK
    s.notes_slide.notes_text_frame.text = "catatan: No. KTP %s" % NIK_F
    p = TMP / "deck.pptx"
    prs.save(str(p))
    text = dlp_document.extract_document(str(p)).text
    assert NIK in text and NIK_F in text, "slide table and notes extracted"
    _passes(p)


def test_extraction_office_formats_in_default_scope() -> None:
    """CAKRA-58: a format the extractor reads must also be in the shipped scope
    (agent dlp_config.json and the server's default policy), or the file is
    dropped with EXT_NOT_IN_SCOPE before extraction."""
    from server.core import dlp_policy
    cfg = json.loads((AGENT / "dlp_config.json").read_text("utf-8"))
    shipped = cfg["file_extensions_to_scan"]
    assert shipped == dlp_policy.DEFAULT_POLICY["file_types"], (shipped,)
    for ext in (".docx", ".xlsx", ".pptx", ".pdf", ".txt", ".csv"):
        assert ext in shipped, ext
        assert dd.scope_check(cfg, "C:\\Users\\a\\Documents\\f" + ext) is None, ext
    assert dd.scope_check(cfg, "C:\\a\\f.exe")[0] == dd.EXT_NOT_IN_SCOPE
    # the policy the panel pushes keeps .pptx when it maps to the agent key
    pol = agent_policy.check_policy(dlp_policy.validate({}))
    out = agent_policy.apply_to_config({}, {}, pol)
    assert ".pptx" in out["file_extensions_to_scan"], out


def test_extraction_pdf_text() -> None:
    _need("pdfplumber")
    p = TMP / "surat.pdf"
    p.write_bytes(_minimal_pdf("NIK: %s" % NIK))
    _passes(p)


def test_extraction_failure_is_a_reason_code_not_a_hit() -> None:
    p = TMP / "rusak.docx"
    p.write_bytes(b"PK\x03\x04 bukan zip yang utuh")
    doc = dlp_document.extract_document(str(p))
    assert doc.status != "ok", doc.status
    box = flow.Box()
    try:
        bad = box.docs / "rusak.docx"
        shutil.copy2(p, bad)
        box.scan(vectors=["local"])
        assert not box.sent, box.sent
        codes = _codes(box)
        assert codes & {dd.EXTRACT_FAILED, dd.EXTRACT_UNSUPPORTED}, codes
    finally:
        box.close()


# ── stage: validation ───────────────────────────────────────────────────────
def test_validation_nik_structure() -> None:
    assert dd.nik_check(NIK) is None and dd.nik_check(NIK_F) is None
    assert dd.nik_check("3201 0115 0590 0001") is None, "digits with spaces"
    for bad, why in (("1101011505900001", None), ("9901011505900001", "province 99"),
                     ("3201014105900001", None), ("3201017205900001", "day 72 (female 32)"),
                     ("3201011500900001", "month 00")):
        if why:
            assert dd.nik_check(bad) == dd.INVALID_FORMAT, (bad, why)
        else:
            assert dd.nik_check(bad) is None, bad


def test_validation_luhn() -> None:
    assert dd.luhn_ok(CARD) and dd.luhn_ok("4532 0151 1283 0366")
    for i in range(10):
        wrong = CARD[:-1] + str(i)
        assert dd.luhn_ok(wrong) == (wrong == CARD), wrong
    r = _det().inspect("Kartu kredit: %s" % (CARD[:-1] + "7"))
    assert not r["passed"] and r["primary"] == dd.INVALID_CHECKSUM, r


def test_validation_npwp() -> None:
    assert dd.npwp_check("012345678901000") is None
    assert dd.npwp_check("01.234.567.8-901.000") is None
    assert dd.npwp_check("000000000000000") is not None


# ── stage: context ──────────────────────────────────────────────────────────
NIK_LABELS = (
    # case
    "NIK", "nik", "Nik", "nIK",
    # punctuation and spacing between the letters
    "N.I.K.", "N I K", "N. I. K", "NIK.", "NIK:", "NIK :", "NIK=", "NIK -", "(NIK)",
    "NIK_KTP", "nik_ktp", "NIK-KTP",
    # No. KTP spellings
    "No. KTP", "No.KTP", "No KTP", "NO. KTP", "no.ktp:", "No . KTP :", "Nomor KTP",
    "nomor ktp", "NOMOR KTP", "No. E-KTP", "No e-KTP", "Nomor e-KTP", "KTP:",
    # long form
    "Nomor Induk Kependudukan", "NOMOR INDUK KEPENDUDUKAN", "nomor induk kependudukan:",
    "Nomor  Induk   Kependudukan",
)
SEPARATORS = (" ", "  ", "\t", "\u00a0", ": ", ":\n", " \u2003 ")


def test_context_nik_label_spellings() -> None:
    det = _det()
    for label in NIK_LABELS:
        for sep in (" ", ": "):
            r = det.inspect("Data warga %s%s%s" % (label, sep, NIK))
            assert r["passed"] and r["validators"] == ["nik"], (label, sep, r["reason_codes"])


def test_context_spaces_between_label_and_value() -> None:
    det = _det()
    for sep in SEPARATORS:
        for label in ("NIK", "No. KTP"):
            r = det.inspect("%s%s%s" % (label, sep, NIK))
            assert r["passed"], (label, repr(sep), r["reason_codes"])


def test_context_grouped_digits() -> None:
    det = _det()
    for value in ("3201 0115 0590 0001", "3201-0115-0590-0001"):
        for label in ("NIK", "No. KTP"):
            r = det.inspect("%s: %s" % (label, value))
            assert r["passed"] and r["validators"] == ["nik"], (label, value, r)


def _fullwidth(s: str) -> str:
    return "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else
                   ("　" if c == " " else c) for c in s)


def test_context_cakra59_spelling_variants() -> None:
    """CAKRA-59 (Gate 1 probes): fullwidth digits and labels, glued labels, NIK
    grouped 6-6-4, 4.4.4.4 with dots and 2-2-2-6-4."""
    det = _det()
    g = NIK  # 3201011505900001
    texts = [
        "NIK: " + _fullwidth(g), _fullwidth("NIK: " + g), _fullwidth("No. KTP " + g),
        "NIK " + _fullwidth("3201 0115 0590 0001"), "NIK: 3201" + _fullwidth(g[4:]),
        "noKTP " + g, "NoKTP:" + g, "nomorKTP: " + g, "NoEKTP " + g, "eKTP " + g,
        "noNIK " + g, "NoKK " + g,
        "NIK: 320101 150590 0001", "NIK: 320101-150590-0001", "NIK: 320101.150590.0001",
        "NIK: 3201.0115.0590.0001", "No. KTP 32.01.01.150590.0001",
        "NIK 32 01 01 150590 0001", "nama;nik\nAndi;320101.150590.0001",
        "NIK : " + _fullwidth("320101 150590 0001"),
    ]
    for t in texts:
        r = det.inspect(t)
        assert r["passed"] and r["validators"] == ["nik"], (t, r["reason_codes"])
        assert r["evidence"] == "nik:3201****0001", (t, r["evidence"])


def test_context_cakra59_lookalikes_stay_negative() -> None:
    """The new shapes count only as NIK, with a NIK label (or KTP fields), and
    never when glued to more digits."""
    det = _det()
    for t in ("320101 150590 0001", "nomor 320101.150590.0001",
              "No. Invoice: 320101.150590.0001", "Order ID 320101 150590 0001",
              "Ref 3201.0115.0590.0001", "No. Faktur 32.01.01.150590.0001",
              "Telp 081234 567890 1234", "No. Rek: 123456 789012 3456",
              "Kartu kredit: 4532.0151.1283.0366", "NPWP: 320101.150590.0001",
              "NIK: 320101 150590 0001 77", "NIK: 1.3201.0115.0590.0001",
              "NIK: 3201.0115.0590.0001.5", "versi 3.2.01.150590.0001",
              "NIK: 990101 150590 0001", "NIK: 320101 151390 0001",
              "teknoktp " + NIK, "monokkel " + NIK, "Order ID " + _fullwidth(NIK),
              "tanggal 15.05.1990 pukul 10.30.00, ruang 3201.0115"):
        r = det.inspect(t)
        assert not r["passed"], (t, r["reason_codes"])
    # the shape decides the kind: a grouped NIK labelled as an account is not one
    r = det.inspect("No. Rekening: 320101 150590 0001")
    assert not r["passed"] and r["reason_codes"] == [dd.INVALID_FORMAT], r


def test_context_needed_without_label() -> None:
    det = _det()
    for text in (NIK, "nomor %s" % NIK, "Kode %s" % NIK, "Order ID %s" % NIK,
                 "No. Invoice: %s" % NIK, "SKU %s" % NIK):
        r = det.inspect(text)
        assert not r["passed"] and r["primary"] == dd.NO_CONTEXT, (text, r)


def test_context_label_inside_a_word_does_not_count() -> None:
    det = _det()
    for text in ("teknik %s" % NIK, "Unik %s" % NIK, "Klinik: %s" % NIK, "NIKEL %s" % NIK):
        r = det.inspect(text)
        assert not r["passed"], (text, r["reason_codes"])


# ── stage: scoring ──────────────────────────────────────────────────────────
def test_scoring_default_thresholds() -> None:
    assert dd.DEFAULTS["confidence_min"] == 0.90 and dd.DEFAULTS["confidence_strong"] == 0.97
    det = _det()
    assert det.min == 0.90 and det.strong == 0.97


def test_scoring_pass_at_min_strong_at_strong() -> None:
    cases = {"NIK: %s" % NIK: dd.RULE_SCORE["nik"],
             "NPWP: 012345678901000": dd.RULE_SCORE["npwp"],
             "No. Rekening: 1234509876": dd.RULE_SCORE["rekening"],
             "Kartu kredit: %s" % CARD: dd.RULE_SCORE["kartu_kredit"]}
    for text, score in cases.items():
        r = _det().inspect(text)
        assert r["score"] == score, (text, r)
        # exactly at the threshold: passes (>=)
        r = _det(confidence_min=score, confidence_strong=max(score, 0.97)).inspect(text)
        assert r["passed"], (text, "at min", r)
        # just above the score: dropped with SCORE_LT_090, never PASS_*
        r = _det(confidence_min=round(score + 0.001, 4),
                 confidence_strong=max(round(score + 0.001, 4), 0.97)).inspect(text)
        assert not r["passed"] and r["reason_codes"] == [dd.SCORE_LT_090], (text, r)
        # strength follows confidence_strong (0.97 by default)
        r = _det().inspect(text)
        want = dd.PASS_STRONG if score >= 0.97 else dd.PASS_SCORE
        assert r["reason_codes"] == [want], (text, r)
        assert (r["strength"] == "strong") == (score >= 0.97), (text, r)


def test_scoring_every_passed_score_is_at_least_min() -> None:
    det = _det()
    texts = ["NIK: %s" % NIK, "NPWP: 012345678901000", "No. Rek: 1234509876",
             "password = Zx9!kLm2#Qw8", "AKIAZ2QW3E4R5T6Y7U8I",
             "Tempat/Tgl Lahir : BANDUNG\nJenis Kelamin : LAKI\nAlamat : JL A\n%s\n" % NIK]
    for t in texts:
        r = det.inspect(t)
        if r["passed"]:
            assert r["score"] >= 0.90, (t, r)
            assert r["checks"]["valid"] and r["checks"]["context"] and r["checks"]["not_sample"]


# ── stage: dedup ────────────────────────────────────────────────────────────
def test_dedup_key_parts() -> None:
    h = dd.content_sha256(b"isi")
    b = dd.window_bucket(10_000, 3600)
    base = dd.dedup_key(h, "removable", "E:\\", b)
    assert base == dd.dedup_key(h, "removable", "E:\\", b)
    assert base != dd.dedup_key(dd.content_sha256(b"lain"), "removable", "E:\\", b), "hash"
    for act in dd.ACTIVITIES:
        if act != "removable":
            assert base != dd.dedup_key(h, act, "E:\\", b), ("activity", act)
    assert base != dd.dedup_key(h, "removable", "F:\\", b), "destination"
    assert base != dd.dedup_key(h, "removable", "E:\\", b + 1), "window"
    assert dd.window_bucket(3599, 3600) == dd.window_bucket(0, 3600)
    assert dd.window_bucket(3600, 3600) != dd.window_bucket(3599, 3600)


def test_dedup_never_hides_outbound_after_local() -> None:
    """A file already reported in a watched folder still gives an event when it
    then leaves the PC (USB, cloud), in the same window."""
    flow._fake_windows()
    box = flow.Box()
    try:
        src = box.docs / "nasabah.csv"
        src.write_text("nama,nik\nAndi,%s\n" % NIK, "utf-8")
        box.scan(vectors=["local"])
        assert [e["activity"] for e in box.sent] == ["local"], box.sent
        box.scan(vectors=["local"])
        assert len(box.sent) == 1, "repeat local scan is a duplicate"
        shutil.copy2(src, box.usb / "nasabah.csv")
        box.scan(vectors=["local", "removable"])
        assert [e["activity"] for e in box.sent] == ["local", "removable"], box.sent
        shutil.copy2(src, box.cloud / "nasabah.csv")
        box.scan(vectors=["local", "removable", "cloud"])
        acts = [e["activity"] for e in box.sent]
        assert acts == ["local", "removable", "cloud"], acts
        assert len({e["event_id"] for e in box.sent}) == 3
        assert len({e["content_sha256"] for e in box.sent}) == 1
    finally:
        box.close()
        flow._real_os()


def test_dedup_second_usb_stick_is_a_new_event() -> None:
    h = dd.content_sha256(b"isi")
    d = dd.Deduper(str(TMP / "dedup-usb.json"), 3600)
    b = dd.window_bucket(1000, 3600)
    assert not d.check_and_mark(dd.dedup_key(h, "removable", "E:\\", b), now=1000)
    assert not d.check_and_mark(dd.dedup_key(h, "removable", "F:\\", b), now=1001)
    assert d.check_and_mark(dd.dedup_key(h, "removable", "E:\\", b), now=1002)


def test_dedup_server_keeps_outbound_with_same_content() -> None:
    from server.core import dlp, events, secure_audit, siem, soar, auth, dlp_playbooks
    _boot_server()
    h = dd.content_sha256(b"sama")
    base = {"channel": "endpoint", "user": "u", "host": "WS-ST-1", "policy": "P",
            "action": "report", "severity": "high", "data_class": "PII",
            "path": "C:\\d\\x.csv", "content_sha256": h, "score": 0.97,
            "strength": "strong", "reason_codes": ["PASS_STRONG"],
            "checks": {"data": "nik", "valid": True, "context": True, "not_sample": True},
            "pipeline_version": "2", "audit": False}
    evs = []
    for act, dest in (("local", "C:\\d"), ("removable", "E:\\"), ("cloud", "OneDrive")):
        evs.append(dict(base, activity=act, destination=dest,
                        event_id=dd.event_id("WS-ST-1", h, act, dest, 1)))
    out = dlp.ingest("endpoint", evs, actor="test", tenant="default")
    assert out["accepted"] == 3 and out["duplicates"] == 0, out
    again = dlp.ingest("endpoint", evs[1:2], actor="test", tenant="default")
    assert again["accepted"] == 0 and again["duplicates"] == 1, again
    del events, secure_audit, siem, soar, auth, dlp_playbooks


# ── stage: path exclusion ───────────────────────────────────────────────────
def test_exclusion_needs_reason_agent_policy() -> None:
    pol = {"channels": {c: True for c in agent_policy.CHANNELS}, "watch_paths": [],
           "allowed_paths": [], "cloud_paths": [], "network_paths": [],
           "file_types": [".txt"], "max_file_mb": 8, "scan_interval": 60,
           "prevent_destinations": [], "report_destinations": list(agent_policy.CHANNELS)}
    agent_policy.check_policy(dict(pol, path_exclusions=[{"path": "C:\\Build",
                                                          "reason": "hasil build"}]))
    for bad in ([{"path": "C:\\Build"}], [{"path": "C:\\Build", "reason": ""}],
                [{"path": "C:\\Build", "reason": "  "}], [{"path": "C:\\Build", "reason": "ab"}],
                ["C:\\Build"]):
        try:
            agent_policy.check_policy(dict(pol, path_exclusions=bad))
        except agent_policy.PolicyRejected:
            continue
        raise AssertionError("agent accepted an exclusion without a reason: %r" % bad)


def test_exclusion_needs_reason_server_policy() -> None:
    from server.core import dlp_policy
    ok = dlp_policy._exclusions([{"path": "C:\\Build", "reason": "hasil build"}])
    assert ok == [{"path": "C:\\Build", "reason": "hasil build"}], ok
    for bad in ([{"path": "C:\\Build"}], [{"path": "C:\\Build", "reason": ""}],
                [{"path": "C:\\Build", "reason": "ab"}], ["C:\\Build"],
                [{"path": "C:\\Build", "reason": "abc", "extra": 1}]):
        try:
            dlp_policy._exclusions(bad)
        except dlp_policy.PolicyError:
            continue
        raise AssertionError("server accepted an exclusion without a reason: %r" % bad)


def test_exclusion_reason_travels_with_the_decision() -> None:
    root = TMP / "excl"
    cfg = {"path_exclusions": [{"path": str(root / "Build"), "reason": "hasil build CI"}]}
    assert dd.scope_check(cfg, str(root / "Build" / "a.txt")) == (dd.PATH_EXCLUDED,
                                                                 "hasil build CI")
    assert dd.scope_check(cfg, str(root / "Builds" / "a.txt")) is None, "prefix is not a parent"
    assert dd.scope_check(cfg, str(root / "a.txt")) is None
    assert dd.scope_check({}, str(root / "Build" / "a.txt")) is None, "only from config"


def test_exclusion_comes_from_config_in_the_agent() -> None:
    box = flow.Box()
    try:
        (box.down / "a.csv").write_text("nama,nik\nAndi,%s\n" % NIK, "utf-8")
        box.scan(vectors=["local"])
        assert len(box.sent) == 1, "no exclusion configured: reported"
    finally:
        box.close()
    box = flow.Box({"path_exclusions": [{"path": "", "reason": "x"}]})
    try:
        box.agent.config["path_exclusions"] = [{"path": str(box.down), "reason": "unduhan"}]
        (box.down / "a.csv").write_text("nama,nik\nAndi,%s\n" % NIK, "utf-8")
        box.scan(vectors=["local"])
        assert not box.sent and dd.PATH_EXCLUDED in _codes(box), box.sent
    finally:
        box.close()


# ── stage: reason-code coverage ─────────────────────────────────────────────
# code -> the stage test that produces it (all in Gate 1)
COVERAGE = {
    dd.PASS_STRONG: "test_dlp_stages.test_scoring_pass_at_min_strong_at_strong",
    dd.PASS_SCORE: "test_dlp_stages.test_scoring_pass_at_min_strong_at_strong",
    dd.PATH_EXCLUDED: "test_dlp_stages.test_exclusion_comes_from_config_in_the_agent",
    dd.SOURCE_CODE_SKIP: "test_dlp_pipeline.test_scope_reason_codes",
    dd.EXT_NOT_IN_SCOPE: "test_dlp_pipeline.test_scope_reason_codes",
    dd.FILE_TOO_LARGE: "test_dlp_stages.test_reason_codes_produced",
    dd.FILE_TIMEOUT: "test_dlp_pipeline.test_scan_error_fails_open",
    dd.EXTRACT_FAILED: "test_dlp_stages.test_extraction_failure_is_a_reason_code_not_a_hit",
    dd.EXTRACT_UNSUPPORTED: "test_dlp_stages.test_reason_codes_produced",
    dd.NO_MATCH: "test_dlp_stages.test_reason_codes_produced",
    dd.INVALID_CHECKSUM: "test_dlp_stages.test_validation_luhn",
    dd.INVALID_FORMAT: "test_dlp_stages.test_reason_codes_produced",
    dd.NO_CONTEXT: "test_dlp_stages.test_context_needed_without_label",
    dd.SAMPLE_DATA: "test_dlp_stages.test_reason_codes_produced",
    dd.WEAK_ONLY: "test_dlp_stages.test_reason_codes_produced",
    dd.SCORE_LT_090: "test_dlp_stages.test_scoring_pass_at_min_strong_at_strong",
    dd.DUP_HASH: "test_dlp_stages.test_reason_codes_produced",
    dd.SCAN_ERROR_FAIL_OPEN: "test_dlp_pipeline.test_scan_error_fails_open",
    dd.SCAN_ERROR_FAIL_CLOSED: "test_dlp_pipeline.test_scan_error_fails_open",
    dd.MATCH_CAP_REACHED: "test_dlp_pipeline.test_candidate_cap_reports_reason",
    dd.INSPECT_DEADLINE: "test_dlp_stages.test_reason_codes_produced",
    dd.SCAN_ABANDONED: "test_dlp_pipeline.test_abandoned_workers_do_not_disable_scanning",
}


def all_codes() -> set:
    return set(dd.PASS_CODES) | set(dd.DROP_CODES) | set(dd.EXTRA_CODES) | {
        dd.SCAN_ERROR_FAIL_CLOSED}


def _codes(box) -> set:
    p = Path(box.agent.state_dir) / "decisions.jsonl"
    if not p.exists():
        return set()
    return {c for line in p.read_text("utf-8").splitlines() for c in json.loads(line)["codes"]}


def test_reason_code_map_is_complete() -> None:
    codes = all_codes()
    assert set(COVERAGE) == codes, ("codes without a stage test", codes - set(COVERAGE),
                                    "stale entries", set(COVERAGE) - codes)
    here = sys.modules[__name__]
    from server.core.tests import test_dlp_pipeline
    mods = {"test_dlp_stages": here, "test_dlp_pipeline": test_dlp_pipeline}
    for code, ref in COVERAGE.items():
        mod, fn = ref.split(".")
        assert callable(getattr(mods[mod], fn, None)), (code, ref)
    for code in codes:
        assert re.fullmatch(r"[A-Z0-9_]{1,32}", code), code


def test_reason_codes_produced() -> None:
    det = _det()
    assert det.inspect("Notulen rapat mingguan")["primary"] == dd.NO_MATCH
    assert det.inspect("NIK: 0001011505900001")["primary"] == dd.INVALID_FORMAT
    assert det.inspect("CONTOH:\nNIK: %s" % NIK)["primary"] == dd.SAMPLE_DATA
    assert det.inspect("email budi@contoh.co.id")["primary"] == dd.WEAK_ONLY
    r = _det(inspect_deadline_seconds=1e-9).inspect("\n".join([NIK] * 5000))
    assert dd.INSPECT_DEADLINE in r["reason_codes"], r["reason_codes"]
    big = TMP / "besar.txt"
    big.write_bytes(b"x" * 4096)
    assert dlp_document.extract_document(str(big), max_bytes=1024).status == "too_large"
    box = flow.Box({"max_file_mb": 0.001, "file_extensions_to_scan": [".txt", ".doc"]})
    try:
        (box.docs / "besar.txt").write_bytes(b"NIK: %s\n" % NIK.encode() * 200)
        (box.docs / "lama.doc").write_bytes(b"\xd0\xcf\x11\xe0" + b"\0" * 100)
        box.scan(vectors=["local"])
        codes = _codes(box)
        assert dd.FILE_TOO_LARGE in codes and dd.EXTRACT_UNSUPPORTED in codes, codes
    finally:
        box.close()
    box = flow.Box()
    try:
        (box.docs / "a.csv").write_text("nama,nik\nAndi,%s\n" % NIK, "utf-8")
        box.scan(vectors=["local"])
        box.agent._inspected.clear()
        box.agent._recorded.clear()
        box.scan(vectors=["local"])
        assert dd.DUP_HASH in _codes(box), _codes(box)
    finally:
        box.close()


def _boot_server() -> None:
    from server.core import auth, dlp, dlp_playbooks, events, secure_audit, siem, soar
    if getattr(_boot_server, "done", False):
        return
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    siem.init_db()
    soar.init_db()
    dlp.init_db()
    dlp_playbooks.init_db()
    _boot_server.done = True


def test_every_reason_code_reaches_the_summary() -> None:
    from server.core import dlp
    _boot_server()
    now = time.time()
    codes = sorted(all_codes() - set(dd.PASS_CODES))
    st = {"window_start": now - 600, "window_end": now - 300,
          "counts": {c: 1 for c in codes}, "samples": []}
    out = dlp.ingest("endpoint", [], actor="test", tenant="default", host="WS-COV",
                     decision_stats=st)
    assert out["decision_stats"]["stored"], out
    for code in dd.PASS_CODES:
        ev = {"channel": "endpoint", "user": "u", "host": "WS-COV", "policy": "P",
              "action": "report", "severity": "high", "data_class": "PII",
              "destination": "E:\\", "path": "C:\\cov-%s.csv" % code,
              "event_id": dd.content_sha256("cov-" + code),
              "content_sha256": dd.content_sha256("c-" + code), "activity": "removable",
              "score": 0.97 if code == dd.PASS_STRONG else 0.95,
              "strength": "strong" if code == dd.PASS_STRONG else "normal",
              "reason_codes": [code],
              "checks": {"data": "nik", "valid": True, "context": True, "not_sample": True},
              "pipeline_version": "2", "audit": False}
        assert dlp.ingest("endpoint", [ev], actor="test", tenant="default")["accepted"] == 1
    shown = {r["code"] for r in dlp.reason_summary("default", "24h")["reasons"]}
    assert all_codes() <= shown, all_codes() - shown


def main() -> int:
    failed = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        out = io.StringIO()
        old = sys.stdout
        try:
            sys.stdout = out
            fn()
            sys.stdout = old
            print("PASS", name)
        except Skip as exc:
            sys.stdout = old
            print("SKIP", name, "->", exc)
        except AssertionError as exc:
            sys.stdout = old
            failed += 1
            print("FAIL", name, "line", traceback.extract_tb(exc.__traceback__)[-1].lineno,
                  "->", exc)
        except Exception as exc:  # noqa: BLE001
            sys.stdout = old
            failed += 1
            print("ERROR", name, "->", type(exc).__name__, exc)
            traceback.print_exc()
    print("%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
