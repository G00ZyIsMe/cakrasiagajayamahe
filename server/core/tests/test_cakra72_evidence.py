"""CAKRA-72: incident evidence files (images, video, PDF, Office), encrypted at rest.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra72_evidence.py
"""
from __future__ import annotations

import json
import os
import sys
try:  # CAKRA-57: temp dirs removed on exit
    from _pagesrc import page_source  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import page_source  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import hashlib
import time
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra72-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ.setdefault("GARUDA_DEMO_MODE", "1")
os.environ.pop("CAKRA_LEGACY_MODULES", None)

ROOT = Path(__file__).resolve().parents[3]

from server.core import (auth, casemgmt, events, secure_audit, siem, tenancy)  # noqa: E402

PW = "Rahasia#2026x"
_CLIENT = []
_HEADS: dict = {}

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"RAHASIA-PNG-ISI" * 40
PDF = b"%PDF-1.7\n" + b"RAHASIA-PDF-ISI " * 200 + b"\n%%EOF\n"
MP4 = b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 64
EXE = b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 200 + b"This program cannot be run in DOS mode"
DOCX = b"PK\x03\x04" + b"\x14\x00" * 40
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 100


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    siem.init_db()
    casemgmt.init_db()
    for t in ("acme", "beta"):
        tenancy.create_tenant(t)


def _client():
    if not _CLIENT:
        from starlette.testclient import TestClient
        from server import app as appmod
        _CLIENT.append(TestClient(appmod.app))
    return _CLIENT[0]


def _head(role: str, tenant: str = "") -> dict:
    key = (role, tenant)
    if key not in _HEADS:
        name = "c72-%s-%s" % (role, tenant or "default")
        if not auth.get_user_by_username(name):
            auth.create_user(name, PW, role, actor="admin", tenant=tenant)
        _HEADS[key] = {"Authorization": "Bearer "
                       + auth.create_session(auth.get_user_by_username(name))["token"]}
    return _HEADS[key]


def _incident(tenant: str = "default") -> int:
    return siem.create_incident("bukti-" + tenant, "high", [], "", "tes", tenant=tenant)["id"]


def _up(inc: int, name: str, data, head: dict, note: str = ""):
    return _client().post("/api/siem/evidence/upload/%d" % inc, content=data,
                          params={"name": name, "note": note}, headers=head)


def _audit(action: str) -> list[dict]:
    return [a for a in secure_audit.list_log(2000) if a["action"] == action]


def _files() -> list[Path]:
    root = Path(os.environ["DATA_DIR"]) / "evidence"
    return sorted(p for p in root.rglob("*") if p.is_file()) if root.is_dir() else []


# ── upload, encryption, download ────────────────────────────────────────────
def test_upload_is_encrypted_and_downloads_with_safe_headers() -> None:
    inc = _incident()
    head = _head("admin")
    r = _up(inc, "foto layar.png", PNG, head, note="tangkapan layar")
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["sha256"] == hashlib.sha256(PNG).hexdigest() and j["size"] == len(PNG)
    assert j["mime"] == "image/png" and j["group"] == "image"
    # on disk: our magic, then sealed chunks; never the plaintext
    with events.db() as c:
        row = dict(c.execute("SELECT * FROM case_evidence WHERE id=?", (j["id"],)).fetchone())
    assert row["content_b64"] is None and row["kind"] == "file" and row["tenant_id"] == "default"
    path = casemgmt.file_path(row)
    assert path.parent == Path(os.environ["DATA_DIR"]) / "evidence" / "default" / str(inc)
    blob = path.read_bytes()
    assert blob.startswith(casemgmt.EVIDENCE_MAGIC_V2)
    assert b"RAHASIA-PNG-ISI" not in blob and b"IHDR" not in blob
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    # listed with uploader, type and size
    lst = _client().get("/api/siem/incidents/%d/evidence" % inc, headers=head).json()["evidence"]
    item = [e for e in lst if e["id"] == j["id"]][0]
    assert item["actor"] == "c72-admin-default" and item["group"] == "image"
    assert item["note"] == "tangkapan layar" and item["size"] == len(PNG)
    # download: right bytes and headers
    d = _client().get("/api/siem/evidence/%d/download" % j["id"], headers=head)
    assert d.status_code == 200 and d.content == PNG
    assert d.headers["content-type"] == "image/png", d.headers
    assert d.headers["content-disposition"].startswith("attachment;"), d.headers
    assert "filename*=UTF-8''foto%20layar.png" in d.headers["content-disposition"]
    assert d.headers["x-content-type-options"] == "nosniff"
    assert d.headers["cache-control"] == "no-store"
    assert "sandbox" in d.headers["content-security-policy"]
    p = _client().get("/api/siem/evidence/%d/download?purpose=preview" % j["id"], headers=head)
    assert p.status_code == 200 and p.content == PNG
    assert _client().get("/api/siem/evidence/%d/download?purpose=x" % j["id"],
                         headers=head).status_code == 422


def test_every_type_and_multi_chunk_roundtrip() -> None:
    inc = _incident()
    head = _head("investigator")
    for name, data, mime in (("a.pdf", PDF, "application/pdf"), ("b.mp4", MP4, "video/mp4"),
                             ("c.docx", DOCX, casemgmt._TYPES["docx"][0]),
                             ("d.xls", OLE, "application/vnd.ms-excel"),
                             ("e.webm", b"\x1a\x45\xdf\xa3" + b"\x01" * 50, "video/webm"),
                             ("f.mov", b"\x00\x00\x00\x08wide" + b"\x00" * 20, "video/quicktime"),
                             ("g.webp", b"RIFF\x10\x00\x00\x00WEBPVP8 " + b"\x00" * 20, "image/webp"),
                             ("h.gif", b"GIF89a" + b"\x00" * 20, "image/gif"),
                             ("i.JPG", b"\xff\xd8\xff\xe0" + b"\x00" * 20, "image/jpeg")):
        r = _up(inc, name, data, head)
        assert r.status_code == 200, (name, r.text)
        assert r.json()["mime"] == mime, (name, r.json())
    # several chunks of 1 MB, read back exactly
    big = os.urandom(3 * casemgmt.CHUNK + 12345)
    big = b"%PDF-" + big[5:]
    r = _up(inc, "besar.pdf", big, head)
    assert r.status_code == 200, r.text
    d = _client().get("/api/siem/evidence/%d/download" % r.json()["id"], headers=head)
    assert d.content == big and d.headers["content-length"] == str(len(big))


# ── size limit ──────────────────────────────────────────────────────────────
def test_size_limit_50mb() -> None:
    inc = _incident()
    head = _head("admin")
    before = _files()
    # exactly 50 MB is fine
    ok = b"%PDF-" + b"\x00" * (casemgmt.MAX_FILE - 5)
    r = _up(inc, "pas.pdf", ok, head)
    assert r.status_code == 200, r.text[:200]
    assert r.json()["size"] == casemgmt.MAX_FILE
    del ok
    before = _files()
    # one byte more: refused by Content-Length before anything is read
    r = _up(inc, "lebih.pdf", b"%PDF-" + b"\x00" * (casemgmt.MAX_FILE - 4), head)
    assert r.status_code == 413, (r.status_code, r.text[:200])

    # chunked (no Content-Length): refused while streaming, nothing left behind
    def gen():  # 50.5 MB: over our limit, under the body_limit backstop
        yield b"%PDF-"
        for _ in range(50):
            yield b"\x00" * (1024 * 1024)
        yield b"\x00" * (512 * 1024)

    r = _client().post("/api/siem/evidence/upload/%d" % inc, content=gen(),
                       params={"name": "aliran.pdf"}, headers=head)
    assert r.status_code == 413, (r.status_code, r.text[:200])
    assert _files() == before, "partial upload left a file"
    # FileUpload itself stops at the limit too (no buffering beyond it)
    up = casemgmt.FileUpload(inc, "x.pdf", "t")
    up.feed(b"%PDF-" + b"\x00" * (casemgmt.MAX_FILE - 5))
    try:
        up.feed(b"\x00")
        raise AssertionError("no limit")
    except casemgmt.EvidenceError as e:
        assert e.status == 413
    finally:
        up.abort()
    assert _files() == before
    # empty file
    assert _up(inc, "kosong.pdf", b"", head).status_code == 400


# ── type spoofing ───────────────────────────────────────────────────────────
def test_type_spoofing_is_refused() -> None:
    inc = _incident()
    head = _head("admin")
    before = _files()
    for name, data in (("laporan.pdf", EXE), ("foto.png", EXE), ("foto.jpg", PNG),
                       ("dok.docx", EXE), ("video.mp4", PDF), ("x.pdf", b"%PD"),
                       ("program.exe", EXE), ("skrip.js", b"alert(1)"), ("noext", PDF),
                       ("laporan.pdf.exe", PDF), ("hal.html", b"<html>"), ("a.svg", b"<svg/>")):
        r = _up(inc, name, data, head)
        assert r.status_code == 415, (name, r.status_code, r.text)
    assert _files() == before


def test_filename_is_sanitised() -> None:
    assert casemgmt.safe_name("../../etc/passwd.png") == "passwd.png"
    assert casemgmt.safe_name("C:\\Users\\x\\a<b>\"c\".pdf") == "a_b_c_.pdf"
    assert casemgmt.safe_name("  ..rahasia.pdf  ") == "rahasia.pdf"
    assert casemgmt.safe_name("a\r\nb.pdf") == "a_b.pdf"
    long = casemgmt.safe_name("x" * 400 + ".docx")
    assert len(long) <= 120 and long.endswith(".docx")
    inc = _incident()
    r = _up(inc, "../../../etc/foto;rm.png", PNG, _head("admin"))
    assert r.status_code == 200 and r.json()["name"] == "foto_rm.png", r.text


# ── tenants ─────────────────────────────────────────────────────────────────
def test_tenant_isolation() -> None:
    a, b = _incident("acme"), _incident("beta")
    ha, hb = _head("admin", "acme"), _head("admin", "beta")
    ea = _up(a, "acme.png", PNG, ha).json()["id"]
    eb = _up(b, "beta.png", PNG, hb).json()["id"]
    root = Path(os.environ["DATA_DIR"]) / "evidence"
    assert list((root / "acme" / str(a)).glob("*.enc")) and list((root / "beta" / str(b)).glob("*.enc"))
    c = _client()
    # another tenant's incident or evidence looks missing
    assert _up(b, "x.png", PNG, ha).status_code == 404
    assert c.get("/api/siem/incidents/%d/evidence" % b, headers=ha).status_code == 404
    assert c.get("/api/siem/evidence/%d/download" % eb, headers=ha).status_code == 404
    assert c.delete("/api/siem/evidence/%d" % eb, headers=ha).status_code == 404
    assert c.get("/api/siem/evidence/%d/download" % ea, headers=ha).status_code == 200
    assert c.get("/api/siem/incidents/%d/evidence" % a, headers=hb).status_code == 404
    # the superadmin may look anywhere
    sa = _head("superadmin")
    assert c.get("/api/siem/evidence/%d/download" % eb, headers=sa).status_code == 200
    # a sealed file moved into another row does not open (AAD names the ref)
    with events.db() as cc:
        ra = dict(cc.execute("SELECT * FROM case_evidence WHERE id=?", (ea,)).fetchone())
        rb = dict(cc.execute("SELECT * FROM case_evidence WHERE id=?", (eb,)).fetchone())
    pa, pb = casemgmt.file_path(ra), casemgmt.file_path(rb)
    saved = pb.read_bytes()
    pb.write_bytes(pa.read_bytes())
    try:
        assert c.get("/api/siem/evidence/%d/download" % eb, headers=hb).status_code == 500
    finally:
        pb.write_bytes(saved)
    assert c.get("/api/siem/evidence/%d/download" % eb, headers=hb).content == PNG


def test_tampered_or_truncated_file_fails() -> None:
    inc = _incident()
    head = _head("admin")
    data = b"%PDF-" + os.urandom(2 * casemgmt.CHUNK + 10)
    eid = _up(inc, "t.pdf", data, head).json()["id"]
    row = casemgmt.get_evidence(eid)
    p = casemgmt.file_path(row)
    blob = p.read_bytes()
    # flip a byte in the first chunk: refused before any header goes out
    bad = bytearray(blob)
    bad[len(casemgmt.EVIDENCE_MAGIC) + 40] ^= 1
    p.write_bytes(bytes(bad))
    assert _client().get("/api/siem/evidence/%d/download" % eid, headers=head).status_code == 500
    # drop the last record: the new last chunk was not sealed as last
    import struct
    off, recs = len(casemgmt.EVIDENCE_MAGIC), []
    while off < len(blob):
        (n,) = struct.unpack(">I", blob[off:off + 4])
        recs.append(blob[off:off + 4 + n])
        off += 4 + n
    assert len(recs) == 3, len(recs)
    p.write_bytes(casemgmt.EVIDENCE_MAGIC_V2 + b"".join(recs[:2]))
    try:
        list(casemgmt.iter_file(row))
        raise AssertionError("truncated file opened")
    except casemgmt.EvidenceError:
        pass
    p.write_bytes(blob)
    assert b"".join(casemgmt.iter_file(row)) == data


def test_n20_evidence_bound_to_tenant_and_incident() -> None:
    """CAKRA-84 (N20): a row and its file moved to another incident (or tenant) by
    someone with write access to the database and the disk no longer opens."""
    import shutil
    import struct
    head = _head("admin")
    a, b = _incident(), _incident()
    data = b"%PDF-" + os.urandom(casemgmt.CHUNK + 10)
    eid = _up(a, "pindah.pdf", data, head).json()["id"]
    row = casemgmt.get_evidence(eid)
    src = casemgmt.file_path(row)
    moved = dict(row, incident_id=b)
    dst = casemgmt.file_path(moved)
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(src, dst)
    try:
        list(casemgmt.iter_file(moved))
        raise AssertionError("evidence moved to another incident still opened")
    except casemgmt.EvidenceError:
        pass
    other = dict(row, tenant_id="acme")
    dst2 = casemgmt.file_path(other)
    dst2.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(src, dst2)
    try:
        list(casemgmt.iter_file(other))
        raise AssertionError("evidence moved to another tenant still opened")
    except casemgmt.EvidenceError:
        pass
    assert b"".join(casemgmt.iter_file(row)) == data
    # an old CAKRAEV1 file is re-sealed once and still opens, bound from then on
    plain = list(casemgmt.iter_file(row))
    out = casemgmt.EVIDENCE_MAGIC
    for i, ch in enumerate(plain):
        blob = casemgmt.secure_store.seal(ch, casemgmt._aad(row["storage"], i, i == len(plain) - 1))
        out += struct.pack(">I", len(blob)) + blob
    src.write_bytes(out)
    assert b"".join(casemgmt.iter_file(row)) == data          # v1 still reads
    assert casemgmt.migrate_aad() >= 1
    assert src.read_bytes().startswith(casemgmt.EVIDENCE_MAGIC_V2)
    assert b"".join(casemgmt.iter_file(row)) == data
    assert casemgmt.migrate_aad() == 0


# ── roles ───────────────────────────────────────────────────────────────────
def test_roles() -> None:
    inc = _incident()
    c = _client()
    eid = _up(inc, "r.png", PNG, _head("admin")).json()["id"]
    # upload: CASE roles; the auditor and plain users may not
    for role in ("operator", "supervisor", "investigator"):
        assert _up(inc, "r.png", PNG, _head(role)).status_code == 200, role
    for role in ("auditor", "user"):
        assert _up(inc, "r.png", PNG, _head(role)).status_code == 403, role
    # view: READ roles
    assert c.get("/api/siem/evidence/%d/download" % eid, headers=_head("auditor")).status_code == 200
    assert c.get("/api/siem/incidents/%d/evidence" % inc, headers=_head("auditor")).status_code == 200
    assert c.get("/api/siem/evidence/%d/download" % eid, headers=_head("user")).status_code == 403
    # delete: OPS roles only (admin, operator)
    for role in ("investigator", "supervisor", "auditor", "user"):
        assert c.delete("/api/siem/evidence/%d" % eid, headers=_head(role)).status_code == 403, role
    assert c.delete("/api/siem/evidence/%d" % eid, headers=_head("operator")).status_code == 200
    # no token at all
    assert c.post("/api/siem/evidence/upload/%d" % inc, content=PNG,
                  params={"name": "r.png"}).status_code == 401


# ── delete and audit ────────────────────────────────────────────────────────
def test_delete_keeps_a_row_and_everything_is_audited() -> None:
    inc = _incident()
    head = _head("admin")
    c = _client()
    j = _up(inc, "hapus.pdf", PDF, head).json()
    sha = j["sha256"]
    path = casemgmt.file_path(casemgmt.get_evidence(j["id"]))
    assert path.exists()
    c.get("/api/siem/evidence/%d/download" % j["id"], headers=head)
    c.get("/api/siem/evidence/%d/download?purpose=preview" % j["id"], headers=head)
    assert c.delete("/api/siem/evidence/%d" % j["id"], headers=head).status_code == 200
    assert not path.exists()
    with events.db() as cc:
        row = dict(cc.execute("SELECT * FROM case_evidence WHERE id=?", (j["id"],)).fetchone())
    assert row["deleted_at"] and row["deleted_by"] == "c72-admin-default" and row["sha256"] == sha
    lst = c.get("/api/siem/incidents/%d/evidence" % inc, headers=head).json()["evidence"]
    assert j["id"] not in [e["id"] for e in lst]
    assert c.get("/api/siem/evidence/%d/download" % j["id"], headers=head).status_code == 404
    assert c.delete("/api/siem/evidence/%d" % j["id"], headers=head).status_code == 404
    tl = casemgmt.timeline(inc)
    assert any(t["kind"] == "evidence" and "(dihapus)" in t["label"] for t in tl)
    for action in ("CASE_EVIDENCE_UPLOAD", "CASE_EVIDENCE_DOWNLOAD", "CASE_EVIDENCE_VIEW",
                   "CASE_EVIDENCE_DELETE"):
        rows = [a for a in _audit(action) if sha in json.dumps(a)]
        assert rows, action
        assert rows[0]["actor"] == "c72-admin-default", rows[0]
    # still a valid chain
    assert secure_audit.verify_chain(full=True).get("ok", True) is not False


def test_retention_follows_the_incident() -> None:
    inc = _incident()
    head = _head("admin")
    e1 = _up(inc, "a.png", PNG, head).json()["id"]
    _up(inc, "b.pdf", PDF, head)
    assert casemgmt.purge_incident(inc, "retensi") == 2
    assert not list((Path(os.environ["DATA_DIR"]) / "evidence" / "default" / str(inc)).glob("*.enc"))
    assert casemgmt.get_evidence(e1)["deleted_by"] == "retensi"
    assert _audit("CASE_EVIDENCE_PURGE")
    # a folder whose incident is gone is swept
    inc2 = _incident()
    _up(inc2, "c.png", PNG, head)
    d = Path(os.environ["DATA_DIR"]) / "evidence" / "default" / str(inc2)
    assert d.is_dir()
    with events.db(write=True) as cc:
        cc.execute("DELETE FROM siem_incidents WHERE id=?", (inc2,))
    assert casemgmt.sweep_orphans() >= 1 and not d.exists()


def test_old_text_evidence_and_legacy_gate() -> None:
    inc = _incident()
    head = _head("admin")
    c = _client()
    tid = casemgmt.add_evidence(inc, "catatan.txt", content="isi teks")["id"]
    lst = c.get("/api/siem/incidents/%d/evidence" % inc, headers=head).json()["evidence"]
    assert [e for e in lst if e["id"] == tid][0]["kind"] == "text"
    d = c.get("/api/siem/evidence/%d/download" % tid, headers=head)
    assert d.status_code == 200 and d.content == b"isi teks"
    assert d.headers["content-type"] == "application/octet-stream"
    # the old base64 JSON route stays behind the legacy gate
    assert c.post("/api/siem/incidents/%d/evidence" % inc, json={"name": "x", "content": "y"},
                  headers=head).status_code == 404
    from server.core import legacy
    for m, p in (("GET", "/api/siem/incidents/1/evidence"), ("POST", "/api/siem/evidence/upload/1"),
                 ("GET", "/api/siem/evidence/1/download"), ("DELETE", "/api/siem/evidence/1")):
        assert not legacy.is_legacy(m, p), (m, p)


# ── panel ───────────────────────────────────────────────────────────────────
def test_panel_ui() -> None:
    js = (ROOT / "server/web/ui/assets/js/pages/dlp.js").read_text()
    html = page_source("dlp")
    assert "/api/siem/evidence/upload/" in js and "XMLHttpRequest" in js
    assert "Cakra.confirm" in js[js.index("async function delEvidence"):][:600]
    assert "CakraState" in js[js.index("async function loadEvidence"):][:1500]
    assert "URL.createObjectURL" in js and "purpose=preview" in js
    assert "confirm(" not in js.replace("Cakra.confirm(", "")
    assert "dlp.js?v=5" in html, "bump the dlp.js cache-buster"
    assert "<script>" not in html.replace('<script src', '')
    guide = (ROOT / "server/web/templates/ui/panduan.html").read_text()
    assert "Bukti insiden" in guide and "50 MB" in guide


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
