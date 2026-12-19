"""Case management: observables terstruktur, timeline, dan evidence locker.

Two kinds of evidence:
  text  the old JSON route: base64 in SQLite (max 2 MB), SHA-256 on the way in.
  file  CAKRA-72: images, video, PDF and Office files up to 50 MB, streamed in,
        checked by extension AND magic bytes, encrypted at rest with the same
        secure_store key as Remote Assist recordings. On disk:
        DATA_DIR/evidence/<tenant>/<incident>/<ref>.enc = EVIDENCE_MAGIC, then
        records of [u32 length][sealed chunk]; each chunk's AAD names the ref,
        its index and whether it is the last one, so chunks cannot be swapped,
        reordered or cut off without the read failing. CAKRA-84 (N20): files with
        EVIDENCE_MAGIC_V2 also bind every chunk to the tenant and the incident, so a
        row (and its file) moved to another incident or tenant no longer decrypts.
        Old CAKRAEV1 files are re-sealed once at start-up (migrate_aad).
A deleted file loses its bytes but keeps its row (who, when, sha256) for the audit.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import shutil
import struct
import time
import uuid
from pathlib import Path

from . import events, secure_audit, secure_store, tenancy

_OBS_TYPES = {"ip", "domain", "hash", "url", "user", "file", "email", "process", "other"}
_MAX_EVIDENCE = 2 * 1024 * 1024


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS case_observables(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, incident_id INTEGER,
              otype TEXT, value TEXT, note TEXT, actor TEXT);
            CREATE INDEX IF NOT EXISTS idx_case_obs ON case_observables(incident_id, id);
            CREATE TABLE IF NOT EXISTS case_evidence(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, incident_id INTEGER,
              name TEXT, sha256 TEXT, size INTEGER, content_b64 TEXT,
              note TEXT, actor TEXT);
            CREATE INDEX IF NOT EXISTS idx_case_ev ON case_evidence(incident_id, id);
            """
        )
        cols = {r[1] for r in c.execute("PRAGMA table_info(case_evidence)")}
        for col, decl in (("kind", "TEXT NOT NULL DEFAULT 'text'"), ("mime", "TEXT"),
                          ("storage", "TEXT"), ("tenant_id", "TEXT"),
                          ("deleted_at", "REAL"), ("deleted_by", "TEXT")):
            if col not in cols:
                c.execute("ALTER TABLE case_evidence ADD COLUMN %s %s" % (col, decl))
    try:
        sweep_orphans()
    except Exception:  # incidents table not there yet, or the folder unreadable
        pass
    try:
        migrate_aad()   # CAKRA-84 (N20)
    except Exception:  # noqa: BLE001 - old files still read with the v1 binding
        pass


def _incident_exists(incident_id: int) -> bool:
    with events.db() as c:
        return bool(c.execute("SELECT 1 FROM siem_incidents WHERE id=?",
                              (int(incident_id),)).fetchone())


def add_observable(incident_id: int, otype: str, value: str, note: str = "",
                   actor: str = "operator") -> dict:
    if not _incident_exists(incident_id):
        raise ValueError("insiden tidak ditemukan")
    otype = str(otype or "").strip().lower()
    if otype not in _OBS_TYPES:
        raise ValueError("tipe observable tidak valid")
    value = str(value or "").strip()
    if not value or len(value) > 512:
        raise ValueError("nilai observable kosong/terlalu panjang")
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO case_observables(ts,incident_id,otype,value,note,actor) "
            "VALUES(?,?,?,?,?,?)",
            (time.time(), int(incident_id), otype, value, str(note or "")[:300], actor))
        oid = int(cur.lastrowid)
    events.audit(actor, "CASE_OBSERVABLE", "#%d %s=%s" % (int(incident_id), otype, value[:80]))
    return {"ok": True, "id": oid}


def list_observables(incident_id: int) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM case_observables WHERE incident_id=? ORDER BY id ASC",
            (int(incident_id),)).fetchall()]


def delete_observable(obs_id: int, actor: str = "operator") -> dict:
    with events.db() as c:
        c.execute("DELETE FROM case_observables WHERE id=?", (int(obs_id),))
    events.audit(actor, "CASE_OBSERVABLE_DEL", "#%d" % int(obs_id))
    return {"ok": True}


def _decode_payload(content_b64: str = "", content: str = "") -> bytes:
    if content_b64:
        try:
            raw = base64.b64decode(str(content_b64), validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("content_b64 bukan base64 valid")
    else:
        raw = str(content or "").encode("utf-8", "replace")
    if len(raw) > _MAX_EVIDENCE:
        raise ValueError("evidence melebihi 2 MB")
    return raw


def add_evidence(incident_id: int, name: str, content_b64: str = "",
                 content: str = "", note: str = "",
                 actor: str = "operator") -> dict:
    if not _incident_exists(incident_id):
        raise ValueError("insiden tidak ditemukan")
    raw = _decode_payload(content_b64, content)
    if not raw:
        raise ValueError("evidence kosong")
    digest = hashlib.sha256(raw).hexdigest()
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO case_evidence(ts,incident_id,name,sha256,size,content_b64,note,actor) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (time.time(), int(incident_id), str(name or "evidence")[:160], digest,
             len(raw), base64.b64encode(raw).decode("ascii"), str(note or "")[:300], actor))
        eid = int(cur.lastrowid)
    events.audit(actor, "CASE_EVIDENCE", "#%d %s sha256=%s size=%d" % (
        int(incident_id), str(name)[:80], digest[:16], len(raw)))
    return {"ok": True, "id": eid, "sha256": digest, "size": len(raw)}


def list_evidence(incident_id: int) -> list[dict]:
    """Evidence still held; deleted rows stay in the table but are not listed."""
    with events.db() as c:
        rows = c.execute(
            "SELECT id,ts,incident_id,name,sha256,size,note,actor,kind,mime FROM case_evidence "
            "WHERE incident_id=? AND deleted_at IS NULL ORDER BY id ASC",
            (int(incident_id),)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["kind"] = d.get("kind") or "text"
        d["group"] = _TYPES.get(_ext(d["name"]), ("", ""))[1] if d["kind"] == "file" else "text"
        out.append(d)
    return out


def get_evidence(evidence_id: int) -> dict | None:
    """Row of an evidence item; `bytes` only for the old text kind (files stream)."""
    with events.db() as c:
        r = c.execute("SELECT * FROM case_evidence WHERE id=?", (int(evidence_id),)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["kind"] = d.get("kind") or "text"
        d["bytes"] = base64.b64decode(d.pop("content_b64") or "")
        return d


def timeline(incident_id: int) -> list[dict]:
    """Gabungan catatan, observable, evidence, dan detection terkait."""
    items: list[dict] = []
    with events.db() as c:
        inc = c.execute("SELECT * FROM siem_incidents WHERE id=?", (int(incident_id),)).fetchone()
        if not inc:
            raise ValueError("insiden tidak ditemukan")
        items.append({"ts": float(inc["ts"] or 0), "kind": "incident",
                      "label": "Insiden dibuka", "detail": inc["title"],
                      "actor": inc["assignee"] or "system"})
        for r in c.execute("SELECT * FROM siem_incident_notes WHERE incident_id=?",
                           (int(incident_id),)).fetchall():
            items.append({"ts": float(r["ts"] or 0), "kind": "note",
                          "label": r["kind"] or "note", "detail": r["note"],
                          "actor": r["actor"] or ""})
        for r in c.execute("SELECT * FROM case_observables WHERE incident_id=?",
                           (int(incident_id),)).fetchall():
            items.append({"ts": float(r["ts"] or 0), "kind": "observable",
                          "label": "%s: %s" % (r["otype"], r["value"]),
                          "detail": r["note"] or "", "actor": r["actor"] or ""})
        for r in c.execute("SELECT * FROM case_evidence WHERE incident_id=?",
                           (int(incident_id),)).fetchall():
            items.append({"ts": float(r["ts"] or 0), "kind": "evidence",
                          "label": r["name"] + (" (dihapus)" if r["deleted_at"] else ""),
                          "detail": "sha256=%s size=%s" % (r["sha256"], r["size"]),
                          "actor": r["actor"] or ""})
        for r in c.execute("SELECT * FROM siem_detections WHERE incident_id=?",
                           (int(incident_id),)).fetchall():
            items.append({"ts": float(r["ts"] or 0), "kind": "detection",
                          "label": r["rule_id"], "detail": r["title"],
                          "actor": r["source"] or ""})
    items.sort(key=lambda x: x["ts"])
    return items


def state(incident_id: int) -> dict:
    return {"ok": True,
            "observables": list_observables(incident_id),
            "evidence": list_evidence(incident_id),
            "timeline": timeline(incident_id)}


# ── CAKRA-72: file evidence, encrypted at rest ──────────────────────────────
MAX_FILE = 50 * 1024 * 1024
CHUNK = 1024 * 1024
EVIDENCE_MAGIC = b"CAKRAEV1"       # chunks bound to ref/index/last only
EVIDENCE_MAGIC_V2 = b"CAKRAEV2"    # CAKRA-84: also to tenant and incident
_HEAD = 16  # enough bytes for every magic check below

# extension -> (Content-Type, group); the type is never taken from the client.
_TYPES = {
    "jpg": ("image/jpeg", "image"), "jpeg": ("image/jpeg", "image"),
    "png": ("image/png", "image"), "webp": ("image/webp", "image"),
    "gif": ("image/gif", "image"),
    "mp4": ("video/mp4", "video"), "webm": ("video/webm", "video"),
    "mov": ("video/quicktime", "video"),
    "pdf": ("application/pdf", "document"),
    "docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "document"),
    "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "document"),
    "pptx": ("application/vnd.openxmlformats-officedocument.presentationml.presentation", "document"),
    # Old binary Office files are kept as evidence only: always served as a download,
    # never opened or previewed by the panel.
    "doc": ("application/msword", "document"),
    "xls": ("application/vnd.ms-excel", "document"),
    "ppt": ("application/vnd.ms-powerpoint", "document"),
}
_OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_QT_ATOMS = (b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot")


def _magic_ok(ext: str, head: bytes) -> bool:
    if ext in ("jpg", "jpeg"):
        return head.startswith(b"\xff\xd8\xff")
    if ext == "png":
        return head.startswith(b"\x89PNG\r\n\x1a\n")
    if ext == "gif":
        return head.startswith((b"GIF87a", b"GIF89a"))
    if ext == "webp":
        return head[:4] == b"RIFF" and head[8:12] == b"WEBP"
    if ext == "mp4":
        return head[4:8] == b"ftyp"
    if ext == "mov":
        return head[4:8] in _QT_ATOMS
    if ext == "webm":
        return head.startswith(b"\x1a\x45\xdf\xa3")
    if ext == "pdf":
        return head.startswith(b"%PDF-")
    if ext in ("docx", "xlsx", "pptx"):
        return head.startswith(b"PK\x03\x04")
    if ext in ("doc", "xls", "ppt"):
        return head.startswith(_OLE)
    return False


ALLOWED_EXT = tuple(sorted(_TYPES))
_BAD_NAME = re.compile(r'[\x00-\x1f\x7f<>:"/\\|?*;]+')


def _ext(name: str) -> str:
    base = str(name or "")
    return base.rsplit(".", 1)[-1].lower() if "." in base else ""


def safe_name(raw: str) -> str:
    """Last path part only, no control or shell/HTML-special characters, max 120."""
    name = re.split(r"[\\/]", str(raw or ""))[-1]
    name = _BAD_NAME.sub("_", name)
    name = re.sub(r"\s+", " ", name).strip(" .")
    ext = _ext(name)
    if len(name) > 120:
        stem = name[: -(len(ext) + 1)] if ext else name
        name = stem[: 119 - len(ext)].rstrip(" .") + ("." + ext if ext else "")
    return name or "bukti"


def _root() -> Path:
    return Path(os.environ.get("DATA_DIR", "/app/data")) / "evidence"


def _incident_dir(tenant: str, incident_id: int) -> Path:
    return _root() / tenancy.normalize(tenant) / str(int(incident_id))


def _aad(ref: str, index: int, last: bool, tenant: str | None = None,
         incident_id: int | None = None) -> bytes:
    if tenant is None:   # CAKRAEV1
        return ("cakra-evidence|%s|%d|%d" % (ref, index, 1 if last else 0)).encode()
    return ("cakra-evidence|v2|%s|%d|%s|%d|%d" % (tenancy.normalize(tenant), int(incident_id),
                                                 ref, index, 1 if last else 0)).encode()


def _incident_tenant(incident_id: int) -> str | None:
    with events.db() as c:
        r = c.execute("SELECT tenant_id FROM siem_incidents WHERE id=?",
                      (int(incident_id),)).fetchone()
    return None if r is None else (r["tenant_id"] or tenancy.DEFAULT_TENANT)


class EvidenceError(ValueError):
    """`status`: 400 bad input, 413 too big, 415 wrong type."""

    def __init__(self, msg: str, status: int = 400):
        super().__init__(msg)
        self.status = status


class FileUpload:
    """One streamed upload: feed() bytes as they arrive, then finish() or abort().

    Nothing but sealed chunks ever reaches the disk; the type check runs on the first
    bytes before anything is written, and the size check on every chunk."""

    def __init__(self, incident_id: int, filename: str, actor: str, note: str = "",
                 ip: str = ""):
        tenant = _incident_tenant(incident_id)
        if tenant is None:
            raise EvidenceError("insiden tidak ditemukan", 404)
        self.name = safe_name(filename)
        self.ext = _ext(self.name)
        if self.ext not in _TYPES:
            raise EvidenceError("jenis file tidak didukung. Boleh: gambar (jpg, png, webp, gif), "
                                "video (mp4, webm, mov), PDF, Word, Excel, PowerPoint", 415)
        self.mime, self.group = _TYPES[self.ext]
        self.incident_id, self.tenant, self.actor = int(incident_id), tenant, actor
        self.note, self.ip = str(note or "")[:300], ip
        self.ref = uuid.uuid4().hex
        self.dir = _incident_dir(tenant, incident_id)
        self.path = self.dir / (self.ref + ".enc")
        self.tmp = self.dir / (self.ref + ".part")
        self.size, self.index = 0, 0
        self.buf = bytearray()
        self.sha = hashlib.sha256()
        self.checked = False
        self.fh = None

    def _check_head(self) -> None:
        if not _magic_ok(self.ext, bytes(self.buf[:_HEAD])):
            raise EvidenceError("isi file tidak cocok dengan jenisnya (.%s)" % self.ext, 415)
        self.checked = True

    def _write(self, data: bytes, last: bool) -> None:
        if self.fh is None:
            self.dir.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(self.tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            self.fh = os.fdopen(fd, "wb")
            self.fh.write(EVIDENCE_MAGIC_V2)
        blob = secure_store.seal(bytes(data), _aad(self.ref, self.index, last, self.tenant,
                                                   self.incident_id))
        self.fh.write(struct.pack(">I", len(blob)) + blob)
        self.index += 1

    def feed(self, data: bytes) -> None:
        if not data:
            return
        self.size += len(data)
        if self.size > MAX_FILE:
            raise EvidenceError("file melebihi %d MB" % (MAX_FILE // (1024 * 1024)), 413)
        self.sha.update(data)
        self.buf += data
        if not self.checked and len(self.buf) >= _HEAD:
            self._check_head()
        while self.checked and len(self.buf) > CHUNK:
            self._write(self.buf[:CHUNK], False)
            del self.buf[:CHUNK]

    def finish(self) -> dict:
        if not self.size:
            raise EvidenceError("file kosong")
        if not self.checked:
            self._check_head()
        self._write(self.buf, True)
        self.buf = bytearray()
        self.fh.flush()
        os.fsync(self.fh.fileno())
        self.fh.close()
        self.fh = None
        os.replace(self.tmp, self.path)
        digest = self.sha.hexdigest()
        try:
            with events.db(write=True) as c:
                cur = c.execute(
                    "INSERT INTO case_evidence(ts,incident_id,name,sha256,size,content_b64,note,"
                    "actor,kind,mime,storage,tenant_id) VALUES(?,?,?,?,?,NULL,?,?,'file',?,?,?)",
                    (time.time(), self.incident_id, self.name, digest, self.size, self.note,
                     self.actor, self.mime, self.ref, self.tenant))
                eid = int(cur.lastrowid)
        except Exception:
            self.path.unlink(missing_ok=True)
            raise
        secure_audit.append(self.actor, "CASE_EVIDENCE_UPLOAD", {
            "incident_id": self.incident_id, "evidence_id": eid, "name": self.name,
            "sha256": digest, "size": self.size, "mime": self.mime, "tenant": self.tenant},
            target="incident:%d" % self.incident_id, ip=self.ip)
        return {"ok": True, "id": eid, "name": self.name, "sha256": digest,
                "size": self.size, "mime": self.mime, "group": self.group}

    def abort(self) -> None:
        if self.fh is not None:
            try:
                self.fh.close()
            except OSError:
                pass
            self.fh = None
        self.tmp.unlink(missing_ok=True)


def add_file_evidence(incident_id: int, filename: str, data: bytes, actor: str = "operator",
                      note: str = "") -> dict:
    """Whole-buffer helper (tests, internal callers); the HTTP route streams."""
    up = FileUpload(incident_id, filename, actor, note)
    try:
        for i in range(0, len(data), 64 * 1024):
            up.feed(data[i:i + 64 * 1024])
        return up.finish()
    except BaseException:
        up.abort()
        raise


def file_path(row: dict) -> Path:
    return _incident_dir(row.get("tenant_id") or tenancy.DEFAULT_TENANT,
                         row["incident_id"]) / (str(row["storage"]) + ".enc")


def iter_file(row: dict):
    """Plain bytes of a file evidence, chunk by chunk; raises EvidenceError when the
    file is missing, altered, reordered, cut short, or (v2) moved to another
    incident or tenant."""
    path = file_path(row)
    try:
        fh = open(path, "rb")
    except OSError:
        raise EvidenceError("file bukti tidak ada di penyimpanan", 410)
    with fh:
        magic = fh.read(len(EVIDENCE_MAGIC))
        if magic == EVIDENCE_MAGIC_V2:
            bind = (row.get("tenant_id") or tenancy.DEFAULT_TENANT, int(row["incident_id"]))
        elif magic == EVIDENCE_MAGIC:
            bind = (None, None)
        else:
            raise EvidenceError("file bukti rusak", 500)
        index = 0
        while True:
            head = fh.read(4)
            if len(head) < 4:
                raise EvidenceError("file bukti terpotong", 500)
            (n,) = struct.unpack(">I", head)
            blob = fh.read(n)
            if len(blob) != n:
                raise EvidenceError("file bukti terpotong", 500)
            last = not fh.peek(1)
            try:
                plain = secure_store.open_sealed(blob, _aad(row["storage"], index, last, *bind))
            except secure_store.SecureStoreError:
                raise EvidenceError("file bukti gagal diverifikasi", 500)
            yield plain
            if last:
                return
            index += 1


def migrate_aad() -> int:
    """Re-seal CAKRAEV1 files as CAKRAEV2 (bound to tenant + incident). Returns how
    many; a file that does not verify is left as it is (and logged)."""
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM case_evidence WHERE kind='file' AND deleted_at IS NULL "
            "AND storage IS NOT NULL")]
    done = 0
    for row in rows:
        path = file_path(row)
        try:
            with open(path, "rb") as fh:
                if fh.read(len(EVIDENCE_MAGIC)) != EVIDENCE_MAGIC:
                    continue
        except OSError:
            continue
        tmp = path.with_name(path.name + ".mig.part")
        tenant = row.get("tenant_id") or tenancy.DEFAULT_TENANT
        try:
            chunks = list(iter_file(row))
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as out:
                out.write(EVIDENCE_MAGIC_V2)
                for i, plain in enumerate(chunks):
                    blob = secure_store.seal(plain, _aad(row["storage"], i, i == len(chunks) - 1,
                                                         tenant, int(row["incident_id"])))
                    out.write(struct.pack(">I", len(blob)) + blob)
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp, path)
            done += 1
        except Exception as exc:  # noqa: BLE001 - keep the old file, it still reads
            tmp.unlink(missing_ok=True)
            events.audit("system", "CASE_EVIDENCE_MIGRATE_FAILED",
                         "#%s %s" % (row.get("id"), type(exc).__name__))
    if done:
        events.audit("system", "CASE_EVIDENCE_MIGRATED", "%d file bukti diikat ke tenant+insiden"
                     % done)
    return done


def audit_view(row: dict, actor: str, purpose: str = "download", ip: str = "") -> None:
    secure_audit.append(actor, "CASE_EVIDENCE_VIEW" if purpose == "preview"
                        else "CASE_EVIDENCE_DOWNLOAD", {
                            "incident_id": row["incident_id"], "evidence_id": row["id"],
                            "name": row["name"], "sha256": row["sha256"], "size": row["size"]},
                        target="incident:%d" % int(row["incident_id"]), ip=ip)


def delete_evidence(evidence_id: int, actor: str = "operator", ip: str = "") -> dict:
    """Drop the bytes, keep the row (name, sha256, who uploaded and who deleted)."""
    row = get_evidence(evidence_id)
    if not row or row.get("deleted_at"):
        raise EvidenceError("bukti tidak ditemukan", 404)
    if row["kind"] == "file" and row.get("storage"):
        file_path(row).unlink(missing_ok=True)
    with events.db(write=True) as c:
        c.execute("UPDATE case_evidence SET deleted_at=?, deleted_by=?, content_b64=NULL "
                  "WHERE id=?", (time.time(), actor, int(evidence_id)))
    secure_audit.append(actor, "CASE_EVIDENCE_DELETE", {
        "incident_id": row["incident_id"], "evidence_id": row["id"], "name": row["name"],
        "sha256": row["sha256"], "size": row["size"], "uploaded_by": row.get("actor") or ""},
        target="incident:%d" % int(row["incident_id"]), ip=ip)
    return {"ok": True, "id": int(evidence_id)}


def purge_incident(incident_id: int, actor: str = "system") -> int:
    """Retention: when an incident goes, its files go with it. Returns files removed."""
    removed = 0
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM case_evidence WHERE incident_id=? AND deleted_at IS NULL",
            (int(incident_id),)).fetchall()]
    for row in rows:
        if (row.get("kind") or "text") == "file" and row.get("storage"):
            p = file_path(row)
            if p.exists():
                p.unlink()
                removed += 1
    if rows:
        with events.db(write=True) as c:
            c.execute("UPDATE case_evidence SET deleted_at=?, deleted_by=?, content_b64=NULL "
                      "WHERE incident_id=? AND deleted_at IS NULL",
                      (time.time(), actor, int(incident_id)))
        secure_audit.append(actor, "CASE_EVIDENCE_PURGE", {
            "incident_id": int(incident_id), "items": len(rows),
            "sha256": [r["sha256"] for r in rows][:50]}, target="incident:%d" % int(incident_id))
    return removed


def sweep_orphans() -> int:
    """Folders of incidents that no longer exist, and leftover .part files."""
    root = _root()
    if not root.is_dir():
        return 0
    with events.db() as c:
        alive = {(tenancy.normalize(r["tenant_id"]), str(r["id"]))
                 for r in c.execute("SELECT id, tenant_id FROM siem_incidents").fetchall()}
    removed = 0
    for tdir in root.iterdir():
        if not tdir.is_dir():
            continue
        for idir in tdir.iterdir():
            if not idir.is_dir():
                continue
            if (tdir.name, idir.name) not in alive:
                shutil.rmtree(idir, ignore_errors=True)
                removed += 1
                continue
            for part in idir.glob("*.part"):
                if time.time() - part.stat().st_mtime > 3600:
                    part.unlink(missing_ok=True)
    return removed
