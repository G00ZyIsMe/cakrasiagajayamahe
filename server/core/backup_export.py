"""CAKRA-31: backup export of a period, readable without the server.

Remote Assist files (snapshots, chat, process lists, Live Desktop recordings) and
PAM terminal recordings are sealed with DATA_DIR/remote_store.key, so a raw copy of
DATA_DIR is useless without that key and retention deletes them after
REMOTE_ARTIFACT_RETENTION_DAYS.  An export takes one period (and optionally one
tenant), decrypts every file on the server and writes it straight into one zip
encrypted with WinZip AES-256 under a password the admin types (zip_aes.py).
7-Zip opens it on any PC.

Contents (all inside the encrypted zip):
  BACA-SAYA.txt                       how to open and check the archive
  remote/sessions.jsonl               one line per session: row, events, recordings
  remote/<session>/snapshot_<id>.png  snapshots (png/jpg), chat_<id>.txt, processes_<id>.json
  remote/<session>/rekaman_<id>.mp4   Live Desktop video (or rekaman_<id>/ frames + player.html)
  pam/sessions.jsonl                  PAM terminal sessions
  pam/sesi_<id>.cast                  PAM terminal recording (asciicast v2)
  audit/audit_log.jsonl               audit chain rows of the period (with hash/prev_hash)
  manifest.json                       range, counts, created_by/at, SHA-256 of every file

The password is only held in memory by the running job: it is never written to the
database, a log or the audit chain. CAKRA-84 (N13): the archive is only as strong
as its password (AE-2 = PBKDF2-SHA1 with 1000 rounds, fixed by the format), so by
default the server makes a 6-word passphrase (passphrase.generate, ~77 bits) and
returns it ONCE in the start response; a typed password must pass
passphrase.check (no common password, no product/tenant/user name, >= 70 bits).
Names of the entries inside the zip (session ids, file kinds, sizes) are not
encrypted by the zip format (N14); the Panduan says so.  Plaintext never touches the disk:
the only file written is the encrypted archive (<id>.zip.part, renamed when done).
Archives are deleted after BACKUP_EXPORT_KEEP_HOURS.  One export runs at a time.
"""
from __future__ import annotations

import base64
import hashlib
import html as html_mod
import json
import os
import shutil
import threading
import time
import uuid
from datetime import date, datetime, timedelta
from pathlib import Path

from . import events, obs, passphrase, secure_audit, secure_store, zip_aes

_log = obs.get_logger("backup_export")
_lock = threading.Lock()
_running: dict[str, threading.Thread] = {}

PW_MIN, PW_MAX = 12, 128
MAX_RANGE_DAYS = 400
FORMAT = "cakra-export/1"
DONE_STATES = ("ready", "failed", "expired", "deleted")


def _env_int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(os.environ.get(name, default))))
    except ValueError:
        return default


def max_bytes() -> int:
    """BACKUP_EXPORT_MAX_GB: refuse a period whose files are larger (default 20)."""
    return _env_int("BACKUP_EXPORT_MAX_GB", 20, 1, 2000) * 1024 ** 3


def keep_hours() -> int:
    """BACKUP_EXPORT_KEEP_HOURS: the archive is deleted from the server after this."""
    return _env_int("BACKUP_EXPORT_KEEP_HOURS", 24, 1, 24 * 30)


def reminder_days() -> int:
    """BACKUP_REMINDER_DAYS: warn when the last downloaded export is older (default 90)."""
    return _env_int("BACKUP_REMINDER_DAYS", 90, 1, 3650)


def allowed_roles() -> tuple[str, ...]:
    """BACKUP_EXPORT_ROLES (default superadmin only, decided 19 Dec 2026: an export holds
    recordings, which admin may not watch in the panel); only superadmin/admin count."""
    raw = os.environ.get("BACKUP_EXPORT_ROLES", "superadmin")
    roles = tuple(r.strip() for r in raw.split(",") if r.strip() in ("superadmin", "admin"))
    return roles or ("superadmin",)


def export_dir() -> Path:
    return Path(events.DATA_DIR) / "exports"


def _remote_dir() -> Path:
    return Path(events.DATA_DIR) / "remote"


def _pam_dir() -> Path:
    return Path(events.DATA_DIR) / "pam_recordings"


# ── input checks ────────────────────────────────────────────────────────────
def password_problem(pw, names=()) -> str:
    """'' when the password is acceptable, else the reason (Indonesian).
    `names`: tenant, user and other names the password must not contain."""
    if not isinstance(pw, str) or not pw:
        return "Kata sandi wajib diisi."
    if len(pw) < PW_MIN:
        return "Kata sandi minimal %d karakter." % PW_MIN
    if len(pw) > PW_MAX:
        return "Kata sandi maksimal %d karakter." % PW_MAX
    if any(not (32 <= ord(ch) <= 126) for ch in pw):
        return "Pakai huruf, angka, spasi, dan tanda baca biasa saja (tanpa huruf beraksen)."
    if pw != pw.strip():
        return "Kata sandi tidak boleh diawali atau diakhiri spasi."
    if len(set(pw)) < 4:
        return "Kata sandi terlalu mudah ditebak."
    return passphrase.check(pw, names)     # CAKRA-84 (N13)


def parse_range(start: str, end: str, today: date | None = None) -> tuple[float, float]:
    """'YYYY-MM-DD' .. 'YYYY-MM-DD' (both days included, server local time) ->
    (t0, t1) with t1 exclusive."""
    try:
        d0 = date.fromisoformat(str(start or "").strip())
        d1 = date.fromisoformat(str(end or "").strip())
    except ValueError:
        raise ValueError("Tanggal tidak valid (format YYYY-MM-DD).")
    if d1 < d0:
        raise ValueError("Tanggal akhir sebelum tanggal awal.")
    if (d1 - d0).days + 1 > MAX_RANGE_DAYS:
        raise ValueError("Rentang maksimal %d hari." % MAX_RANGE_DAYS)
    if d0 > (today or date.today()):
        raise ValueError("Tanggal awal ada di masa depan.")
    t0 = time.mktime(datetime(d0.year, d0.month, d0.day).timetuple())
    d2 = d1 + timedelta(days=1)
    t1 = time.mktime(datetime(d2.year, d2.month, d2.day).timetuple())
    return t0, t1


# ── storage ────────────────────────────────────────────────────────────────
def init_db() -> None:
    with events.db() as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS backup_exports(
              id TEXT PRIMARY KEY,
              tenant_id TEXT NOT NULL DEFAULT '',
              created_by TEXT NOT NULL,
              created_at REAL NOT NULL,
              range_from REAL NOT NULL,
              range_to REAL NOT NULL,
              source TEXT NOT NULL DEFAULT 'panel',
              status TEXT NOT NULL,
              done_items INTEGER NOT NULL DEFAULT 0,
              total_items INTEGER NOT NULL DEFAULT 0,
              est_bytes INTEGER NOT NULL DEFAULT 0,
              bytes INTEGER NOT NULL DEFAULT 0,
              sha256 TEXT NOT NULL DEFAULT '',
              counts_json TEXT NOT NULL DEFAULT '{}',
              error TEXT NOT NULL DEFAULT '',
              finished_at REAL,
              expires_at REAL,
              downloaded_at REAL,
              downloaded_by TEXT NOT NULL DEFAULT '',
              downloads INTEGER NOT NULL DEFAULT 0
            )""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_backup_exports_created "
                  "ON backup_exports(created_at)")


def _update(eid: str, **cols) -> None:
    if not cols:
        return
    with events.db(write=True) as c:
        c.execute("UPDATE backup_exports SET %s WHERE id=?" % ",".join("%s=?" % k for k in cols),
                  (*cols.values(), eid))


def _file(eid: str) -> Path:
    if not eid or not all(ch in "0123456789abcdef" for ch in eid):
        raise ValueError("id ekspor tidak valid")
    return export_dir() / ("%s.zip" % eid)


def public(row: dict) -> dict:
    out = {k: row.get(k) for k in ("id", "tenant_id", "created_by", "created_at", "range_from",
                                   "range_to", "source", "status", "done_items", "total_items",
                                   "est_bytes", "bytes", "sha256", "error", "finished_at",
                                   "expires_at", "downloaded_at", "downloaded_by", "downloads")}
    try:
        out["counts"] = json.loads(row.get("counts_json") or "{}")
    except ValueError:
        out["counts"] = {}
    total = int(row.get("total_items") or 0)
    out["percent"] = 100 if row.get("status") == "ready" else (
        int(99 * int(row.get("done_items") or 0) / total) if total else 0)
    out["day_from"] = _day(row.get("range_from"))
    out["day_to"] = _day(float(row.get("range_to") or 0) - 1)
    out["downloadable"] = row.get("status") == "ready" and _file(row["id"]).is_file()
    return out


def _day(ts) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(float(ts or 0)))


def get(eid: str) -> dict | None:
    with events.db() as c:
        r = c.execute("SELECT * FROM backup_exports WHERE id=?", (str(eid),)).fetchone()
    return dict(r) if r else None


def listing(tenant: str | None, limit: int = 20) -> list[dict]:
    """Exports newest first; a tenant sees its own, a superadmin (None) all."""
    w, args = ("WHERE tenant_id=? ", [tenant]) if tenant else ("", [])
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM backup_exports %sORDER BY created_at DESC LIMIT ?" % w,
            [*args, max(1, min(int(limit), 100))]).fetchall()]
    return [public(r) for r in rows]


def last_backup(tenant: str | None) -> dict:
    """The last export that was downloaded (panel) or written by the CLI, and whether
    the next one is due."""
    w, args = ("AND tenant_id IN (?, '') ", [tenant]) if tenant else ("", [])
    with events.db() as c:
        r = c.execute(
            "SELECT id, range_from, range_to, COALESCE(downloaded_at, finished_at) AS at "
            "FROM backup_exports WHERE (downloaded_at IS NOT NULL OR (source='cli' AND "
            "status='ready')) %sORDER BY at DESC LIMIT 1" % w, args).fetchone()
    days = reminder_days()
    if not r:
        return {"at": None, "due": True, "reminder_days": days}
    at = float(r["at"])
    return {"at": at, "id": r["id"], "day_from": _day(r["range_from"]),
            "day_to": _day(float(r["range_to"]) - 1), "reminder_days": days,
            "due": time.time() - at > days * 86400}


# ── what goes into an export ────────────────────────────────────────────────
def _size(p: Path) -> int:
    try:
        return p.stat().st_size if p.is_file() else 0
    except OSError:
        return 0


def _safe_artifact(path: str, sid: str) -> Path | None:
    """The artifact file of an event, only inside DATA_DIR/remote/<sid>/."""
    try:
        fp = Path(path).resolve()
        root = _remote_dir().resolve()
    except (OSError, ValueError):
        return None
    if fp.parent.parent != root or fp.parent.name != sid:
        return None
    return fp


def plan(t0: float, t1: float, tenant: str | None) -> dict:
    """Everything in the period, without reading any file content."""
    from . import remote_recording
    tw, targs = ("AND tenant_id=? ", [tenant]) if tenant else ("", [])
    with events.db() as c:
        sessions = [dict(r) for r in c.execute(
            "SELECT * FROM remote_sessions WHERE ts>=? AND ts<? %sORDER BY ts" % tw,
            [t0, t1, *targs]).fetchall()] if _has_table(c, "remote_sessions") else []
        pam = [dict(r) for r in c.execute(
            "SELECT s.*, t.name AS target_name, t.host AS target_host FROM pam_sessions s "
            "LEFT JOIN pam_targets t ON t.id=s.target_id WHERE s.started_at>=? AND "
            "s.started_at<? %sORDER BY s.started_at" % tw.replace("tenant_id", "s.tenant_id"),
            [t0, t1, *targs]).fetchall()] if _has_table(c, "pam_sessions") else []
        audit_n = c.execute("SELECT COUNT(*) FROM audit_log WHERE ts>=? AND ts<?",
                            (t0, t1)).fetchone()[0] if _has_table(c, "audit_log") else 0
        has_recs = _has_table(c, "remote_recordings")
        items, skipped = [], []
        for s in sessions:
            sid = s["id"]
            evs = [dict(r) for r in c.execute(
                "SELECT id,seq,ts,kind,actor,payload_json FROM session_events "
                "WHERE session_id=? ORDER BY seq", (sid,)).fetchall()]
            s["events"] = evs
            for e in evs:
                try:
                    p = json.loads(e["payload_json"] or "{}")
                except ValueError:
                    p = {}
                if p.get("artifact"):
                    fp = _safe_artifact(p["artifact"], sid)
                    if fp and fp.is_file():
                        items.append({"type": "artifact", "session": sid, "event": e,
                                      "payload": p, "path": fp, "est": _size(fp)})
                    else:
                        skipped.append({"session_id": sid, "event_id": e["id"],
                                        "kind": e["kind"], "reason": "file tidak ada"})
                elif p.get("artifact_purged_at"):
                    skipped.append({"session_id": sid, "event_id": e["id"], "kind": e["kind"],
                                    "reason": "sudah dihapus (retensi)"})
            recs = [dict(r) for r in c.execute(
                "SELECT * FROM remote_recordings WHERE session_id=? ORDER BY started_at",
                (sid,)).fetchall()] if has_recs else []
            s["recordings"] = recs
            for r in recs:
                if r.get("purged_at"):
                    skipped.append({"session_id": sid, "recording_id": r["id"],
                                    "kind": "recording", "reason": "sudah dihapus (retensi)"})
                elif r["status"] != "ready":
                    skipped.append({"session_id": sid, "recording_id": r["id"],
                                    "kind": "recording", "reason": "belum selesai (%s)" % r["status"]})
                else:
                    est = sum(_size(p) for p in (remote_recording._file(r, "media_file"),
                                                 remote_recording._file(r, "frames_file")) if p)
                    items.append({"type": "recording", "session": sid, "rec": r, "est": est})
        for p in pam:
            fp = _pam_dir() / ("%d.rec" % int(p["id"]))
            if fp.is_file():
                items.append({"type": "pam", "row": p, "path": fp, "est": _size(fp)})
    est = sum(i["est"] for i in items)
    counts = {"remote_sessions": len(sessions),
              "snapshots": sum(1 for i in items if i["type"] == "artifact"
                               and i["event"]["kind"] == "snapshot"),
              "remote_files": sum(1 for i in items if i["type"] == "artifact"),
              "recordings": sum(1 for i in items if i["type"] == "recording"),
              "pam_sessions": len(pam),
              "pam_recordings": sum(1 for i in items if i["type"] == "pam"),
              "audit_rows_in_period": int(audit_n), "skipped": len(skipped)}
    return {"t0": t0, "t1": t1, "tenant": tenant, "sessions": sessions, "pam": pam,
            "items": items, "skipped": skipped, "est_bytes": est, "counts": counts}


def _has_table(c, name: str) -> bool:
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                          (name,)).fetchone())


def estimate(t0: float, t1: float, tenant: str | None) -> dict:
    p = plan(t0, t1, tenant)
    return {"counts": p["counts"], "est_bytes": p["est_bytes"], "max_bytes": max_bytes(),
            "too_big": p["est_bytes"] > max_bytes()}


# ── writing ─────────────────────────────────────────────────────────────────
README = """CAKRA SIAGA - ekspor cadangan
==============================

Periode : %(from)s s.d. %(to)s
Tenant  : %(tenant)s
Dibuat  : %(created)s oleh %(by)s

Cara membuka di Windows
1. Pasang 7-Zip (gratis, https://www.7-zip.org).
2. Klik kanan file .zip > 7-Zip > Extract to ...
3. Ketik kata sandi yang dipakai saat ekspor dibuat.
   Explorer bawaan Windows tidak bisa membuka zip AES-256; pakai 7-Zip.

Isi
- remote/sessions.jsonl     data sesi Remote Assist (satu baris per sesi)
- remote/<sesi>/            snapshot, chat, daftar proses, dan rekaman Live Desktop
                            (rekaman_<id>.mp4/.webm, atau folder rekaman_<id>/ berisi
                            gambar + player.html bila server tidak punya ffmpeg)
- pam/sessions.jsonl        sesi terminal Akses Server (PAM)
- pam/sesi_<id>.cast        rekaman terminal (format asciicast v2, bisa diputar
                            dengan asciinema atau dibuka sebagai teks)
- audit/audit_log.jsonl     log audit periode ini, termasuk hash berantai
- manifest.json             daftar file dengan SHA-256, jumlah, dan periode

Memeriksa keutuhan
Di PowerShell:  Get-FileHash <file> -Algorithm SHA256
Hasilnya harus sama dengan nilai "sha256" file itu di manifest.json.
"""


def _jsonl(rows) -> bytes:
    return b"".join(json.dumps(r, ensure_ascii=False, sort_keys=True, default=str).encode() + b"\n"
                    for r in rows)


def _ext_for(kind: str, payload: dict) -> str:
    if kind == "snapshot":
        return "jpg" if payload.get("mime") == "image/jpeg" else "png"
    if kind == "chat":
        return "txt"
    return "json"


def _audit_rows(t0: float, t1: float, tenant: str | None, sids: set):
    """Audit chain rows of the period in id order, in batches (no big result set).
    For one tenant: rows naming that tenant or one of the exported sessions."""
    last = 0
    while True:
        with events.db() as c:
            rows = [dict(r) for r in c.execute(
                "SELECT * FROM audit_log WHERE ts>=? AND ts<? AND id>? ORDER BY id LIMIT 2000",
                (t0, t1, last)).fetchall()]
        if not rows:
            return
        for r in rows:
            last = r["id"]
            try:
                d = json.loads(r.get("detail_json") or "{}")
            except ValueError:
                d = {}
            if tenant and isinstance(d, dict):
                sess = d.get("session_id")
                if not (d.get("tenant") == tenant or (isinstance(sess, str) and sess in sids)):
                    continue
            elif tenant:
                continue
            r.pop("detail", None)  # same text as detail_json
            r["detail"] = d
            yield r


def write_archive(out, pl: dict, password: str, created_by: str, created_at: float,
                  progress=None, limit: int | None = None) -> dict:
    """Write the encrypted zip for plan `pl` to the open file `out`.  Returns the
    manifest.  `progress(done_items)` is called after each item."""
    from . import remote_recording
    zw = zip_aes.AesZipWriter(out, password.encode("ascii"))
    files: list[dict] = []
    limit = limit or max_bytes()

    def note(info: dict, kind: str, **extra) -> None:
        files.append({"path": info["name"], "bytes": info["size"], "sha256": info["sha256"],
                      "kind": kind, **extra})
        if out.tell() > limit * 1.1:
            raise ValueError("Arsip melebihi batas ukuran ekspor; pilih periode lebih pendek.")

    meta = {"from": _day(pl["t0"]), "to": _day(pl["t1"] - 1), "tenant": pl["tenant"] or "semua",
            "created": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(created_at)),
            "by": created_by}
    note(zw.add("BACA-SAYA.txt", (README % meta).replace("\n", "\r\n").encode("utf-8"),
                created_at), "readme")

    done = 0
    file_of_event: dict[int, str] = {}
    rec_files: dict[str, list[str]] = {}
    for it in pl["items"]:
        if it["type"] == "artifact":
            e, p, sid = it["event"], it["payload"], it["session"]
            try:
                data = secure_store.read_artifact(it["path"], aad=sid.encode())
            except (secure_store.SecureStoreError, OSError) as exc:
                pl["skipped"].append({"session_id": sid, "event_id": e["id"], "kind": e["kind"],
                                      "reason": "tidak bisa dibuka: %s" % str(exc)[:80]})
            else:
                name = "remote/%s/%s_%d.%s" % (sid, e["kind"], e["id"], _ext_for(e["kind"], p))
                info = zw.add(name, data, e["ts"])
                file_of_event[e["id"]] = name
                note(info, e["kind"], session_id=sid, event_id=e["id"],
                     sealed_sha256=p.get("sha256") or "")
                del data
        elif it["type"] == "recording":
            r, sid = it["rec"], it["session"]
            names = rec_files.setdefault(r["id"], [])
            try:
                if r.get("media_file") and int(r.get("media_bytes") or 0) > 0:
                    name = "remote/%s/rekaman_%s.%s" % (sid, r["id"], r.get("format") or "mp4")
                    info = zw.add_iter(name, remote_recording.media_ranges(
                        r, 0, int(r["media_bytes"]) - 1), r["started_at"])
                    note(info, "recording", session_id=sid, recording_id=r["id"])
                    names.append(name)
                else:
                    frames = []
                    base = "remote/%s/rekaman_%s/" % (sid, r["id"])
                    for i, ts, kind, data in remote_recording.iter_frames(r):
                        fname = "%06d.%s" % (i, "png" if kind == remote_recording.KIND_PNG else "jpg")
                        info = zw.add(base + fname, data, ts)
                        note(info, "recording_frame", session_id=sid, recording_id=r["id"])
                        frames.append([round(ts, 3), fname])
                    title = "%s %s" % (sid, _day(r["started_at"]))
                    page = remote_recording.PLAYER_HTML % {
                        "title": html_mod.escape(title), "meta": html_mod.escape(
                            "%d gambar" % len(frames)), "frames": json.dumps(frames)}
                    info = zw.add(base + "player.html", page.encode("utf-8"), r["started_at"])
                    note(info, "recording_player", session_id=sid, recording_id=r["id"])
                    names.append(base)
            except Exception as exc:  # a damaged recording must not stop the export
                if zw._open is not None and not zw._open.closed:
                    raise
                pl["skipped"].append({"session_id": sid, "recording_id": r["id"],
                                      "kind": "recording",
                                      "reason": "tidak bisa dibuka: %s" % str(exc)[:80]})
        elif it["type"] == "pam":
            row = it["row"]
            sid = int(row["id"])

            def cast_lines(path=it["path"], sid=sid):
                with open(path, "rb") as fh:
                    for raw in fh:
                        raw = raw.strip()
                        if not raw:
                            continue
                        try:
                            line = secure_store.open_sealed(base64.b64decode(raw),
                                                            b"pam-rec:%d" % sid)
                        except Exception:
                            line = json.dumps([0, "m", "baris rekaman rusak"]).encode()
                        yield line + b"\n"
            name = "pam/sesi_%d.cast" % sid
            info = zw.add_iter(name, cast_lines(), row["started_at"])
            note(info, "pam_recording", pam_session_id=sid)
            row["file"] = name
        done += 1
        if progress:
            progress(done)

    # metadata after the files, so it can name them
    sessions = []
    for s in pl["sessions"]:
        evs = []
        for e in s.get("events", []):
            try:
                p = json.loads(e.get("payload_json") or "{}")
            except ValueError:
                p = {}
            p.pop("artifact", None)  # a server path, not useful outside
            if e["id"] in file_of_event:
                p["file"] = file_of_event[e["id"]]
            evs.append({"id": e["id"], "seq": e["seq"], "ts": e["ts"], "kind": e["kind"],
                        "actor": e["actor"], "payload": p})
        recs = []
        for r in s.get("recordings", []):
            pub = {k: r.get(k) for k in ("id", "status", "started_at", "ended_at", "frames",
                                         "dropped", "format", "width", "height", "stop_reason",
                                         "error", "purged_at", "media_bytes")}
            pub["files"] = rec_files.get(r["id"], [])
            recs.append(pub)
        row = {k: v for k, v in s.items() if k not in ("events", "recordings")}
        sessions.append({**row, "events": evs, "recordings": recs})
    info = zw.add("remote/sessions.jsonl", _jsonl(sessions), created_at)
    note(info, "remote_sessions")
    pam_rows = [{k: v for k, v in p.items() if k != "recording"} for p in pl["pam"]]
    info = zw.add("pam/sessions.jsonl", _jsonl(pam_rows), created_at)
    note(info, "pam_sessions")

    sids = {s["id"] for s in pl["sessions"]}
    audit_n = 0
    e = zw.open("audit/audit_log.jsonl", created_at)
    for r in _audit_rows(pl["t0"], pl["t1"], pl["tenant"], sids):
        e.write(_jsonl([r]))
        audit_n += 1
    note(e.close(), "audit_log")

    counts = dict(pl["counts"])
    counts.update(audit_rows=audit_n, files=len(files), skipped=len(pl["skipped"]))
    manifest = {
        "format": FORMAT, "created_by": created_by,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(created_at)),
        "created_at_epoch": created_at, "tenant": pl["tenant"] or "*",
        "range": {"from": _day(pl["t0"]), "to": _day(pl["t1"] - 1),
                  "from_epoch": pl["t0"], "to_epoch_exclusive": pl["t1"]},
        "counts": counts, "files": files, "skipped": pl["skipped"],
        "encryption": "zip AES-256 (WinZip AE-2), kata sandi dari admin",
        "hash": "sha256 atas isi file setelah dibuka (plaintext)"}
    zw.add("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=1).encode("utf-8"),
           created_at)
    zw.close()
    return manifest


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def build_to(path: Path, pl: dict, password: str, created_by: str, created_at: float,
             progress=None) -> dict:
    """Write the archive to `path` via `<path>.part`; returns manifest + sha256 + bytes.
    A failure removes the part file."""
    path = Path(path)
    part = path.with_name(path.name + ".part")
    try:
        # N15: never follow a link someone put at <out>.part (the CLI often runs as root)
        try:
            os.unlink(str(part))
        except FileNotFoundError:
            pass
        fd = os.open(str(part), os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                     0o600)
        with os.fdopen(fd, "w+b") as out:
            manifest = write_archive(out, pl, password, created_by, created_at, progress)
            out.flush()
            os.fsync(out.fileno())
        os.replace(part, path)
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    return {"manifest": manifest, "sha256": _sha256_file(path), "bytes": path.stat().st_size}


# ── jobs ────────────────────────────────────────────────────────────────────
def busy() -> bool:
    with _lock:
        return any(t.is_alive() for t in _running.values())


def _check_space(est: int, where: Path | None = None) -> None:
    if est > max_bytes():
        raise ValueError("Data periode ini sekitar %.1f GB, di atas batas ekspor %d GB. "
                         "Pilih periode yang lebih pendek."
                         % (est / 1024 ** 3, max_bytes() // 1024 ** 3))
    export_dir().mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(export_dir(), 0o700)
    except OSError:
        pass
    free = shutil.disk_usage(where or export_dir()).free
    if free < est * 1.1 + 512 * 1024 ** 2:
        raise ValueError("Ruang disk server tidak cukup untuk ekspor ini.")


def start(actor: str, tenant: str | None, t0: float, t1: float, password: str,
          source: str = "panel", wait: bool = False, out_path: Path | None = None,
          names=(), generated: bool = False) -> dict:
    """Queue an export and build it in a background thread (wait=True: inline).
    out_path (CLI): write the archive there instead of DATA_DIR/exports; it is
    then never expired by the server."""
    problem = password_problem(password, names)
    if problem:
        raise ValueError(problem)
    with _lock:
        if any(t.is_alive() for t in _running.values()):
            raise RuntimeError("Masih ada ekspor yang berjalan. Tunggu sampai selesai.")
        pl = plan(t0, t1, tenant)
        _check_space(pl["est_bytes"], Path(out_path).parent if out_path else None)
        eid = uuid.uuid4().hex
        now = time.time()
        with events.db(write=True) as c:
            c.execute("INSERT INTO backup_exports(id,tenant_id,created_by,created_at,range_from,"
                      "range_to,source,status,total_items,est_bytes,counts_json) "
                      "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                      (eid, tenant or "", actor, now, t0, t1, source, "running",
                       len(pl["items"]), pl["est_bytes"], json.dumps(pl["counts"])))
        secure_audit.append(actor, "BACKUP_EXPORT_CREATED", {
            "export_id": eid, "tenant": tenant or "*", "from": _day(t0), "to": _day(t1 - 1),
            "counts": pl["counts"], "est_bytes": pl["est_bytes"], "source": source,
            "password": "dibuat sistem" if generated else "diketik admin"})

        def run(pw=password) -> None:
            try:
                _run(eid, pl, pw, actor, now, out_path)
            finally:
                with _lock:
                    _running.pop(eid, None)
        t = threading.Thread(target=run, daemon=True, name="backup-export")
        _running[eid] = t
        del password
        t.start()
    if wait:
        t.join()
    return public(get(eid))


def _run(eid: str, pl: dict, password: str, actor: str, created_at: float,
         out_path: Path | None = None) -> None:
    last = [0.0]

    def progress(n: int) -> None:
        if time.monotonic() - last[0] > 1.0:
            last[0] = time.monotonic()
            _update(eid, done_items=n)
    try:
        res = build_to(Path(out_path) if out_path else _file(eid), pl, password, actor,
                       created_at, progress)
    except Exception as exc:
        msg = str(exc)[:300] if isinstance(exc, ValueError) else "Ekspor gagal (%s)." % type(
            exc).__name__
        _update(eid, status="failed", error=msg, finished_at=time.time())
        secure_audit.append(actor, "BACKUP_EXPORT_FAILED", {"export_id": eid, "error": msg})
        obs.log(_log, "export_failed", level="error", export_id=eid, error=type(exc).__name__)
        return
    finally:
        password = None  # noqa: F841  (drop the reference as early as possible)
    m = res["manifest"]
    now = time.time()
    _update(eid, status="ready", done_items=len(pl["items"]), bytes=res["bytes"],
            sha256=res["sha256"], counts_json=json.dumps(m["counts"]), finished_at=now,
            expires_at=None if out_path else now + keep_hours() * 3600)
    secure_audit.append(actor, "BACKUP_EXPORT_READY", {
        "export_id": eid, "tenant": pl["tenant"] or "*", "from": m["range"]["from"],
        "to": m["range"]["to"], "counts": m["counts"], "bytes": res["bytes"],
        "sha256": res["sha256"], "source": "cli" if out_path else "panel"})
    obs.log(_log, "export_ready", export_id=eid, bytes=res["bytes"])


def record_download(eid: str, actor: str, ip: str = "") -> dict:
    row = get(eid)
    now = time.time()
    with events.db(write=True) as c:
        c.execute("UPDATE backup_exports SET downloaded_at=?, downloaded_by=?, "
                  "downloads=downloads+1 WHERE id=?", (now, actor, eid))
    secure_audit.append(actor, "BACKUP_EXPORT_DOWNLOADED", {
        "export_id": eid, "tenant": row["tenant_id"] or "*", "from": _day(row["range_from"]),
        "to": _day(float(row["range_to"]) - 1), "counts": json.loads(row["counts_json"] or "{}"),
        "bytes": row["bytes"], "sha256": row["sha256"]}, ip=ip)
    return row


def delete(eid: str, actor: str) -> dict:
    row = get(eid)
    if not row:
        raise LookupError("ekspor tidak ditemukan")
    if row["status"] == "running":
        raise RuntimeError("Ekspor masih berjalan.")
    _file(eid).unlink(missing_ok=True)
    if row["status"] == "ready":
        _update(eid, status="deleted")
    secure_audit.append(actor, "BACKUP_EXPORT_DELETED", {"export_id": eid})
    return public(get(eid))


def sweep(now: float | None = None) -> int:
    """Delete archives past expires_at; remove leftover .part files of dead jobs."""
    now = time.time() if now is None else now
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT id FROM backup_exports WHERE status='ready' AND expires_at<?",
            (now,)).fetchall()]
    for r in rows:
        _file(r["id"]).unlink(missing_ok=True)
        _update(r["id"], status="expired")
        secure_audit.append("system", "BACKUP_EXPORT_EXPIRED", {"export_id": r["id"]})
    d = export_dir()
    if d.is_dir() and not busy():
        for p in d.glob("*.part"):
            p.unlink(missing_ok=True)
    return len(rows)


def recover() -> int:
    """At start-up: a job that was running when the server stopped has failed."""
    with events.db(write=True) as c:
        n = c.execute("UPDATE backup_exports SET status='failed', error=?, finished_at=? "
                      "WHERE status='running'", ("Server berhenti saat ekspor berjalan.",
                                                 time.time())).rowcount
    d = export_dir()
    if d.is_dir():
        for p in d.glob("*.part"):
            p.unlink(missing_ok=True)
    return n
