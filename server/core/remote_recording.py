"""CAKRA-30: recordings of the Live Desktop view of a remote assist session.

What is recorded: only the live frames an operator asks for while Live
Desktop is open, and only in a session that is active under the consent rules
(ask: the employee clicked accept; direct: the agent confirmed the red bar) and
whose agent told the employee that the live view is recorded (agent 2.5.0+
sends ``recording_notice``).  Snapshots stay ordinary session artifacts.

One recording per live stretch.  A stretch ends when the operator stops Live,
when no frame came for ``REMOTE_RECORDING_IDLE_SECONDS``, when the session
closes, or when the disk quota is hit.  A failed or stopped recording never
ends the session.

Files (all under DATA_DIR/remote/<session>/, encrypted with remote_store.key):

* ``rec_<id>.frames``  frames as they arrived: ``CSRF1\\n`` then records of
  4-byte big-endian length + sealed(ts, kind, image).  Each record is sealed
  on its own (AAD = session, recording, index), so a crash loses at most the
  last record and the rest stays readable.
* ``rec_<id>.media``   the playable video (MP4 H.264 or WebM) when ffmpeg is
  available: ``CSRM1\\n`` then 1 MiB plaintext chunks, each sealed on its own
  so HTTP range requests can be served without decrypting the whole file.

Without ffmpeg the frames file is the recording: the browser plays it frame
by frame and the download is a zip with the images and a small HTML player.

Live view speed: the RA thread that already handles the frame only puts it on
a bounded queue (no disk, no crypto).  When the queue is full the frame is
not stored; the browser never waits for the disk.
"""
from __future__ import annotations

import html as html_mod
import io
import json
import os
import queue
import shutil
import struct
import subprocess
import threading
import time
import uuid
import zipfile
from pathlib import Path

from . import events, obs, secure_audit, secure_store

DATA_DIR = Path(os.environ.get("DATA_DIR", "/app/data"))
ROOT = DATA_DIR / "remote"
_log = obs.get_logger("remote_recording")
_lock = threading.RLock()

FRAMES_MAGIC = b"CSRF1\n"
MEDIA_MAGIC = b"CSRM1\n"
CHUNK = 1024 * 1024
KIND_JPEG, KIND_PNG = 1, 2
MIME = {KIND_JPEG: "image/jpeg", KIND_PNG: "image/png"}
QUEUE_MAX_FRAMES = 24
QUEUE_MAX_BYTES = 48 * 1024 * 1024
FSYNC_INTERVAL = 2.0
USAGE_RESCAN = 600.0
DISK_CHECK_INTERVAL = 5.0
DEFAULT_ROLES = ("superadmin", "investigator")


# ── settings ────────────────────────────────────────────────────────────────
def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default


def enabled() -> bool:
    """REMOTE_RECORDING (default on)."""
    return os.environ.get("REMOTE_RECORDING", "true").strip().lower() not in (
        "0", "false", "no", "off")


def idle_seconds() -> int:
    return max(3, min(300, _env_int("REMOTE_RECORDING_IDLE_SECONDS", 12)))


def quota_bytes() -> int:
    """REMOTE_RECORDING_QUOTA_MB for everything under DATA_DIR/remote; 0 = none."""
    return max(0, _env_int("REMOTE_RECORDING_QUOTA_MB", 20480)) * 1024 * 1024


def warn_percent() -> int:
    return max(1, min(99, _env_int("REMOTE_RECORDING_WARN_PERCENT", 80)))


def min_free_bytes() -> int:
    """Recording stops when the disk has less than this left."""
    return max(0, _env_int("REMOTE_RECORDING_MIN_FREE_MB", 1024)) * 1024 * 1024


def video_fps() -> int:
    return max(1, min(10, _env_int("REMOTE_RECORDING_FPS", 4)))


def keep_frames() -> bool:
    """Keep the raw frames file next to a built video (default no)."""
    return os.environ.get("REMOTE_RECORDING_KEEP_FRAMES", "false").strip().lower() in (
        "1", "true", "yes", "on")


def allowed_roles() -> tuple[str, ...]:
    """REMOTE_RECORDING_ROLES: who may list, play and download recordings.
    Default superadmin + investigator (the security analyst role)."""
    from . import auth
    raw = os.environ.get("REMOTE_RECORDING_ROLES", "")
    roles = [r.strip().lower() for r in raw.split(",") if r.strip()] or list(DEFAULT_ROLES)
    out = tuple(r for r in roles if r in auth.VALID_ROLES)
    return out or DEFAULT_ROLES


# ── ffmpeg (optional) ───────────────────────────────────────────────────────
_ffmpeg_probe: dict | None = None


def ffmpeg() -> dict:
    """{"path", "codec", "format"} of a usable encoder, or {} (then the frames
    file is the recording).  REMOTE_RECORDING_FFMPEG=off disables it, a path
    picks a binary.  Probed once."""
    global _ffmpeg_probe
    if _ffmpeg_probe is not None:
        return _ffmpeg_probe
    want = os.environ.get("REMOTE_RECORDING_FFMPEG", "").strip()
    found: dict = {}
    if want.lower() not in ("off", "0", "false", "no"):
        path = want or shutil.which("ffmpeg") or ""
        if path:
            try:
                enc = subprocess.run([path, "-hide_banner", "-encoders"], capture_output=True,
                                     timeout=20, text=True).stdout
                if " libx264 " in enc:
                    found = {"path": path, "codec": "libx264", "format": "mp4"}
                elif " libvpx " in enc:
                    found = {"path": path, "codec": "libvpx", "format": "webm"}
            except (OSError, subprocess.SubprocessError) as exc:
                obs.log(_log, "ffmpeg_probe_failed", level="warning", error=str(exc)[:200])
    _ffmpeg_probe = found
    obs.log(_log, "ffmpeg_probe", available=bool(found), codec=found.get("codec", ""))
    return found


# ── database ────────────────────────────────────────────────────────────────
def init_db() -> None:
    with events.db() as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS remote_recordings(
              id TEXT PRIMARY KEY,
              session_id TEXT NOT NULL,
              tenant_id TEXT NOT NULL DEFAULT 'default',
              started_at REAL NOT NULL,
              ended_at REAL,
              status TEXT NOT NULL,
              frames INTEGER NOT NULL DEFAULT 0,
              dropped INTEGER NOT NULL DEFAULT 0,
              frames_bytes INTEGER NOT NULL DEFAULT 0,
              frames_file TEXT,
              media_file TEXT,
              media_bytes INTEGER NOT NULL DEFAULT 0,
              format TEXT DEFAULT '',
              width INTEGER DEFAULT 0,
              height INTEGER DEFAULT 0,
              stop_reason TEXT DEFAULT '',
              error TEXT DEFAULT '',
              purged_at REAL
            )""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_remote_recordings_session "
                  "ON remote_recordings(session_id, started_at)")


def _row(rid: str) -> dict | None:
    with events.db() as c:
        r = c.execute("SELECT * FROM remote_recordings WHERE id=?", (str(rid),)).fetchone()
    return dict(r) if r else None


def get(rid: str) -> dict | None:
    return _row(rid)


def _session_dir(sid: str) -> Path:
    base = (ROOT / sid).resolve()
    if base.parent != ROOT.resolve():
        raise ValueError("path rekaman tidak valid")
    return base


def _file(row: dict, key: str) -> Path | None:
    name = row.get(key) or ""
    if not name or "/" in name or "\\" in name or name.startswith("."):
        return None
    return _session_dir(row["session_id"]) / name


def _aad(sid: str, rid: str, part: str, index: int) -> bytes:
    return ("%s:%s:%s:%d" % (sid, rid, part, index)).encode()


# ── disk usage and quota ────────────────────────────────────────────────────
_usage = {"bytes": 0, "scanned_at": 0.0, "disk_free": None, "disk_at": 0.0}


def rescan_usage() -> int:
    total = 0
    if ROOT.is_dir():
        for dirpath, _dirs, files in os.walk(ROOT):
            for f in files:
                try:
                    total += os.path.getsize(os.path.join(dirpath, f))
                except OSError:
                    pass
    with _lock:
        _usage["bytes"] = total
        _usage["scanned_at"] = time.time()
    return total


def _add_usage(n: int) -> None:
    with _lock:
        _usage["bytes"] = max(0, _usage["bytes"] + int(n))


def _disk_free() -> int | None:
    now = time.time()
    with _lock:
        if _usage["disk_free"] is not None and now - _usage["disk_at"] < DISK_CHECK_INTERVAL:
            return _usage["disk_free"]
    try:
        free = shutil.disk_usage(ROOT if ROOT.is_dir() else DATA_DIR).free
    except OSError:
        free = None
    with _lock:
        _usage["disk_free"], _usage["disk_at"] = free, now
    return free


def storage() -> dict:
    """Usage for the UI: used/quota, warn at REMOTE_RECORDING_WARN_PERCENT."""
    if not _usage["scanned_at"]:
        rescan_usage()
    used, quota, free = _usage["bytes"], quota_bytes(), _disk_free()
    pct = round(100.0 * used / quota, 1) if quota else None
    low_disk = free is not None and free < min_free_bytes()
    full = bool(quota and used >= quota) or low_disk
    return {"used_bytes": used, "quota_bytes": quota, "percent": pct,
            "warn_percent": warn_percent(),
            "warn": full or bool(pct is not None and pct >= warn_percent()),
            "full": full, "disk_free_bytes": free, "min_free_bytes": min_free_bytes(),
            "low_disk": low_disk, "enabled": enabled(),
            "video": ffmpeg().get("format") or "frames"}


def tenant_quota_percent() -> int:
    """CAKRA-40 M6: share of the quota one tenant may use once other tenants record too."""
    return max(1, min(100, _env_int("REMOTE_RECORDING_TENANT_QUOTA_PERCENT", 50)))


_tenant_cache: dict = {"at": 0.0, "used": {}}


def _tenant_used(tenant: str) -> tuple[int, int]:
    """(bytes this tenant holds, number of tenants holding recordings). Sums of the
    finished recordings (cached 15 s) plus the stretches still being written."""
    now = time.time()
    with _lock:
        fresh = now - _tenant_cache["at"] < 15
        used = dict(_tenant_cache["used"])
    if not fresh:
        used = {}
        with events.db() as c:
            for r in c.execute("SELECT tenant_id, COALESCE(SUM(frames_bytes+media_bytes),0) AS n "
                               "FROM remote_recordings WHERE purged_at IS NULL "
                               "GROUP BY tenant_id"):
                used[r["tenant_id"]] = int(r["n"])
        with _lock:
            _tenant_cache["at"], _tenant_cache["used"] = now, dict(used)
    with _lock:
        for seg in _open.values():
            used[seg.tenant] = used.get(seg.tenant, 0) + seg.bytes
    return used.get(tenant, 0), len([t for t, n in used.items() if n > 0 or t == tenant])


def _over_quota(extra: int, tenant: str = "") -> str:
    quota = quota_bytes()
    with _lock:
        used = _usage["bytes"]
    if quota and used + extra > quota:
        return "kuota rekaman penuh (%d MB)" % (quota // (1024 * 1024))
    if quota and tenant:
        mine, tenants = _tenant_used(tenant)
        cap = quota * tenant_quota_percent() // 100
        if tenants > 1 and mine + extra > cap:
            return "kuota rekaman tenant ini penuh (%d MB)" % (cap // (1024 * 1024))
    free = _disk_free()
    if free is not None and free - extra < min_free_bytes():
        return "disk server hampir penuh (sisa %d MB)" % (free // (1024 * 1024))
    return ""


# ── live stretches ──────────────────────────────────────────────────────────
class _Seg:
    __slots__ = ("sid", "rid", "tenant", "agent_id", "started", "last_ts", "frames", "bytes",
                 "dropped", "fh", "path", "synced", "closed", "done")

    def __init__(self, sid: str, rid: str, tenant: str, agent_id: str):
        self.sid, self.rid, self.tenant, self.agent_id = sid, rid, tenant, agent_id
        self.started = self.last_ts = time.time()
        self.frames = self.bytes = self.dropped = 0
        self.fh = None
        self.path = None
        self.synced = 0.0
        self.closed = False
        self.done = False


_open: dict[str, _Seg] = {}
_blocked: dict[str, tuple[float, str]] = {}   # sid -> (last frame ts, reason)
_noted: dict[str, float] = {}                 # sid -> when "not recorded" was said
_pending = {"frames": 0, "bytes": 0}
_wq: queue.Queue = queue.Queue()
_bq: queue.Queue = queue.Queue()
_threads_started = False
stats = {"offered": 0, "queued": 0, "dropped_queue": 0, "written": 0}


def eligible(session: dict) -> str:
    """"" when frames of this session may be recorded, else the reason."""
    if not enabled():
        return "rekaman dimatikan (REMOTE_RECORDING)"
    if not session or session.get("status") != "active":
        return "sesi tidak aktif"
    mode = "direct" if str(session.get("consent_mode") or "") == "direct" else "ask"
    if mode == "direct" and not session.get("indicator_at"):
        return "tanda sesi belum dikonfirmasi agent"
    if mode == "ask" and not session.get("consent_at"):
        return "pengguna belum menyetujui"
    if not session.get("recording_notice"):
        return "agent belum memberi tahu pengguna bahwa tampilan langsung direkam (butuh 2.5.0)"
    return ""


def is_recording(sid: str) -> bool:
    with _lock:
        return sid in _open


def session_status(sid: str) -> dict:
    with _lock:
        seg = _open.get(sid)
        blocked = _blocked.get(sid)
    st = storage()
    return {"enabled": enabled(), "on": seg is not None,
            "recording_id": seg.rid if seg else "",
            "stopped_reason": blocked[1] if blocked and not seg else "",
            "storage_warn": st["warn"], "storage_full": st["full"]}


def _push(sid: str, msg: dict) -> None:
    from . import remote_assist
    remote_assist.hub().publish_dashboard(sid, {"type": "recording", "session_id": sid, **msg})


def _ev(sid: str, kind: str, payload: dict) -> None:
    from . import remote_assist
    remote_assist._event(sid, kind, "system", payload)


def offer_frame(session: dict, raw: bytes, mime: str) -> None:
    """Called from the RA thread right after the frame went to the dashboards.
    Never blocks on disk: a full queue means this frame is not stored."""
    sid = str(session.get("id") or "")
    stats["offered"] += 1
    why = eligible(session)
    if why:
        _note_unavailable(sid, why)
        return
    now = time.time()
    kind = KIND_PNG if mime == "image/png" else KIND_JPEG
    new = None
    with _lock:
        seg = _open.get(sid)
        if seg is None:
            blocked = _blocked.get(sid)
            if blocked and now - blocked[0] < idle_seconds():
                _blocked[sid] = (now, blocked[1])  # same stretch: stays stopped
                return
            reason = _over_quota(len(raw), session.get("tenant_id") or "default")
            if reason:
                _blocked[sid] = (now, reason)
                new = ("blocked", reason)
            else:
                _blocked.pop(sid, None)
                seg = _Seg(sid, uuid.uuid4().hex, session.get("tenant_id") or "default",
                           session.get("agent_id") or "")
                _open[sid] = seg
                new = ("started", "")
    if new and new[0] == "blocked":
        _announce_stop(sid, "", new[1])
        return
    if new:
        _start_row(seg, session)
    reason = _over_quota(len(raw), seg.tenant)
    if reason:
        stop(sid, reason)
        return
    with _lock:
        if (_pending["frames"] >= QUEUE_MAX_FRAMES
                or _pending["bytes"] + len(raw) > QUEUE_MAX_BYTES):
            seg.dropped += 1
            stats["dropped_queue"] += 1
            return
        _pending["frames"] += 1
        _pending["bytes"] += len(raw)
        seg.last_ts = now
    stats["queued"] += 1
    _wq.put(("frame", seg, now, kind, raw))


def _note_unavailable(sid: str, why: str) -> None:
    """Say once per stretch why live view of an active session is not recorded."""
    if why in ("sesi tidak aktif", "rekaman dimatikan (REMOTE_RECORDING)"):
        return
    now = time.time()
    with _lock:
        last = _noted.get(sid, 0.0)
        _noted[sid] = now
        if len(_noted) > 2000:
            _noted.clear()
    if now - last < idle_seconds():
        return
    _ev(sid, "recording_unavailable", {"reason": why})
    _push(sid, {"state": "unavailable", "reason": why})


def _start_row(seg: _Seg, session: dict) -> None:
    seg.path = _session_dir(seg.sid) / ("rec_%s.frames" % seg.rid)
    with events.db() as c:
        c.execute("INSERT INTO remote_recordings(id,session_id,tenant_id,started_at,status,"
                  "frames_file) VALUES(?,?,?,?,?,?)",
                  (seg.rid, seg.sid, seg.tenant, seg.started, "recording", seg.path.name))
    _ev(seg.sid, "recording_started", {"recording_id": seg.rid})
    _push(seg.sid, {"state": "on", "recording_id": seg.rid})
    secure_audit.append("system", "REMOTE_RECORDING_STARTED", {
        "session_id": seg.sid, "recording_id": seg.rid,
        "consent_mode": session.get("consent_mode") or "ask"})
    obs.log(_log, "recording_started", session_id=seg.sid, recording_id=seg.rid)


def _announce_stop(sid: str, rid: str, reason: str) -> None:
    _ev(sid, "recording_stopped", {"recording_id": rid, "reason": reason})
    _push(sid, {"state": "stopped", "recording_id": rid, "reason": reason})
    secure_audit.append("system", "REMOTE_RECORDING_STOPPED",
                        {"session_id": sid, "recording_id": rid, "reason": reason})
    obs.log(_log, "recording_stopped", level="warning", session_id=sid, recording_id=rid,
            reason=reason)


def stop(sid: str, reason: str) -> None:
    """Quota or disk: stop recording this stretch, the session goes on."""
    with _lock:
        seg = _open.pop(sid, None)
        _blocked[sid] = (time.time(), reason)
    if seg is None:
        return
    _close_seg(seg, reason)
    _announce_stop(sid, seg.rid, reason)


def finish(sid: str, reason: str) -> bool:
    """End the current stretch (live stopped, idle, session closed). True when
    there was one."""
    with _lock:
        seg = _open.pop(sid, None)
        if reason.startswith("session_"):
            _blocked.pop(sid, None)
            _noted.pop(sid, None)
    if seg is None:
        return False
    _close_seg(seg, reason)
    _push(sid, {"state": "off", "recording_id": seg.rid, "reason": reason})
    return True


def _close_seg(seg: _Seg, reason: str) -> None:
    seg.closed = True
    with events.db() as c:
        c.execute("UPDATE remote_recordings SET status='building',ended_at=?,stop_reason=? "
                  "WHERE id=? AND status='recording'", (seg.last_ts, str(reason)[:200], seg.rid))
    _wq.put(("close", seg))


def session_closed(sid: str, status: str) -> None:
    finish(sid, "session_" + str(status))


def tick(now: float | None = None) -> None:
    """Sweeper: end stretches without frames, forget old stops, rescan usage."""
    now = time.time() if now is None else now
    idle = idle_seconds()
    with _lock:
        stale = [s for s, seg in _open.items() if now - seg.last_ts > idle]
        for s in [s for s, b in _blocked.items() if now - b[0] > idle]:
            _blocked.pop(s, None)
        rescan = now - _usage["scanned_at"] > USAGE_RESCAN
    for sid in stale:
        finish(sid, "idle")
    if rescan:
        rescan_usage()


# ── writer: the only place frames touch the disk ────────────────────────────
def _write_frame(seg: _Seg, ts: float, kind: int, raw: bytes) -> None:
    if seg.fh is None:
        seg.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(seg.path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        seg.fh = os.fdopen(fd, "ab")
        if seg.fh.tell() == 0:
            seg.fh.write(FRAMES_MAGIC)
            seg.bytes += len(FRAMES_MAGIC)
            _add_usage(len(FRAMES_MAGIC))
    blob = secure_store.seal(struct.pack(">dB", ts, kind) + raw,
                             _aad(seg.sid, seg.rid, "f", seg.frames))
    rec = struct.pack(">I", len(blob)) + blob
    seg.fh.write(rec)
    seg.fh.flush()
    seg.frames += 1
    seg.bytes += len(rec)
    _add_usage(len(rec))
    stats["written"] += 1
    if time.time() - seg.synced > FSYNC_INTERVAL:
        os.fsync(seg.fh.fileno())
        seg.synced = time.time()


def _writer() -> None:
    while True:
        item = _wq.get()
        try:
            if item[0] == "frame":
                _, seg, ts, kind, raw = item
                with _lock:
                    _pending["frames"] -= 1
                    _pending["bytes"] -= len(raw)
                if seg.done:  # raced with the end of the stretch: not stored
                    continue
                try:
                    _write_frame(seg, ts, kind, raw)
                except OSError as exc:  # disk full or gone: stop, the session goes on
                    obs.log(_log, "frame_write_failed", level="error", session_id=seg.sid,
                            error=str(exc)[:200])
                    if not seg.closed:
                        stop(seg.sid, "gagal menulis ke disk: %s" % str(exc)[:120])
            elif item[0] == "close":
                seg = item[1]
                if seg.fh is not None:
                    try:
                        seg.fh.flush()
                        os.fsync(seg.fh.fileno())
                        seg.fh.close()
                    except OSError:
                        pass
                    seg.fh = None
                seg.done = True
                with events.db() as c:
                    c.execute("UPDATE remote_recordings SET frames=?,dropped=?,frames_bytes=? "
                              "WHERE id=?", (seg.frames, seg.dropped, seg.bytes, seg.rid))
                _bq.put(seg.rid)
            elif item[0] == "sync":
                item[1].set()
        except Exception as exc:  # never let the writer die
            obs.log(_log, "writer_error", level="error", error="%s: %s"
                    % (type(exc).__name__, str(exc)[:200]))


def _builder() -> None:
    while True:
        rid = _bq.get()
        try:
            build(rid)
        except Exception as exc:
            obs.log(_log, "build_error", level="error", recording_id=rid,
                    error="%s: %s" % (type(exc).__name__, str(exc)[:200]))
            with events.db() as c:
                c.execute("UPDATE remote_recordings SET status='failed',error=? WHERE id=?",
                          (str(exc)[:300], rid))
        finally:
            _bq.task_done()


def start() -> None:
    """Start the writer and builder threads and finish what a previous run
    left behind (server restart in the middle of a stretch)."""
    global _threads_started
    with _lock:
        if _threads_started:
            return
        _threads_started = True
    threading.Thread(target=_writer, daemon=True, name="remote-rec-writer").start()
    threading.Thread(target=_builder, daemon=True, name="remote-rec-builder").start()
    recover()


def recover() -> int:
    """Rows a previous process did not finish are built from what is on disk."""
    with _lock:
        live = {seg.rid for seg in _open.values()}
    with events.db() as c:
        rows = [r[0] for r in c.execute(
            "SELECT id FROM remote_recordings WHERE status IN ('recording','building') "
            "AND purged_at IS NULL").fetchall()]
    n = 0
    for rid in rows:
        if rid in live:
            continue
        with events.db() as c:
            c.execute("UPDATE remote_recordings SET status='building',stop_reason="
                      "CASE WHEN stop_reason='' OR stop_reason IS NULL THEN 'server_restart' "
                      "ELSE stop_reason END WHERE id=?", (rid,))
        _bq.put(rid)
        n += 1
    if n:
        obs.log(_log, "recordings_recovered", count=n)
    return n


def flush(timeout: float = 30.0) -> bool:
    """Tests and shutdown: wait until queued frames and builds are done."""
    ev = threading.Event()
    _wq.put(("sync", ev))
    if not ev.wait(timeout):
        return False
    end = time.time() + timeout
    while _bq.unfinished_tasks and time.time() < end:
        time.sleep(0.05)
    return not _bq.unfinished_tasks


# ── reading frames ──────────────────────────────────────────────────────────
def iter_frames(row: dict, with_data: bool = True):
    """(index, ts, kind, image) for every complete record; a torn tail ends it."""
    path = _file(row, "frames_file")
    if not path or not path.is_file():
        return
    with open(path, "rb") as f:
        if f.read(len(FRAMES_MAGIC)) != FRAMES_MAGIC:
            return
        i = 0
        while True:
            head = f.read(4)
            if len(head) < 4:
                return
            n = struct.unpack(">I", head)[0]
            blob = f.read(n)
            if len(blob) < n or n > 16 * 1024 * 1024:
                return
            try:
                plain = secure_store.open_sealed(blob, _aad(row["session_id"], row["id"], "f", i))
            except secure_store.SecureStoreError:
                return
            ts, kind = struct.unpack(">dB", plain[:9])
            yield i, ts, kind, (plain[9:] if with_data else b"")
            i += 1


_index_cache: dict[str, tuple[float, list]] = {}


def frame_index(row: dict) -> list[tuple[float, int, int]]:
    """[(ts, offset, kind)] for the frame player; cached per file mtime."""
    path = _file(row, "frames_file")
    if not path or not path.is_file():
        return []
    mtime = path.stat().st_mtime
    hit = _index_cache.get(row["id"])
    if hit and hit[0] == mtime:
        return hit[1]
    out = []
    with open(path, "rb") as f:
        if f.read(len(FRAMES_MAGIC)) != FRAMES_MAGIC:
            return []
        i = 0
        while True:
            off = f.tell()
            head = f.read(4)
            if len(head) < 4:
                break
            n = struct.unpack(">I", head)[0]
            blob = f.read(n)
            if len(blob) < n:
                break
            try:
                plain = secure_store.open_sealed(blob, _aad(row["session_id"], row["id"], "f", i))
            except secure_store.SecureStoreError:
                break
            ts, kind = struct.unpack(">dB", plain[:9])
            out.append((ts, off, kind))
            i += 1
    if len(_index_cache) > 50:
        _index_cache.clear()
    _index_cache[row["id"]] = (mtime, out)
    return out


def frame_at(row: dict, i: int) -> tuple[bytes, str]:
    idx = frame_index(row)
    if not 0 <= i < len(idx):
        raise ValueError("frame tidak ada")
    path = _file(row, "frames_file")
    with open(path, "rb") as f:
        f.seek(idx[i][1])
        n = struct.unpack(">I", f.read(4))[0]
        plain = secure_store.open_sealed(f.read(n), _aad(row["session_id"], row["id"], "f", i))
    return plain[9:], MIME.get(plain[8], "image/jpeg")


# ── building the playable recording ─────────────────────────────────────────
def _jpeg_size(data: bytes) -> tuple[int, int]:
    i = 2
    while i + 9 < len(data):
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            h, w = struct.unpack(">HH", data[i + 5:i + 9])
            return w, h
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        i += 2 + struct.unpack(">H", data[i + 2:i + 4])[0]
    return 0, 0


MAX_DIM = 4096          # CAKRA-40 M6: width and height of a frame the encoder accepts
MAX_PX_PER_BYTE = 6000  # no real PNG/JPEG packs more pixels into a byte than this


def _image_size(kind: int, data: bytes) -> tuple[int, int]:
    """Size from the image header, (0, 0) when it is missing or cannot be true. The
    header is written by the agent, so it decides nothing until it passes."""
    try:
        if kind == KIND_PNG and len(data) > 24:
            w, h = struct.unpack(">II", data[16:24])
        else:
            w, h = _jpeg_size(data)
    except (struct.error, IndexError):
        return 0, 0
    if not (0 < w <= MAX_DIM and 0 < h <= MAX_DIM):
        return 0, 0
    if w * h > 1_000_000 and w * h > MAX_PX_PER_BYTE * max(1, len(data)):
        return 0, 0
    return w, h


class _MediaWriter:
    """Seals the encoder output in CHUNK-sized pieces as it arrives."""

    def __init__(self, path: Path, sid: str, rid: str):
        self.path, self.sid, self.rid = path, sid, rid
        self.tmp = path.with_name(path.name + ".tmp")
        fd = os.open(str(self.tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        self.fh = os.fdopen(fd, "wb")
        self.fh.write(MEDIA_MAGIC)
        self.buf = bytearray()
        self.index = 0
        self.plain = 0
        self.disk = len(MEDIA_MAGIC)

    def write(self, data: bytes) -> None:
        self.buf += data
        while len(self.buf) >= CHUNK:
            self._seal(bytes(self.buf[:CHUNK]))
            del self.buf[:CHUNK]

    def _seal(self, part: bytes) -> None:
        blob = secure_store.seal(part, _aad(self.sid, self.rid, "m", self.index))
        self.fh.write(struct.pack(">I", len(blob)) + blob)
        self.index += 1
        self.plain += len(part)
        self.disk += 4 + len(blob)

    def close(self) -> None:
        if self.buf:
            self._seal(bytes(self.buf))
            self.buf = bytearray()
        self.fh.flush()
        os.fsync(self.fh.fileno())
        self.fh.close()
        os.replace(self.tmp, self.path)

    def abort(self) -> None:
        try:
            self.fh.close()
        except OSError:
            pass
        self.tmp.unlink(missing_ok=True)


def _encode(row: dict, enc: dict, first: tuple, count: int, span: float) -> dict:
    """Pipe the frames into ffmpeg at a fixed rate (each frame is held until the
    next one arrived) and seal its output.  Plaintext never touches the disk."""
    sid, rid = row["session_id"], row["id"]
    fps = video_fps()
    w, h = _image_size(first[2], first[3])
    if not w:
        raise ValueError("ukuran gambar tidak masuk akal, video tidak dibuat")
    w, h = max(2, w - w % 2), max(2, h - h % 2)
    vf = ("scale=%d:%d:force_original_aspect_ratio=decrease,"
          "pad=%d:%d:(ow-iw)/2:(oh-ih)/2,format=yuv420p" % (w, h, w, h))
    cmd = [enc["path"], "-hide_banner", "-loglevel", "error", "-f", "image2pipe",
           "-framerate", str(fps), "-c:v", "png" if first[2] == KIND_PNG else "mjpeg",
           "-i", "pipe:0", "-an", "-vf", vf, "-threads", "1"]
    if enc["codec"] == "libx264":
        cmd += ["-c:v", "libx264", "-preset", "veryfast", "-crf", "28", "-g", str(fps * 10),
                "-movflags", "frag_keyframe+empty_moov+default_base_moof", "-f", "mp4",
                "pipe:1"]
    else:
        cmd += ["-c:v", "libvpx", "-deadline", "realtime", "-cpu-used", "8", "-b:v", "1M",
                "-f", "webm", "pipe:1"]
    media = _session_dir(sid) / ("rec_%s.media" % rid)
    out = _MediaWriter(media, sid, rid)
    cpu_limit = int(max(120.0, span * 3)) + 60

    def _limits():
        os.nice(10)
        try:  # CAKRA-40 M6: a bad frame cannot take the server's memory or CPU
            import resource
            mem = max(256, _env_int("REMOTE_RECORDING_FFMPEG_MEM_MB", 2048)) * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit, cpu_limit))
        except (ImportError, ValueError, OSError):
            pass

    kw = {"preexec_fn": _limits} if os.name == "posix" else {}
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, **kw)
    err = bytearray()
    failed: list = []

    def reader():
        try:
            while True:
                b = proc.stdout.read(65536)
                if not b:
                    return
                out.write(b)
        except Exception as exc:  # noqa: BLE001
            failed.append(exc)

    def errs():
        for line in proc.stderr:
            if len(err) < 4000:
                err.extend(line)

    threads = [threading.Thread(target=reader, daemon=True),
               threading.Thread(target=errs, daemon=True)]
    for t in threads:
        t.start()
    deadline = time.time() + max(120.0, span * 3)
    written = 0
    try:
        prev = None
        t0 = None
        k = 0
        for _i, ts, kind, data in iter_frames(row):
            if kind != first[2]:
                continue
            if prev is None:
                prev, t0 = (ts, data), ts
                continue
            while t0 + k / fps < ts:  # hold prev until this frame's time
                proc.stdin.write(prev[1])
                k += 1
                written += 1
            prev = (ts, data)
            if time.time() > deadline:
                raise TimeoutError("ffmpeg terlalu lama")
        if prev is not None:
            proc.stdin.write(prev[1])
            written += 1
        proc.stdin.close()
        proc.wait(timeout=max(5.0, deadline - time.time()))
        for t in threads:
            t.join(10)
        if proc.returncode != 0 or failed or out.index == 0 and not out.buf:
            raise RuntimeError("ffmpeg gagal: %s" % (bytes(err).decode("utf-8", "replace")[-300:]
                                                     or proc.returncode))
        out.close()
    except BaseException:
        try:
            proc.kill()
        except OSError:
            pass
        out.abort()
        raise
    _add_usage(out.disk)
    return {"media_file": media.name, "media_bytes": out.plain, "format": enc["format"],
            "width": w, "height": h, "video_frames": written}


def build(rid: str) -> dict:
    row = _row(rid)
    if not row or row.get("purged_at"):
        return {}
    first, count, last_ts, size = None, 0, 0.0, 0
    for _i, ts, kind, data in iter_frames(row):
        if first is None:
            first = (_i, ts, kind, data)
        count += 1
        last_ts = ts
    path = _file(row, "frames_file")
    size = path.stat().st_size if path and path.is_file() else 0
    if not count:
        if path:
            path.unlink(missing_ok=True)
            _add_usage(-size)
        with events.db() as c:
            c.execute("DELETE FROM remote_recordings WHERE id=?", (rid,))
        obs.log(_log, "recording_empty", recording_id=rid, session_id=row["session_id"])
        return {}
    span = max(0.0, last_ts - first[1])
    ended = row.get("ended_at") or last_ts
    upd = {"status": "ready", "frames": count, "frames_bytes": size, "format": "frames",
           "ended_at": max(float(ended), last_ts), "error": ""}
    w, h = _image_size(first[2], first[3])
    upd.update(width=w, height=h)
    enc = ffmpeg()
    if enc:
        try:
            upd.update(_encode(row, enc, first, count, span))
        except Exception as exc:  # noqa: BLE001 - the frames stay the recording
            upd["error"] = ("video gagal dibuat, rekaman tetap tersedia sebagai frame: %s"
                            % str(exc)[:200])
            obs.log(_log, "encode_failed", level="warning", recording_id=rid,
                    error=str(exc)[:300])
    if upd.get("media_file") and not keep_frames() and path:
        path.unlink(missing_ok=True)
        _add_usage(-size)
        upd["frames_file"] = ""
    upd.pop("video_frames", None)
    cols = sorted(upd)
    with events.db() as c:
        c.execute("UPDATE remote_recordings SET %s WHERE id=?" % ",".join(k + "=?" for k in cols),
                  (*[upd[k] for k in cols], rid))
    row = _row(rid) or {}
    info = {"recording_id": rid, "frames": count, "seconds": round(span, 1),
            "format": row.get("format"), "bytes": _disk_bytes(row)}
    _ev(row["session_id"], "recording_ready", info)
    _push(row["session_id"], {"state": "ready", **info})
    secure_audit.append("system", "REMOTE_RECORDING_READY",
                        {"session_id": row["session_id"], **info,
                         "stop_reason": row.get("stop_reason") or ""})
    obs.log(_log, "recording_ready", session_id=row["session_id"], **info)
    return row


def _disk_bytes(row: dict) -> int:
    total = 0
    for key in ("frames_file", "media_file"):
        p = _file(row, key)
        if p and p.is_file():
            total += p.stat().st_size
    return total


# ── serving ─────────────────────────────────────────────────────────────────
def media_ranges(row: dict, start: int, end: int):
    """Plaintext bytes start..end (inclusive) of the video, chunk by chunk."""
    path = _file(row, "media_file")
    sid, rid = row["session_id"], row["id"]
    over = 4 + len(secure_store.seal(b"", b"x"))
    first, last = start // CHUNK, end // CHUNK
    with open(path, "rb") as f:
        f.seek(len(MEDIA_MAGIC) + first * (CHUNK + over))
        for i in range(first, last + 1):
            n = struct.unpack(">I", f.read(4))[0]
            part = secure_store.open_sealed(f.read(n), _aad(sid, rid, "m", i))
            lo = start - i * CHUNK if i == first else 0
            hi = end - i * CHUNK + 1 if i == last else len(part)
            yield part[lo:hi]


PLAYER_HTML = """<!doctype html><meta charset="utf-8"><title>Rekaman %(title)s</title>
<style>body{background:#111;color:#ddd;font:14px sans-serif;margin:16px}img{max-width:100%%;
display:block;background:#000}</style><h3>%(title)s</h3><p>%(meta)s</p>
<div><button id=p>Putar</button> <input id=s type=range min=0 value=0 style="width:60%%">
<span id=t></span></div><img id=i><script>
var F=%(frames)s,i=0,on=false,tm=null,img=document.getElementById('i'),s=document.getElementById('s');
s.max=F.length-1;function show(n){i=n;img.src=F[n][1];s.value=n;
document.getElementById('t').textContent=(n+1)+'/'+F.length+' · '+((F[n][0]-F[0][0])).toFixed(1)+' dtk';}
function step(){if(!on)return;if(i>=F.length-1){on=false;p.textContent='Putar';return;}
var d=(F[i+1][0]-F[i][0])*1000;show(i+1);tm=setTimeout(step,Math.min(5000,Math.max(30,d)));}
var p=document.getElementById('p');p.onclick=function(){on=!on;p.textContent=on?'Jeda':'Putar';
if(on){if(i>=F.length-1)show(0);step();}else clearTimeout(tm);};s.oninput=function(){show(+s.value);};
if(F.length)show(0);</script>"""


class _Sink(io.RawIOBase):
    """Write-only, non-seekable buffer for streaming a zip."""

    def __init__(self):
        self.buf = bytearray()

    def writable(self) -> bool:
        return True

    def write(self, b) -> int:
        self.buf += b
        return len(b)

    def take(self) -> bytes:
        out = bytes(self.buf)
        self.buf.clear()
        return out


def iter_zip(row: dict, meta: dict):
    """Frames as images plus player.html, streamed (no temp file)."""
    sink = _Sink()
    frames = []
    with zipfile.ZipFile(sink, "w", zipfile.ZIP_STORED) as z:
        for i, ts, kind, data in iter_frames(row):
            name = "frames/%06d.%s" % (i, "png" if kind == KIND_PNG else "jpg")
            z.writestr(name, data)
            frames.append([round(ts, 3), name])
            yield sink.take()
        html = PLAYER_HTML % {
            "title": html_mod.escape("%s %s" % (meta.get("host") or "", meta.get("started") or "")),
            "meta": html_mod.escape(" · ".join("%s: %s" % (k, v) for k, v in meta.items()
                                               if v not in (None, ""))),
            "frames": json.dumps(frames)}
        z.writestr("player.html", html)
        z.writestr("info.json", json.dumps(meta, ensure_ascii=False, indent=1))
    yield sink.take()


# ── listing ────────────────────────────────────────────────────────────────
def listing(tenant: str | None, limit: int = 100) -> list[dict]:
    """Sessions with recordings or snapshots, newest first."""
    w, args = ("AND s.tenant_id=? ", [tenant]) if tenant else ("", [])
    with events.db() as c:
        sessions = [dict(r) for r in c.execute(
            "SELECT s.id,s.ts,s.actor,s.actor_role,s.agent_id,s.host,s.purpose,s.status,"
            "s.consent_mode,s.consent_by,s.consent_at,s.terminated_at,s.tenant_id,"
            "s.artifacts_purged_at FROM remote_sessions s WHERE (EXISTS (SELECT 1 FROM "
            "remote_recordings r WHERE r.session_id=s.id) OR EXISTS (SELECT 1 FROM "
            "session_events e WHERE e.session_id=s.id AND e.kind='snapshot')) %s"
            "ORDER BY s.ts DESC LIMIT ?" % w, [*args, max(1, min(int(limit), 500))]).fetchall()]
        if not sessions:
            return []
        ids = [s["id"] for s in sessions]
        q = ",".join("?" * len(ids))
        recs = [dict(r) for r in c.execute(
            "SELECT * FROM remote_recordings WHERE session_id IN (%s) ORDER BY started_at"
            % q, ids).fetchall()]
        snaps = [dict(r) for r in c.execute(
            "SELECT id,session_id,ts,payload_json FROM session_events WHERE session_id IN "
            "(%s) AND kind='snapshot' ORDER BY seq" % q, ids).fetchall()]
    by = {s["id"]: s for s in sessions}
    for s in sessions:
        s["recordings"], s["snapshots"] = [], []
    for r in recs:
        by[r["session_id"]]["recordings"].append(public(r))
    for e in snaps:
        try:
            p = json.loads(e["payload_json"] or "{}")
        except ValueError:
            p = {}
        by[e["session_id"]]["snapshots"].append({
            "event_id": e["id"], "ts": e["ts"], "bytes": p.get("bytes") or 0,
            "mime": p.get("mime") or "image/png", "available": bool(p.get("artifact")),
            "url": "/api/dlp/remote/sessions/%s/artifacts/%d" % (e["session_id"], e["id"])})
    return sessions


def public(r: dict) -> dict:
    live = r["status"] == "recording"
    with _lock:
        seg = next((s for s in _open.values() if s.rid == r["id"]), None)
    frames = seg.frames if seg else r["frames"]
    end = (seg.last_ts if seg else r.get("ended_at")) or r["started_at"]
    return {"id": r["id"], "session_id": r["session_id"], "status": r["status"],
            "started_at": r["started_at"], "ended_at": r.get("ended_at"),
            "seconds": round(max(0.0, float(end) - float(r["started_at"])), 1),
            "frames": frames, "dropped": seg.dropped if seg else r["dropped"],
            "bytes": _disk_bytes(r), "format": r.get("format") or "",
            "width": r.get("width") or 0, "height": r.get("height") or 0,
            "stop_reason": r.get("stop_reason") or "", "error": r.get("error") or "",
            "purged": bool(r.get("purged_at")), "live": live,
            "playable": r["status"] == "ready" and not r.get("purged_at")}


def mark_purged(sid: str, now: float) -> int:
    """Retention removed the session's files (purge_artifacts)."""
    with events.db() as c:
        n = c.execute("UPDATE remote_recordings SET purged_at=?,frames_file='',media_file='' "
                      "WHERE session_id=? AND purged_at IS NULL", (now, sid)).rowcount
    return n


_viewed: dict[tuple, float] = {}
VIEW_AUDIT_WINDOW = 60.0


def audit_access(actor: str, action: str, detail: dict, dedupe: str = "") -> bool:
    """REMOTE_RECORDING_VIEWED / _DOWNLOADED etc. A player that fetches many
    ranges or frames for one viewing is logged once per VIEW_AUDIT_WINDOW."""
    if dedupe:
        key = (actor, action, dedupe)
        now = time.time()
        with _lock:
            if now - _viewed.get(key, 0.0) < VIEW_AUDIT_WINDOW:
                return False
            if len(_viewed) > 5000:
                _viewed.clear()
            _viewed[key] = now
    secure_audit.append(actor, action, detail)
    return True
