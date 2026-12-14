"""CAKRA-30: recordings of Live Desktop (server side).

Run from the project root:
    python3 -m server.core.tests.test_remote_recording
"""
from __future__ import annotations

import base64
import io
import json
import os
import shutil
import subprocess
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time
import zipfile
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-recording-test-")
os.environ["ENABLE_REMOTE_ASSIST"] = "true"
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"  # auth on: roles count
os.environ["REMOTE_RECORDING_IDLE_SECONDS"] = "3"
os.environ.pop("REMOTE_RECORDING_ROLES", None)
os.environ.pop("REMOTE_RECORDING_QUOTA_MB", None)
os.environ["REMOTE_RECORDING_MIN_FREE_MB"] = "0"  # small test disks; see the low-disk test

from server.core import (auth, events, remote_assist, remote_recording as rec,  # noqa: E402
                         secure_audit, secure_store, tenancy)

PW = "Rahasia#2026x"
FAKE_JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 64


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    remote_assist.init_db()
    tenancy.create_tenant("acme")
    rec.start()


def _jpegs(n: int) -> list[bytes]:
    """Made-up test pictures (ffmpeg test pattern); fake JPEGs without ffmpeg."""
    ff = shutil.which("ffmpeg")
    if not ff:
        return [FAKE_JPEG + bytes([i % 256]) * 16 for i in range(n)]
    d = Path(tmpdir(prefix="rec-jpg-"))
    subprocess.run([ff, "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i",
                    "testsrc=size=320x200:rate=5", "-frames:v", str(n), "-q:v", "5",
                    str(d / "%03d.jpg")], check=True, timeout=60)
    out = [p.read_bytes() for p in sorted(d.glob("*.jpg"))]
    shutil.rmtree(d, ignore_errors=True)
    return out


IMGS: list[bytes] = []


def _imgs() -> list[bytes]:
    if not IMGS:
        IMGS.extend(_jpegs(12))
    return IMGS


def _client():
    from starlette.testclient import TestClient
    from server import app as appmod
    return TestClient(appmod.app)


def _head(role: str, tenant: str = "") -> dict:
    name = "rec-%s-%s" % (role, tenant or "default")
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant=tenant)
    return {"Authorization": "Bearer "
            + auth.create_session(auth.get_user_by_username(name))["token"]}


def _session(agent: str, tenant: str = "default", notice: bool = True,
             mode: str = "ask") -> str:
    remote_assist.provision_agent(agent, "PC-" + agent, "admin", tenant)
    sid = remote_assist.create_session("rec-op", agent, "cek printer kantor", tenant)["id"]
    if mode == "direct":
        with events.db() as c:
            c.execute("UPDATE remote_sessions SET consent_mode='direct' WHERE id=?", (sid,))
        remote_assist.consent(sid, "accept", "siti", "direct", True, recording_notice=notice)
    else:
        remote_assist.consent(sid, "accept", "siti", recording_notice=notice)
    return sid


def _frames(sid: str, n: int, gap: float = 0.0) -> None:
    imgs = _imgs()
    for i in range(n):
        remote_assist.agent_result(sid, "", "frame",
                                   data_b64=base64.b64encode(imgs[i % len(imgs)]).decode())
        if gap:
            time.sleep(gap)


def _recs(sid: str) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM remote_recordings WHERE session_id=? ORDER BY started_at",
            (sid,)).fetchall()]


def _kinds(sid: str) -> list[str]:
    with events.db() as c:
        return [r[0] for r in c.execute(
            "SELECT kind FROM session_events WHERE session_id=? ORDER BY seq", (sid,))]


def _audit(action: str) -> list[dict]:
    return [a for a in secure_audit.list_log(2000) if a["action"] == action]


def _built(sid: str, reason: str = "live_stopped") -> dict:
    assert rec.finish(sid, reason), "no open stretch"
    assert rec.flush(120), "builder did not finish"
    rows = _recs(sid)
    assert rows and rows[-1]["status"] == "ready", rows
    return rows[-1]


# ── what is recorded ───────────────────────────────────────────────────────
def test_frames_stored_encrypted_for_active_session() -> None:
    sid = _session("rec-a")
    _frames(sid, 5, 0.05)
    assert rec.is_recording(sid)
    rec.flush()
    row = _recs(sid)[0]
    path = remote_assist.ARTIFACT_DIR / sid / row["frames_file"]
    blob = path.read_bytes()
    assert blob.startswith(rec.FRAMES_MAGIC)
    for img in _imgs()[:5]:
        assert img[20:60] not in blob  # no image data in clear
    got = [d for _i, _ts, _k, d in rec.iter_frames(row)]
    assert got == _imgs()[:5]
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    # another key cannot read it
    real = secure_store._KEY
    try:
        from nacl.secret import SecretBox
        secure_store._KEY = os.urandom(SecretBox.KEY_SIZE)
        assert list(rec.iter_frames(row)) == []
    finally:
        secure_store._KEY = real
    _built(sid)
    assert "recording_started" in _kinds(sid) and "recording_ready" in _kinds(sid)


def test_no_recording_without_notice_or_outside_active_session() -> None:
    sid = _session("rec-b", notice=False)  # agent 2.3.0 did not tell the employee
    _frames(sid, 3)
    assert not _recs(sid) and not rec.is_recording(sid)
    assert "recording_unavailable" in _kinds(sid)
    # pending: the agent result is refused before anything is stored
    remote_assist.provision_agent("rec-c", "PC-rec-c", "admin")
    sid2 = remote_assist.create_session("rec-op2", "rec-c", "x", "default")["id"]
    try:
        _frames(sid2, 1)
        raise AssertionError("frame accepted for pending session")
    except ValueError:
        pass
    assert not _recs(sid2)
    # the eligibility rules on their own
    assert rec.eligible({"status": "pending_consent", "recording_notice": 1})
    assert rec.eligible({"status": "active", "consent_mode": "direct", "recording_notice": 1,
                         "consent_at": 1})  # direct without bar confirmation
    assert rec.eligible({"status": "active", "consent_mode": "ask", "recording_notice": 1})
    assert not rec.eligible({"status": "active", "consent_mode": "direct", "indicator_at": 1,
                             "recording_notice": 1})
    # after terminate nothing more
    sid3 = _session("rec-d")
    remote_assist.terminate(sid3, "rec-op")
    try:
        _frames(sid3, 1)
        raise AssertionError("frame accepted after terminate")
    except ValueError:
        pass
    assert not _recs(sid3)


def test_direct_session_is_recorded() -> None:
    sid = _session("rec-e", mode="direct")
    _frames(sid, 3)
    row = _built(sid)
    assert row["frames"] == 3


# ── building the recording ─────────────────────────────────────────────────
def test_video_built_after_live_stop() -> None:
    if not rec.ffmpeg():
        print("SKIP test_video_built_after_live_stop (no ffmpeg)")
        return
    sid = _session("rec-f")
    _frames(sid, 8, 0.1)
    row = _built(sid)
    assert row["format"] == "mp4" and row["media_bytes"] > 0, row
    assert not row["frames_file"]  # frames dropped once the video exists
    data = b"".join(rec.media_ranges(row, 0, row["media_bytes"] - 1))
    assert data[4:8] == b"ftyp", data[:16]
    raw = (remote_assist.ARTIFACT_DIR / sid / row["media_file"]).read_bytes()
    assert b"ftyp" not in raw[:4096]
    pub = rec.public(row)
    assert pub["playable"] and pub["seconds"] >= 0.5 and pub["bytes"] > 0


def test_frames_recording_without_ffmpeg() -> None:
    old = rec._ffmpeg_probe
    rec._ffmpeg_probe = {}
    try:
        sid = _session("rec-g")
        _frames(sid, 4, 0.05)
        row = _built(sid)
        assert row["format"] == "frames" and row["frames"] == 4 and not row["media_file"]
        assert len(rec.frame_index(row)) == 4
        img, mime = rec.frame_at(row, 2)
        assert img == _imgs()[2] and mime == "image/jpeg"
    finally:
        rec._ffmpeg_probe = old


def test_recording_after_agent_disconnect_idle() -> None:
    sid = _session("rec-h")
    _frames(sid, 3)
    assert rec.is_recording(sid)
    rec.tick(time.time() + 1)
    assert rec.is_recording(sid)  # not idle yet
    rec.tick(time.time() + rec.idle_seconds() + 1)  # agent gone: no frames any more
    assert not rec.is_recording(sid)
    rec.flush(120)
    row = _recs(sid)[0]
    assert row["status"] == "ready" and row["stop_reason"] == "idle", row
    assert remote_assist.get_session(sid)["status"] == "active"  # session goes on


def test_recording_after_server_restart() -> None:
    old = rec._ffmpeg_probe
    rec._ffmpeg_probe = {}
    try:
        sid = _session("rec-i")
        _frames(sid, 4)
        rec.flush()
        # the process dies: memory gone, row still "recording", a torn last record
        with rec._lock:
            seg = rec._open.pop(sid)
        seg.fh.close()
        seg.done = True
        with open(seg.path, "ab") as f:
            f.write(b"\x00\x00\x10\x00" + b"partial")
        assert rec.recover() == 1
        rec.flush(60)
        row = _recs(sid)[0]
        assert row["status"] == "ready" and row["frames"] == 4, row
        assert row["stop_reason"] == "server_restart"
    finally:
        rec._ffmpeg_probe = old


def test_session_close_finishes_recording() -> None:
    sid = _session("rec-j")
    _frames(sid, 2)
    remote_assist.terminate(sid, "rec-op")
    rec.flush(120)
    row = _recs(sid)[0]
    assert row["status"] == "ready" and row["stop_reason"] == "session_terminated", row


def test_live_stop_endpoint_and_snapshots_stay() -> None:
    c = _client()
    h = _head("investigator")
    remote_assist.provision_agent("rec-k", "PC-rec-k", "admin")
    sid = remote_assist.create_session("rec-investigator-default", "rec-k", "x",
                                       "default", role="investigator")["id"]
    remote_assist.consent(sid, "accept", "siti", recording_notice=True)
    cmd = remote_assist.command(sid, "snapshot", "rec-investigator-default")
    remote_assist.agent_result(sid, cmd["cmd_id"], "snapshot",
                               data_b64=base64.b64encode(_imgs()[0]).decode())
    _frames(sid, 2)
    r = c.post("/api/dlp/remote/sessions/%s/live/stop" % sid, headers=h)
    assert r.status_code == 200 and r.json()["recorded"] is True, r.text
    rec.flush(120)
    lst = c.get("/api/dlp/remote/recordings", headers=h).json()
    s = next(x for x in lst["sessions"] if x["id"] == sid)
    assert len(s["recordings"]) == 1 and len(s["snapshots"]) == 1, s
    assert s["consent_by"] == "siti" and s["purpose"] == "x" and s["host"] == "PC-rec-k"
    assert lst["storage"]["used_bytes"] > 0


# ── access ─────────────────────────────────────────────────────────────────
def test_roles_and_tenants() -> None:
    c = _client()
    sid = _session("rec-l")
    _frames(sid, 3)
    row = _built(sid)
    rid = row["id"]
    sid2 = _session("rec-m", tenant="acme")
    _frames(sid2, 2)
    row2 = _built(sid2)
    ok = _head("investigator")
    sup = {"Authorization": "Bearer " + auth.create_session(
        auth.get_user_by_username("admin"))["token"]}
    play = "/api/dlp/remote/recordings/%s/" % rid + ("media" if row["media_file"] else "frames")
    for h in (ok, sup):
        assert c.get("/api/dlp/remote/recordings", headers=h).status_code == 200
        assert c.get(play, headers=h).status_code in (200, 206)
        assert c.get("/api/dlp/remote/recordings/%s/download" % rid, headers=h).status_code == 200
    for role in ("admin", "operator", "supervisor", "auditor", "user"):
        h = _head(role)
        assert c.get("/api/dlp/remote/recordings", headers=h).status_code == 403, role
        assert c.get(play, headers=h).status_code == 403, role
        assert c.get("/api/dlp/remote/recordings/%s/download" % rid,
                     headers=h).status_code == 403, role
    # an analyst of tenant acme sees only acme
    other = _head("investigator", "acme")
    ids = [s["id"] for s in c.get("/api/dlp/remote/recordings", headers=other).json()["sessions"]]
    assert sid2 in ids and sid not in ids
    for path in ("media", "frames", "download", "frames/0"):
        r = c.get("/api/dlp/remote/recordings/%s/%s" % (rid, path), headers=other)
        assert r.status_code == 404, (path, r.status_code)
    own = "/api/dlp/remote/recordings/%s/download" % row2["id"]
    assert c.get(own, headers=other).status_code == 200
    # without login
    assert c.get("/api/dlp/remote/recordings").status_code == 401
    # the setting: admin allowed, investigator no longer
    os.environ["REMOTE_RECORDING_ROLES"] = "superadmin,admin"
    try:
        assert c.get("/api/dlp/remote/recordings", headers=_head("admin")).status_code == 200
        assert c.get("/api/dlp/remote/recordings", headers=ok).status_code == 403
    finally:
        os.environ.pop("REMOTE_RECORDING_ROLES", None)
    assert rec.allowed_roles() == ("superadmin", "investigator")


def test_views_and_downloads_audited() -> None:
    c = _client()
    sid = _session("rec-n")
    _frames(sid, 3)
    row = _built(sid)
    h = _head("investigator")
    v0, d0 = len(_audit("REMOTE_RECORDING_VIEWED")), len(_audit("REMOTE_RECORDING_DOWNLOADED"))
    if row["media_file"]:
        r = c.get("/api/dlp/remote/recordings/%s/media" % row["id"],
                  headers={**h, "Range": "bytes=0-99"})
        assert r.status_code == 206 and len(r.content) == 100, r.status_code
        full = c.get("/api/dlp/remote/recordings/%s/media" % row["id"], headers=h).content
        assert full[:100] == r.content and len(full) == row["media_bytes"]
        mid = c.get("/api/dlp/remote/recordings/%s/media" % row["id"],
                    headers={**h, "Range": "bytes=%d-" % (len(full) // 2)})
        assert mid.status_code == 206 and mid.content == full[len(full) // 2:]
        dl = c.get("/api/dlp/remote/recordings/%s/download" % row["id"], headers=h)
        assert dl.content == full and "attachment" in dl.headers["content-disposition"]
    else:
        c.get("/api/dlp/remote/recordings/%s/frames" % row["id"], headers=h)
        c.get("/api/dlp/remote/recordings/%s/download" % row["id"], headers=h)
    v = _audit("REMOTE_RECORDING_VIEWED")
    d = _audit("REMOTE_RECORDING_DOWNLOADED")
    assert len(v) == v0 + 1, "one viewing, one entry (ranges are the same viewing)"
    assert len(d) == d0 + 1
    det = d[0]["detail"] if isinstance(d[0]["detail"], dict) else json.loads(d[0]["detail"])
    assert det["recording_id"] == row["id"] and det["session_id"] == sid
    assert d[0]["actor"] == "rec-investigator-default"
    # a second download is logged again
    c.get("/api/dlp/remote/recordings/%s/download" % row["id"], headers=h)
    assert len(_audit("REMOTE_RECORDING_DOWNLOADED")) == d0 + 2
    # snapshots too
    cmd = remote_assist.command(sid, "snapshot", "rec-op")
    remote_assist.agent_result(sid, cmd["cmd_id"], "snapshot",
                               data_b64=base64.b64encode(_imgs()[0]).decode())
    sup = {"Authorization": "Bearer " + auth.create_session(
        auth.get_user_by_username("admin"))["token"]}
    lst = c.get("/api/dlp/remote/recordings", headers=sup).json()
    snap = next(x for x in lst["sessions"] if x["id"] == sid)["snapshots"][0]
    a0 = len(_audit("REMOTE_ARTIFACT_DOWNLOADED"))
    r = c.get(snap["url"] + "?download=1", headers=sup)
    assert r.status_code == 200 and r.content == _imgs()[0]
    assert "attachment" in r.headers["content-disposition"]
    assert len(_audit("REMOTE_ARTIFACT_DOWNLOADED")) == a0 + 1
    assert c.get(snap["url"], headers=sup).status_code == 200
    assert _audit("REMOTE_ARTIFACT_VIEWED")


def test_zip_download_has_frames_and_player() -> None:
    old = rec._ffmpeg_probe
    rec._ffmpeg_probe = {}
    try:
        sid = _session("rec-o")
        _frames(sid, 3)
        row = _built(sid)
    finally:
        rec._ffmpeg_probe = old
    r = _client().get("/api/dlp/remote/recordings/%s/download" % row["id"],
                      headers=_head("investigator"))
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(r.content))
    names = z.namelist()
    assert "player.html" in names and "info.json" in names
    assert [z.read(n) for n in names if n.startswith("frames/")] == _imgs()[:3]
    info = json.loads(z.read("info.json"))
    assert info["operator"] == "rec-op" and info["pengguna"] == "siti"


# ── quota ──────────────────────────────────────────────────────────────────
def test_quota_stops_recording_not_the_session() -> None:
    rec.rescan_usage()
    os.environ["REMOTE_RECORDING_QUOTA_MB"] = "1"
    with rec._lock:
        rec._usage["bytes"] = max(rec._usage["bytes"], 2 * 1024 * 1024)  # quota used up
    try:
        sid = _session("rec-p")
        _frames(sid, 1)  # over the quota already: never starts
        assert not rec.is_recording(sid) and not _recs(sid)
        assert "recording_stopped" in _kinds(sid)
        st = rec.session_status(sid)
        assert st["stopped_reason"].startswith("kuota") and st["storage_full"], st
        assert rec.storage()["full"] and rec.storage()["warn"]
        assert remote_assist.get_session(sid)["status"] == "active"
        out = remote_assist.command(sid, "frame", "rec-op")  # live view keeps working
        assert out["ok"]
        _frames(sid, 2)  # same stretch: no new event per frame
        assert _kinds(sid).count("recording_stopped") == 1
        assert _audit("REMOTE_RECORDING_STOPPED")
    finally:
        os.environ.pop("REMOTE_RECORDING_QUOTA_MB", None)
    # quota hit in the middle of a stretch: what is on disk becomes the recording
    sid = _session("rec-q")
    _frames(sid, 2)
    rec.flush()
    used = rec.storage()["used_bytes"]
    os.environ["REMOTE_RECORDING_QUOTA_MB"] = str(used // (1024 * 1024) + 1)
    with rec._lock:
        rec._usage["bytes"] = int(os.environ["REMOTE_RECORDING_QUOTA_MB"]) * 1024 * 1024 - 10
    try:
        _frames(sid, 1)
        assert not rec.is_recording(sid)
        rec.flush(120)
        row = _recs(sid)[0]
        assert row["status"] == "ready" and row["stop_reason"].startswith("kuota"), row
        assert remote_assist.get_session(sid)["status"] == "active"
    finally:
        os.environ.pop("REMOTE_RECORDING_QUOTA_MB", None)
        rec.rescan_usage()


def test_low_disk_stops_recording() -> None:
    sid = _session("rec-u")
    free = rec._disk_free() or 0
    os.environ["REMOTE_RECORDING_MIN_FREE_MB"] = str(free // (1024 * 1024) + 100)
    with rec._lock:
        rec._usage["disk_at"] = 0.0
    try:
        _frames(sid, 1)
        st = rec.session_status(sid)
        assert not st["on"] and st["stopped_reason"].startswith("disk server"), st
        assert rec.storage()["low_disk"] and rec.storage()["full"]
        assert remote_assist.get_session(sid)["status"] == "active"
    finally:
        os.environ["REMOTE_RECORDING_MIN_FREE_MB"] = "0"
        with rec._lock:
            rec._usage["disk_at"] = 0.0


def test_full_queue_drops_frames_instead_of_waiting() -> None:
    sid = _session("rec-r")
    old = rec.QUEUE_MAX_FRAMES
    rec.QUEUE_MAX_FRAMES = 0
    try:
        t0 = time.perf_counter()
        _frames(sid, 20)
        took = time.perf_counter() - t0
    finally:
        rec.QUEUE_MAX_FRAMES = old
    with rec._lock:
        seg = rec._open[sid]
    assert seg.dropped == 20 and seg.frames == 0
    assert took < 5, took
    rec.finish(sid, "live_stopped")
    rec.flush(60)
    assert not _recs(sid)  # an empty stretch leaves nothing behind


def test_retention_removes_recordings() -> None:
    sid = _session("rec-s")
    _frames(sid, 2)
    row = _built(sid)
    remote_assist.terminate(sid, "rec-op")
    rec.flush(60)
    with events.db() as c:
        c.execute("UPDATE remote_sessions SET terminated_at=? WHERE id=?",
                  (time.time() - 200 * 86400, sid))
    assert remote_assist.artifact_retention_days() == 180
    remote_assist.purge_artifacts()
    after = _recs(sid)[0]
    assert after["purged_at"] and not (remote_assist.ARTIFACT_DIR / sid).exists()
    r = _client().get("/api/dlp/remote/recordings/%s/download" % row["id"],
                      headers=_head("investigator"))
    assert r.status_code == 410


def test_session_view_reports_recording_state() -> None:
    sid = _session("rec-t")
    _frames(sid, 1)
    v = remote_assist.session_view(sid)
    assert v["recording"]["on"] and v["recording"]["recording_id"]
    rec.finish(sid, "live_stopped")
    rec.flush(60)
    assert not remote_assist.session_view(sid)["recording"]["on"]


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
            import traceback
            traceback.print_exc()
            print("ERROR", name, "->", type(exc).__name__, exc)
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
