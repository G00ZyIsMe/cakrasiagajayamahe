"""CAKRA-31: backup export of a period into a password-protected zip.

Run from the project root:
    PYTHONPATH=. python3 server/core/tests/test_cakra31_backup_export.py
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import time
try:
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="cakra31-export-test-")
os.environ["ENABLE_REMOTE_ASSIST"] = "true"
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ["REMOTE_RECORDING_IDLE_SECONDS"] = "3"
os.environ["REMOTE_RECORDING_MIN_FREE_MB"] = "0"
os.environ.pop("REMOTE_RECORDING_ROLES", None)
os.environ.pop("BACKUP_EXPORT_ROLES", None)

from server.core import (auth, backup_export as bx, events, pam_access,  # noqa: E402
                         remote_assist, remote_recording as rec, secure_audit, secure_store,
                         tenancy, zip_aes)

PW = "Rahasia#2026x"
ZPW = "aground-driver-idealism-palpitate-sacred-unburned"  # CAKRA-84: strong (6 words)
SNAP = b"\x89PNG\r\n\x1a\n" + b"SNAPSHOT-PLAINTEXT-MARKER" * 40
CHAT = "Halo, ini pesan chat rahasia CHAT-MARKER-7781"
PAM_OUT = "PAM-TERMINAL-OUTPUT-MARKER"
JPEG = b"\xff\xd8\xff\xe0" + b"FRAME-PLAINTEXT-MARKER" * 30
DAY = 86400


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    remote_assist.init_db()
    pam_access.init_db()
    bx.init_db()
    tenancy.create_tenant("acme")
    rec.start()


def _client():
    from starlette.testclient import TestClient
    from server import app as appmod
    return TestClient(appmod.app)


def _head(role: str, tenant: str = "") -> dict:
    name = "bx-%s-%s" % (role, tenant or "default")
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant=tenant)
    return {"Authorization": "Bearer "
            + auth.create_session(auth.get_user_by_username(name))["token"]}


def _artifact(sid: str, kind: str, raw: bytes, **payload) -> int:
    art = secure_store.write_artifact(remote_assist._artifact_path(sid, kind), raw,
                                      aad=sid.encode())
    remote_assist._event(sid, kind, "bx-op", {"artifact": str(art["path"]),
                                              "sha256": art["sha256"], **payload})
    with events.db() as c:
        return c.execute("SELECT MAX(id) FROM session_events WHERE session_id=?",
                         (sid,)).fetchone()[0]


def _session(agent: str, tenant: str = "default", days_ago: float = 0) -> str:
    remote_assist.provision_agent(agent, "PC-" + agent, "admin", tenant)
    sid = remote_assist.create_session("bx-op", agent, "cek printer", tenant)["id"]
    remote_assist.consent(sid, "accept", "siti", recording_notice=True)
    _artifact(sid, "snapshot", SNAP, bytes=len(SNAP), mime="image/png")
    _artifact(sid, "chat", CHAT.encode(), chars=len(CHAT))
    for _ in range(4):
        remote_assist.agent_result(sid, "", "frame", data_b64=base64.b64encode(JPEG).decode())
    assert rec.finish(sid, "live_stopped") and rec.flush(120)
    remote_assist.terminate(sid, "bx-op")
    if days_ago:
        back = days_ago * DAY
        with events.db(write=True) as c:
            c.execute("UPDATE remote_sessions SET ts=ts-? WHERE id=?", (back, sid))
    return sid


def _pam_session(tenant: str = "default") -> int:
    now = time.time()
    with events.db(write=True) as c:
        sid = int(c.execute("INSERT INTO pam_sessions(tenant_id,request_id,target_id,user_id,"
                            "username,started_at,ended_at) VALUES(?,?,?,?,?,?,?)",
                            (tenant, 1, 1, 1, "budi", now, now + 5)).lastrowid)
    r = pam_access.Recorder(sid, 80, 24, {"title": "test"})
    r.event("o", ("$ whoami\r\n%s\r\n" % PAM_OUT).encode())
    r.close()
    return sid


STATE: dict = {}


def _setup() -> None:
    if STATE:
        return
    STATE["sid"] = _session("bx-a")
    STATE["old"] = _session("bx-old", days_ago=40)
    STATE["acme"] = _session("bx-acme", tenant="acme")
    STATE["pam"] = _pam_session()
    STATE["today"] = time.strftime("%Y-%m-%d")
    STATE["week"] = time.strftime("%Y-%m-%d", time.localtime(time.time() - 7 * DAY))


def _start(head: dict, **body):
    data = {"from": STATE["week"], "to": STATE["today"], "password": ZPW, **body}
    return _client().post("/api/backup/exports", headers=head, json=data)


def _wait(eid: str, head: dict, timeout: float = 60) -> dict:
    end = time.time() + timeout
    while time.time() < end:
        r = _client().get("/api/backup/exports/%s" % eid, headers=head)
        assert r.status_code == 200, r.text
        x = r.json()["export"]
        if x["status"] != "running":
            return x
        time.sleep(0.2)
    raise AssertionError("export did not finish")


def _export(head: dict, **body) -> tuple[dict, Path]:
    r = _start(head, **body)
    assert r.status_code == 200, r.text
    x = _wait(r.json()["export"]["id"], head)
    assert x["status"] == "ready", x
    return x, bx._file(x["id"])


def _audit(action: str) -> list[dict]:
    return [a for a in secure_audit.list_log(1000) if a["action"] == action]


# ── unit checks ─────────────────────────────────────────────────────────────
def test_password_policy() -> None:
    assert bx.password_problem("") and bx.password_problem(None)
    assert "12" in bx.password_problem("Pendek#1")
    assert bx.password_problem("a" * 20)  # one character over and over
    assert bx.password_problem(" Spasi-di-depan-12")
    assert bx.password_problem("Kata-sandi-é-aksen")
    assert bx.password_problem("x" * 129)
    assert bx.password_problem(ZPW) == ""
    # CAKRA-84 (N13): long enough is not enough any more
    for weak in ("abcd efgh ijkl", "Password1234", "cakrasiaga2026", "Cadangan-Triwulan-2026!",
                 "P@ssw0rd12345678", "qwertyuiop123456"):
        assert bx.password_problem(weak), weak
    assert "acme" in bx.password_problem("Gudang-acme-Rahasia-99!", ("acme",))


def test_parse_range() -> None:
    t0, t1 = bx.parse_range("2026-10-01", "2026-12-31")
    assert t1 - t0 >= 91 * DAY and time.localtime(t0).tm_hour == 0
    for a, b in (("2026-12-31", "2026-10-01"), ("x", "2026-10-01"), ("2024-01-01", "2026-01-01"),
                 ("2999-01-01", "2999-01-02")):
        try:
            bx.parse_range(a, b)
            raise AssertionError("accepted %s..%s" % (a, b))
        except ValueError:
            pass


def test_zip_aes_roundtrip_and_wrong_password() -> None:
    p = Path(tmpdir(prefix="bx-zip-")) / "t.zip"
    big = os.urandom(200_000) + b"z" * 300_000
    with open(p, "w+b") as f:
        w = zip_aes.AesZipWriter(f, b"Benar-Sekali-123")
        w.add("a.txt", b"isi a")
        w.add_iter("b.bin", (big[i:i + 70000] for i in range(0, len(big), 70000)))
        w.add("kosong", b"")
        w.close()
    got = zip_aes.read_all(str(p), b"Benar-Sekali-123")
    assert got == {"a.txt": b"isi a", "b.bin": big, "kosong": b""}
    try:
        zip_aes.read_all(str(p), b"Salah-Sekali-123")
        raise AssertionError("opened with a wrong password")
    except zip_aes.BadPassword:
        pass
    raw = p.read_bytes()
    assert b"isi a" not in raw and big[:64] not in raw
    # an independent reader, when available (pip install pyzipper)
    try:
        if os.environ.get("CAKRA_PYZIPPER_PATH"):  # e.g. pip install --target /tmp/pyz pyzipper
            sys.path.append(os.environ["CAKRA_PYZIPPER_PATH"])
        import pyzipper
    except ImportError:
        print("  (pyzipper not installed: independent check skipped)")
        return
    with pyzipper.AESZipFile(p) as z:
        z.setpassword(b"Benar-Sekali-123")
        assert z.read("b.bin") == big and z.testzip() is None


# ── access ──────────────────────────────────────────────────────────────────
def test_authz() -> None:
    _setup()
    c = _client()
    assert c.get("/api/backup/exports").status_code == 401
    assert c.post("/api/backup/exports", json={}).status_code == 401
    for role in ("operator", "investigator", "auditor", "supervisor", "user"):
        h = _head(role)
        assert c.get("/api/backup/exports", headers=h).status_code == 403, role
        assert _start(h).status_code == 403, role
    # default: superadmin only (an export holds recordings admin may not watch)
    assert bx.allowed_roles() == ("superadmin",)
    r = c.get("/api/backup/exports", headers=_head("admin"))
    assert r.status_code == 200 and not r.json()["can_export"] and not r.json()["exports"]
    assert _start(_head("admin")).status_code == 403
    r = c.get("/api/backup/exports", headers=_head("superadmin"))
    assert r.status_code == 200 and r.json()["can_export"]
    # BACKUP_EXPORT_ROLES can widen it to admin
    os.environ["BACKUP_EXPORT_ROLES"] = "superadmin,admin"
    try:
        r = c.get("/api/backup/exports", headers=_head("admin"))
        assert r.status_code == 200 and r.json()["can_export"]
        os.environ["BACKUP_EXPORT_ROLES"] = "superadmin,operator"  # operator is ignored
        assert bx.allowed_roles() == ("superadmin",)
    finally:
        os.environ.pop("BACKUP_EXPORT_ROLES", None)


def test_password_rules_enforced_and_never_echoed() -> None:
    _setup()
    h = _head("superadmin")
    for bad in ("pendek", "a" * 30, 12345678901234, None):
        r = _start(h, password=bad)
        assert r.status_code == 400, (bad, r.status_code)
        if isinstance(bad, str):
            assert bad not in r.text
    r = _client().post("/api/backup/exports", headers=h, content=b"not json",
                       )
    assert r.status_code == 400
    r = _start(h, **{"from": "2026-13-01"})
    assert r.status_code == 400 and ZPW not in r.text


# ── the archive ─────────────────────────────────────────────────────────────
def test_export_contents_hashes_and_password() -> None:
    _setup()
    h = _head("superadmin")
    x, path = _export(h)
    assert x["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    try:
        zip_aes.read_all(str(path), b"bukan-kata-sandinya")
        raise AssertionError("archive opened without the password")
    except zip_aes.BadPassword:
        pass
    files = zip_aes.read_all(str(path), ZPW.encode())
    m = json.loads(files["manifest.json"])
    assert m["format"] == bx.FORMAT and m["created_by"] == "bx-superadmin-default"
    assert m["range"] == {"from": STATE["week"], "to": STATE["today"],
                          "from_epoch": m["range"]["from_epoch"],
                          "to_epoch_exclusive": m["range"]["to_epoch_exclusive"]}
    assert m["tenant"] == "default"
    listed = {f["path"]: f for f in m["files"]}
    assert set(listed) == set(files) - {"manifest.json"}, set(files) ^ set(listed)
    for name, data in files.items():
        if name != "manifest.json":
            assert hashlib.sha256(data).hexdigest() == listed[name]["sha256"], name
            assert len(data) == listed[name]["bytes"], name
    sid = STATE["sid"]
    snaps = [n for n in files if n.startswith("remote/%s/snapshot_" % sid)]
    assert len(snaps) == 1 and files[snaps[0]] == SNAP
    chats = [n for n in files if n.startswith("remote/%s/chat_" % sid)]
    assert files[chats[0]].decode() == CHAT
    recs = [n for n in files if n.startswith("remote/%s/rekaman_" % sid)]
    assert recs, sorted(files)
    if not rec.ffmpeg():
        assert any(n.endswith("player.html") for n in recs)
        assert sum(1 for n in recs if n.endswith(".jpg")) == 4
        assert files[[n for n in recs if n.endswith(".jpg")][0]] == JPEG
    cast = files["pam/sesi_%d.cast" % STATE["pam"]].decode()
    assert PAM_OUT in cast and json.loads(cast.splitlines()[0])["version"] == 2
    sessions = [json.loads(ln) for ln in files["remote/sessions.jsonl"].splitlines()]
    ids = {s["id"] for s in sessions}
    assert sid in ids
    assert STATE["old"] not in ids, "session outside the range exported"
    assert STATE["acme"] not in ids, "session of another tenant exported"
    s = next(s for s in sessions if s["id"] == sid)
    assert all("artifact" not in e["payload"] for e in s["events"])
    assert any(e["payload"].get("file") == snaps[0] for e in s["events"])
    assert s["recordings"] and s["recordings"][0]["files"]
    pam = [json.loads(ln) for ln in files["pam/sessions.jsonl"].splitlines()]
    assert [p["id"] for p in pam] == [STATE["pam"]] and pam[0]["file"].endswith(".cast")
    audit = [json.loads(ln) for ln in files["audit/audit_log.jsonl"].splitlines()]
    assert audit and all(a["hash"] and a["prev_hash"] for a in audit)
    assert any(a["action"] == "REMOTE_SESSION_CREATED" or a["detail"].get("session_id") == sid
               for a in audit)
    assert m["counts"]["remote_sessions"] == 1 and m["counts"]["snapshots"] == 1
    assert m["counts"]["recordings"] == 1 and m["counts"]["pam_recordings"] == 1
    assert m["counts"]["audit_rows"] == len(audit)
    assert "BACA-SAYA.txt" in files and b"7-Zip" in files["BACA-SAYA.txt"]
    # the raw archive holds no plaintext of the sealed files
    raw = path.read_bytes()
    for marker in (b"SNAPSHOT-PLAINTEXT-MARKER", CHAT.encode(), PAM_OUT.encode(),
                   b"FRAME-PLAINTEXT-MARKER"):
        assert marker not in raw, marker
    STATE["export"] = x


def test_range_and_scope_filters() -> None:
    _setup()
    h = _head("superadmin")
    old_day = time.strftime("%Y-%m-%d", time.localtime(time.time() - 40 * DAY))
    x, path = _export(h, **{"from": old_day, "to": old_day})
    files = zip_aes.read_all(str(path), ZPW.encode())
    ids = [json.loads(ln)["id"] for ln in files["remote/sessions.jsonl"].splitlines()]
    assert ids == [STATE["old"]], ids
    assert files["pam/sessions.jsonl"] == b""
    # all tenants (superadmin only)
    x, path = _export(h, scope="all")
    files = zip_aes.read_all(str(path), ZPW.encode())
    ids = {json.loads(ln)["id"] for ln in files["remote/sessions.jsonl"].splitlines()}
    assert {STATE["sid"], STATE["acme"]} <= ids and json.loads(files["manifest.json"])["tenant"] == "*"
    # a tenant admin (when BACKUP_EXPORT_ROLES lets admin in) gets its own tenant, whatever it asks for
    os.environ["BACKUP_EXPORT_ROLES"] = "superadmin,admin"
    try:
        _tenant_admin_scope()
    finally:
        os.environ.pop("BACKUP_EXPORT_ROLES", None)


def _tenant_admin_scope() -> None:
    ha = _head("admin", "acme")
    x, path = _export(ha, scope="all")
    assert x["tenant_id"] == "acme"
    files = zip_aes.read_all(str(path), ZPW.encode())
    ids = {json.loads(ln)["id"] for ln in files["remote/sessions.jsonl"].splitlines()}
    assert ids == {STATE["acme"]}, ids
    assert not any(n.startswith("pam/sesi_") for n in files)
    audit = [json.loads(ln) for ln in files["audit/audit_log.jsonl"].splitlines()]
    for a in audit:
        d = a["detail"]
        assert d.get("tenant") == "acme" or d.get("session_id") == STATE["acme"], a
    # and cannot see or download the exports of others
    other = STATE["export"]["id"]
    c = _client()
    assert c.get("/api/backup/exports/%s" % other, headers=ha).status_code == 404
    assert c.get("/api/backup/exports/%s/download" % other, headers=ha).status_code == 404
    assert c.delete("/api/backup/exports/%s" % other, headers=ha).status_code == 404
    lst = c.get("/api/backup/exports", headers=ha).json()["exports"]
    assert lst and all(e["tenant_id"] == "acme" for e in lst)


def test_estimate() -> None:
    _setup()
    r = _client().get("/api/backup/exports/estimate?from=%s&to=%s" % (STATE["week"],
                                                                      STATE["today"]),
                      headers=_head("superadmin"))
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["counts"]["remote_sessions"] == 1 and j["est_bytes"] > 0 and not j["too_big"]


def test_download_is_audited_and_no_store() -> None:
    _setup()
    h = _head("superadmin")
    x = STATE["export"]
    r = _client().get("/api/backup/exports/%s/download" % x["id"], headers=h)
    assert r.status_code == 200
    assert "no-store" in r.headers["cache-control"]
    assert r.headers["content-type"] == "application/zip"
    assert "attachment" in r.headers["content-disposition"]
    assert hashlib.sha256(r.content).hexdigest() == x["sha256"]
    dl = _audit("BACKUP_EXPORT_DOWNLOADED")
    assert dl and dl[0]["actor"] == "bx-superadmin-default"
    d = dl[0]["detail"]
    assert d["sha256"] == x["sha256"] and d["from"] == STATE["week"] and d["to"] == STATE["today"]
    assert d["counts"]["remote_sessions"] == 1
    made = [a for a in _audit("BACKUP_EXPORT_CREATED") if a["detail"]["export_id"] == x["id"]]
    ready = [a for a in _audit("BACKUP_EXPORT_READY") if a["detail"]["export_id"] == x["id"]]
    assert made and ready and ready[0]["detail"]["sha256"] == x["sha256"]
    last = _client().get("/api/backup/exports", headers=h).json()["last_backup"]
    assert last["at"] and not last["due"] and last["id"] == x["id"]


def test_password_never_stored_or_logged() -> None:
    _setup()
    needle = ZPW.encode()
    data = Path(os.environ["DATA_DIR"])
    for p in data.rglob("*"):
        # never open the SQLite files directly: closing that handle drops this
        # process's POSIX locks on the database (checked through SQL below)
        if p.is_file() and p.suffix != ".zip" and not p.name.startswith("garuda.db"):
            assert needle not in p.read_bytes(), p
    with events.db() as c:
        tables = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        for t in tables:
            for row in c.execute('SELECT * FROM "%s"' % t):
                assert ZPW not in repr(tuple(row)), t


def test_no_plaintext_or_part_files_left() -> None:
    _setup()
    d = bx.export_dir()
    assert not list(d.glob("*.part"))
    for p in d.iterdir():
        raw = p.read_bytes()
        for marker in (b"SNAPSHOT-PLAINTEXT-MARKER", CHAT.encode(), PAM_OUT.encode()):
            assert marker not in raw, (p, marker)
    # a failed build removes its part file and is recorded
    pl = bx.plan(*bx.parse_range(STATE["week"], STATE["today"]), "default")

    def boom(n):
        raise ValueError("stop di tengah")
    try:
        bx.build_to(d / "gagal.zip", pl, ZPW, "t", time.time(), boom)
        raise AssertionError("no error")
    except ValueError:
        pass
    assert not list(d.glob("gagal*"))


def test_busy_refused_expiry_and_delete() -> None:
    _setup()
    h = _head("superadmin")
    import threading
    gate = threading.Event()
    t = threading.Thread(target=gate.wait, daemon=True)
    t.start()
    bx._running["fake"] = t
    try:
        r = _start(h)
        assert r.status_code == 409, r.text
    finally:
        gate.set()
        bx._running.pop("fake", None)
    x, path = _export(h)
    assert bx.sweep(now=time.time() + 23 * 3600) == 0 and path.is_file()
    assert bx.sweep(now=time.time() + 25 * 3600) >= 1 and not path.is_file()
    assert bx.get(x["id"])["status"] == "expired"
    r = _client().get("/api/backup/exports/%s/download" % x["id"], headers=h)
    assert r.status_code == 410
    x2, path2 = _export(h)
    r = _client().delete("/api/backup/exports/%s" % x2["id"], headers=h)
    assert r.status_code == 200 and not path2.exists()
    assert _audit("BACKUP_EXPORT_DELETED")


def test_recover_marks_running_failed() -> None:
    _setup()
    with events.db(write=True) as c:
        c.execute("INSERT INTO backup_exports(id,created_by,created_at,range_from,range_to,status)"
                  " VALUES('abc123','x',1,1,2,'running')")
    (bx.export_dir() / "abc123.zip.part").write_bytes(b"x")
    assert bx.recover() >= 1
    assert bx.get("abc123")["status"] == "failed"
    assert not (bx.export_dir() / "abc123.zip.part").exists()


def test_video_recording_exported_as_playable_file() -> None:
    _setup()
    if not rec.ffmpeg():
        print("  SKIP video path (no ffmpeg)")
        return
    import shutil
    import subprocess
    d = Path(tmpdir(prefix="bx-jpg-"))
    subprocess.run([shutil.which("ffmpeg"), "-hide_banner", "-loglevel", "error", "-f", "lavfi",
                    "-i", "testsrc=size=320x200:rate=5", "-frames:v", "6", "-q:v", "5",
                    str(d / "%03d.jpg")], check=True, timeout=60)
    imgs = [p.read_bytes() for p in sorted(d.glob("*.jpg"))]
    remote_assist.provision_agent("bx-vid", "PC-bx-vid", "admin", "acme")
    sid = remote_assist.create_session("bx-op", "bx-vid", "video", "acme")["id"]
    remote_assist.consent(sid, "accept", "siti", recording_notice=True)
    for img in imgs:
        remote_assist.agent_result(sid, "", "frame", data_b64=base64.b64encode(img).decode())
        time.sleep(0.05)
    assert rec.finish(sid, "live_stopped") and rec.flush(120)
    with events.db() as c:
        r = dict(c.execute("SELECT * FROM remote_recordings WHERE session_id=?",
                           (sid,)).fetchone())
    assert r["status"] == "ready" and r["media_file"], r
    want = b"".join(rec.media_ranges(r, 0, int(r["media_bytes"]) - 1))
    x, path = _export(_head("superadmin"), scope="all")
    files = zip_aes.read_all(str(path), ZPW.encode())
    name = "remote/%s/rekaman_%s.%s" % (sid, r["id"], r["format"])
    assert files[name] == want and len(want) == r["media_bytes"]


def test_cli_export_and_verify() -> None:
    _setup()
    import subprocess
    out = Path(tmpdir(prefix="bx-cli-")) / "cli.zip"
    pwfile = out.with_name("pw.txt")
    pwfile.write_text(ZPW + "\n")
    pwfile.chmod(0o600)
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[3]))
    r = subprocess.run([sys.executable, "tools/cakra_export.py", "export", "--from", STATE["week"],
                        "--to", STATE["today"], "--out", str(out), "--password-file", str(pwfile)],
                       env=env, capture_output=True, text=True, timeout=120,
                       cwd=str(Path(__file__).resolve().parents[3]))
    assert r.returncode == 0, r.stdout + r.stderr
    assert ZPW not in r.stdout + r.stderr
    files = zip_aes.read_all(str(out), ZPW.encode())
    assert json.loads(files["manifest.json"])["created_by"].startswith("cli:")
    r = subprocess.run([sys.executable, "tools/cakra_export.py", "verify", str(out),
                        "--password-file", str(pwfile)], env=env, capture_output=True, text=True,
                       timeout=120, cwd=str(Path(__file__).resolve().parents[3]))
    assert r.returncode == 0 and "OK" in r.stdout, r.stdout + r.stderr
    rows = [a for a in _audit("BACKUP_EXPORT_READY") if a["actor"].startswith("cli:")]
    assert rows
    assert bx.last_backup("default")["at"]


# ── CAKRA-84: review CAKRA-82 N13, N14, N15 ───────────────────────────────
def test_n13_generated_password_shown_once() -> None:
    _setup()
    from server.core import passphrase
    h = _head("superadmin")
    r = _client().post("/api/backup/exports", headers=h, json={
        "from": STATE["week"], "to": STATE["today"], "generate": True})
    assert r.status_code == 200, r.text
    assert "no-store" in r.headers.get("cache-control", "")
    j = r.json()
    pw = j["password"]
    words = pw.split(passphrase.SEPARATOR)
    assert len(words) == passphrase.WORDS and all(w in passphrase.wordlist() for w in words)
    assert j["password_bits"] >= 77
    x = _wait(j["export"]["id"], h)
    assert x["status"] == "ready", x
    files = zip_aes.read_all(str(bx._file(x["id"])), pw.encode())
    assert "manifest.json" in files
    # never again: not in the list, the status, the audit or any table
    again = _client().get("/api/backup/exports/%s" % x["id"], headers=h).text
    listing = _client().get("/api/backup/exports", headers=h).text
    assert pw not in again and pw not in listing
    with events.db() as c:
        for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
            for row in c.execute('SELECT * FROM "%s"' % t):
                assert pw not in repr(tuple(row)), t
    created = [a for a in _audit("BACKUP_EXPORT_CREATED")
               if x["id"] in json.dumps(a["detail"], ensure_ascii=False)]
    assert created and "dibuat sistem" in json.dumps(created[-1]["detail"], ensure_ascii=False)
    # a typed weak password is refused with the reason, and not echoed
    r = _start(h, password="Password1234")
    assert r.status_code == 400 and "sering dipakai" in r.json()["detail"]
    assert "Password1234" not in r.text
    r = _start(h, password="bx-superadmin-default-Gudang99")   # contains the user name
    assert r.status_code == 400, r.text
    # the page knows the rule
    lst = _client().get("/api/backup/exports", headers=h).json()
    assert lst["password_min_bits"] == 70 and lst["generated_words"] == 6


def test_n15_cli_part_file_and_unsafe_out_dir() -> None:
    _setup()
    import subprocess
    root = Path(__file__).resolve().parents[3]
    env = dict(os.environ, PYTHONPATH=str(root))
    # a link planted at <out>.part is not followed: the target keeps its content
    d = Path(tmpdir(prefix="bx-n15-"))
    victim = d / "victim.txt"
    victim.write_text("jangan ditimpa")
    out = d / "a.zip"
    (d / "a.zip.part").symlink_to(victim)
    pl = bx.plan(*bx.parse_range(STATE["week"], STATE["today"]), "default")
    bx.build_to(out, pl, ZPW, "uji", time.time())
    assert victim.read_text() == "jangan ditimpa" and out.is_file()
    assert not (d / "a.zip.part").exists()
    # --out in a folder others may write to is refused
    shared = Path(tmpdir(prefix="bx-n15-shared-"))
    shared.chmod(0o777)
    pwfile = d / "pw.txt"
    pwfile.write_text(ZPW + "\n")
    pwfile.chmod(0o600)
    r = subprocess.run([sys.executable, "tools/cakra_export.py", "export", "--from", STATE["week"],
                        "--to", STATE["today"], "--out", str(shared / "x.zip"),
                        "--password-file", str(pwfile)], env=env, capture_output=True, text=True,
                       timeout=120, cwd=str(root))
    assert r.returncode == 2 and "other users" in r.stderr, r.stdout + r.stderr
    # --generate without a terminal needs --password-out; with it the file is 0600
    base = [sys.executable, "tools/cakra_export.py", "export", "--from", STATE["week"],
            "--to", STATE["today"], "--out", str(d / "gen.zip"), "--generate"]
    r = subprocess.run(base, env=env, capture_output=True, text=True, timeout=120, cwd=str(root))
    assert r.returncode == 2 and "--password-out" in r.stderr, r.stderr
    pout = d / "gen.pw"
    r = subprocess.run(base + ["--password-out", str(pout)], env=env, capture_output=True,
                       text=True, timeout=120, cwd=str(root))
    assert r.returncode == 0, r.stdout + r.stderr
    gen = pout.read_text().strip()
    assert len(gen.split("-")) == 6 and gen not in r.stdout + r.stderr
    assert (pout.stat().st_mode & 0o777) == 0o600
    assert "manifest.json" in zip_aes.read_all(str(d / "gen.zip"), gen.encode())
    # a weak password from a file is refused like on the panel
    weak = d / "weak.txt"
    weak.write_text("Password1234\n")
    weak.chmod(0o600)
    weak_cmd = [x if x != str(d / "gen.zip") else str(d / "weak.zip") for x in base[:-1]]
    r = subprocess.run(weak_cmd + ["--password-file", str(weak)], env=env, capture_output=True,
                       text=True, timeout=120, cwd=str(root))
    assert r.returncode == 2 and "sering dipakai" in r.stderr, r.stderr


def test_ui_and_guide() -> None:
    root = Path(__file__).resolve().parents[3]
    ui = root / "server/web/templates/ui"
    js = root / "server/web/ui/assets/js"
    peng = (ui / "pengaturan.html").read_text("utf-8")
    assert 'data-tab="cadangan"' in peng and 'id="panel-cadangan"' in peng
    assert "pages/pengaturan-backup.js?v=3" in peng
    src84 = (js / "pages/pengaturan-backup.js").read_text("utf-8")
    assert "generate:true" in src84 and "bxCopyPw" in src84 and "hanya tampil sekali" in src84
    src = (js / "pages/pengaturan-backup.js").read_text("utf-8")
    assert "type:'password'" in src and "Cakra.ask(" in src
    for native in ("confirm(", "prompt(", "alert("):
        assert not any(ln.strip().startswith(native) or " " + native in ln
                       for ln in src.splitlines() if "Cakra." not in ln), native
    g = (js / "garuda.js").read_text("utf-8")
    assert 'type="password"' in g and "autocomplete=\"new-password\"" in g
    assert "f.type === 'password' ? el.value : el.value.trim()" in g
    guide = (ui / "panduan.html").read_text("utf-8")
    assert 'id="cadangan"' in guide and "7-Zip" in guide and "Get-FileHash" in guide
    r = _client().get("/pengaturan.html", headers=_head("admin"), follow_redirects=False)
    assert r.status_code == 200 and "panel-cadangan" in r.text


def main() -> int:
    _boot()
    failed = 0
    order = ["test_password_policy", "test_parse_range", "test_zip_aes_roundtrip_and_wrong_password",
             "test_authz", "test_password_rules_enforced_and_never_echoed",
             "test_export_contents_hashes_and_password", "test_range_and_scope_filters",
             "test_estimate", "test_download_is_audited_and_no_store",
             "test_password_never_stored_or_logged", "test_no_plaintext_or_part_files_left",
             "test_busy_refused_expiry_and_delete", "test_recover_marks_running_failed",
             "test_video_recording_exported_as_playable_file", "test_cli_export_and_verify"]
    rest = sorted(n for n in globals() if n.startswith("test_") and n not in order)
    for name in order + rest:
        fn = globals()[name]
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
