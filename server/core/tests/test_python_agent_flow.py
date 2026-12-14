"""CAKRA-32 agent half: the Python agent reports where data comes from and goes to.

Run from the project root:
    python3 -m server.core.tests.test_python_agent_flow
Windows APIs (volume label, WMI disk, registry) are replaced by fakes. The real
watchdog test prints SKIP when the watchdog package is missing.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import threading
import time
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-py-flow-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ.setdefault("GARUDA_DEMO_MODE", "1")

ROOT = Path(__file__).resolve().parents[3]
AGENT = ROOT / "agent" / "python"
sys.path.insert(0, str(AGENT))

import cakra_shipper  # noqa: E402
import data_flow  # noqa: E402
import dlp_agent  # noqa: E402
import endpoint_vectors  # noqa: E402

# Made-up data: valid-looking NIKs (province 32, real dates), not real people.
ROWS = "nama,nik\nBudi Contoh,3201011505900001\nAni Contoh,3273024107850002\n"
SECRET = "Zx9!kLm2#Qw8"
TMP = Path(tmpdir(prefix="py-flow-"))
_N = iter(range(10**6))


class Skip(Exception):
    pass


def _fake_windows() -> None:
    """USB on 'Windows': label from GetVolumeInformationW, model/serial from WMI."""
    data_flow.CURRENT_OS = "windows"
    data_flow._usb_cache.clear()
    data_flow._windows_volume = lambda root: {"label": "KINGSTON", "volume_serial": "1A2B-3C4D"}
    data_flow._windows_disk = lambda root: {"model": "Kingston DataTraveler 3.0",
                                            "serial": "SN-0012"}


def _real_os() -> None:
    data_flow.CURRENT_OS = sys.platform.startswith("win") and "windows" or "linux"


class Box:
    """A PC: watched Documents and Downloads, a USB stick, optional cloud folder."""

    def __init__(self, cfg_extra=None, config=None, usb=True):
        n = next(_N)
        self.dir = TMP / ("pc%d" % n)
        self.docs = self.dir / "Documents"
        self.down = self.dir / "Downloads"
        self.usb = self.dir / "media" / "KINGSTON"
        self.cloud = self.dir / "OneDrive - Personal"
        for d in (self.docs, self.down, self.usb, self.cloud):
            d.mkdir(parents=True)
        cfg = config or json.loads((AGENT / "dlp_config.json").read_text("utf-8"))
        cfg.update({
            "scan_paths": [str(self.docs)],
            "watch_paths": [str(self.docs), str(self.down)],
            "cloud_paths": [], "network_paths": [],
            "agent_state_dir": str(self.dir / "state"),
            "panel_url": "", "dlp_token": "",
        })
        cfg.setdefault("actions_config", {})
        cfg["actions_config"] = {
            "quarantine_dir": str(self.dir / "q"), "encrypted_dir": str(self.dir / "e"),
            "log_db_path": str(self.dir / "log.db"), "report_dir": str(self.dir / "r")}
        cfg.update(cfg_extra or {})
        self.cfg_path = self.dir / "config.json"
        self.cfg_path.write_text(json.dumps(cfg), "utf-8")
        self.agent = dlp_agent.DLPAgent(config_path=str(self.cfg_path))
        v = self.agent.vectors
        v["removable"].list_drives = (lambda: [str(self.usb)]) if usb else (lambda: [])
        v["cloud"].roots = lambda: [str(self.cloud)]
        v["network"].roots = lambda: []
        v["clipboard"].get_text = lambda: None
        v["clipboard"].get_files = lambda: []
        v["print"].jobs = lambda: []
        v["print"]._spool_dir = lambda: str(self.dir / "nospool")
        self.sent = []
        if self.agent.shipper and not cfg.get("panel_url"):
            self.agent.shipper._request = self._capture

    def _capture(self, method, path, payload=None, timeout=None):
        if payload:
            self.sent.extend(payload["events"])
        return True, 200, "{}"

    def scan(self, **kw):
        return self.agent.run_endpoint(ship=True, **kw)

    def event(self, path) -> dict:
        found = [e for e in self.sent if e["path"] == str(path)]
        assert found, ("no event for", str(path), [e["path"] for e in self.sent])
        return found[-1]

    def close(self):
        self.agent.close()


def _sha(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# ── origin + USB ────────────────────────────────────────────────────────────
def test_copy_from_watched_folder_to_usb() -> None:
    _fake_windows()
    box = Box()
    try:
        src = box.docs / "nasabah.csv"
        src.write_text(ROWS, "utf-8")
        box.scan()
        ev = box.event(src)
        assert ev["destination_type"] == "local" and "direction" not in ev, ev
        assert ev["sha256"] == _sha(src) and "origin_type" not in ev, ev
        dst = box.usb / "backup" / "nasabah.csv"
        dst.parent.mkdir()
        shutil.copy2(src, dst)
        box.scan()
        ev = box.event(dst)
        assert ev["destination_type"] == "removable" and ev["direction"] == "out", ev
        assert ev["origin_type"] == "local" and ev["origin_path"] == str(src), ev
        assert ev["dest_device_name"] == "KINGSTON (Kingston DataTraveler 3.0)", ev
        assert ev["dest_device_serial"] == "SN-0012", ev
        assert ev["sha256"] == _sha(src), ev
        assert "3201011505900001" not in json.dumps(box.sent), "raw NIK sent"
        idx = json.loads((box.dir / "state" / "origin_index.json").read_text())
        assert _sha(src) in idx["files"] and len(idx["files"][_sha(src)]) == 2, idx
    finally:
        box.close()
        _real_os()


def test_new_file_copied_before_the_first_scan_still_has_origin() -> None:
    """Both copies appear in one cycle: the index is filled before events are built."""
    _fake_windows()
    box = Box()
    try:
        src = box.docs / "payroll.csv"
        src.write_text(ROWS, "utf-8")
        shutil.copy2(src, box.usb / "payroll.csv")
        box.scan()
        ev = box.event(box.usb / "payroll.csv")
        assert ev["origin_path"] == str(src) and ev["direction"] == "out", ev
    finally:
        box.close()
        _real_os()


def test_usb_without_wmi_falls_back_to_volume_serial() -> None:
    _fake_windows()
    data_flow._windows_disk = lambda root: {}
    try:
        d = data_flow.usb_details("F:\\")
        assert d == {"dest_device_name": "KINGSTON", "dest_device_serial": "VOL-1A2B-3C4D"}, d
        data_flow._usb_cache.clear()
        data_flow._windows_volume = lambda root: {}
        assert data_flow.usb_details("G:\\") == {"dest_device_name": "",
                                                 "dest_device_serial": ""}
    finally:
        _real_os()
        data_flow._usb_cache.clear()


def test_usb_to_pc_is_incoming_from_removable() -> None:
    _fake_windows()
    box = Box()
    try:
        stick = box.usb / "dump_nik.csv"
        stick.write_text(ROWS, "utf-8")
        box.scan()
        assert box.event(stick)["direction"] == "out"
        local = box.docs / "dump_nik.csv"
        shutil.copy2(stick, local)
        box.scan()
        ev = box.event(local)
        assert ev["direction"] == "in" and ev["origin_type"] == "removable", ev
        assert ev["origin_path"] == str(stick), ev
        # A copy between two watched folders is not a flow.
        other = box.down / "kopi.csv"
        other.write_text(ROWS.replace("Budi", "Badu"), "utf-8")
        box.scan()
        shutil.copy2(other, box.docs / "kopi.csv")
        box.scan()
        ev = box.event(box.docs / "kopi.csv")
        assert "origin_type" not in ev and "direction" not in ev, ev
    finally:
        box.close()
        _real_os()


def test_download_with_zone_identifier() -> None:
    """On Linux 'file:Zone.Identifier' is a plain file; on NTFS the same open
    reads the stream the browser wrote."""
    _fake_windows()
    box = Box()
    try:
        f = box.down / "nasabah_export.csv"
        f.write_text(ROWS, "utf-8")
        Path(str(f) + ":Zone.Identifier").write_text(
            "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://portal.example.net/x?sid=1\r\n"
            "HostUrl=https://files.example.net/export/nasabah.csv?token=abc#p\r\n", "utf-8")
        box.scan()
        ev = box.event(f)
        assert ev["origin_type"] == "web" and ev["direction"] == "in", ev
        assert ev["origin_url"] == "https://files.example.net/export/nasabah.csv", ev
        shutil.copy2(f, box.usb / "nasabah.csv")
        box.scan()
        ev = box.event(box.usb / "nasabah.csv")
        assert ev["origin_path"] == str(f) and ev["origin_type"] == "local", ev
        assert ev["origin_url"] == "https://files.example.net/export/nasabah.csv", ev
        assert "token" not in json.dumps(box.sent)
        assert data_flow.zone_identifier(box.docs / "none.csv") == {}
    finally:
        box.close()
        _real_os()


# ── cloud and shares ────────────────────────────────────────────────────────
def test_copy_to_private_onedrive() -> None:
    box = Box()
    try:
        src = box.docs / "nasabah.csv"
        src.write_text(ROWS, "utf-8")
        box.scan()
        dst = box.cloud / "nasabah.csv"
        shutil.copy2(src, dst)
        box.scan()
        ev = box.event(dst)
        assert ev["destination_type"] == "cloud" and ev["direction"] == "out", ev
        assert ev["dest_provider"] == "OneDrive Personal" and ev["origin_path"] == str(src), ev
    finally:
        box.close()


def test_cloud_provider_and_account() -> None:
    cd = data_flow.cloud_details
    assert cd("C:\\Users\\b\\OneDrive", accounts=[]) == {
        "dest_provider": "OneDrive Personal", "dest_account": ""}
    assert cd("C:\\Users\\b\\OneDrive - PT Contoh", accounts=[]) == {
        "dest_provider": "OneDrive Business", "dest_account": "PT Contoh"}
    assert cd("/home/b/GoogleDrive-budi@gmail.com", accounts=[]) == {
        "dest_provider": "Google Drive", "dest_account": "budi@gmail.com"}
    assert cd("/home/b/Dropbox", accounts=[])["dest_provider"] == "Dropbox"
    root = str(TMP / "od")
    acc = [("OneDrive", root, "personal", "budi.pribadi@outlook.com"),
           ("OneDrive", root + "-biz", "business", "budi@contoh.co.id")]
    assert cd(root, os.path.join(root, "a.csv"), accounts=acc) == {
        "dest_provider": "OneDrive Personal", "dest_account": "budi.pribadi@outlook.com"}
    assert cd(root + "-biz", accounts=acc)["dest_provider"] == "OneDrive Business"
    # Dropbox info.json
    appdata = TMP / "appdata"
    (appdata / "Dropbox").mkdir(parents=True)
    box = str(TMP / "Dropbox (Pribadi)")
    (appdata / "Dropbox" / "info.json").write_text(json.dumps({"personal": {"path": box}}))
    old = os.environ.get("APPDATA")
    os.environ["APPDATA"] = str(appdata)
    try:
        assert cd(box, box + "/x.csv")["dest_provider"] == "Dropbox Personal"
    finally:
        if old is None:
            os.environ.pop("APPDATA", None)
        else:
            os.environ["APPDATA"] = old


def test_share_name() -> None:
    assert data_flow.share_of("\\\\nas01\\keuangan\\gaji.xlsx") == "\\\\nas01\\keuangan"
    assert data_flow.share_of("//nas01/umum/a.csv") == "\\\\nas01\\umum"
    data_flow.CURRENT_OS = "windows"
    data_flow._windows_mapped = lambda letter: "\\\\nas01\\umum" if letter == "Z:" else ""
    try:
        assert data_flow.share_of("Z:\\data\\a.csv", "Z:\\") == "\\\\nas01\\umum"
        assert data_flow.share_of("Y:\\a.csv", "Y:\\") == ""
    finally:
        _real_os()


# ── clipboard ───────────────────────────────────────────────────────────────
def test_clipboard_reports_kind_and_masked_sample_only() -> None:
    box = Box()
    try:
        clip = box.agent.vectors["clipboard"]
        clip.get_text = lambda: "NIK 3201011505900001 password=%s" % SECRET
        data_flow.clipboard_owner_app = lambda: "EXCEL.EXE"
        box.scan(vectors=["clipboard"])
        ev = box.event("clipboard://text")
        blob = json.dumps(box.sent)
        assert "3201011505900001" not in blob and SECRET not in blob, blob
        assert "nik:3201****0001" in ev["evidence"] and "password:****" in ev["evidence"], ev
        assert ev["origin_type"] == "app" and ev["origin_app"] == "EXCEL.EXE", ev
        assert "sha256" not in ev and "direction" not in ev, ev
        assert ev["policy"] == "endpoint-clipboard-text"
        n = len(box.sent)
        box.scan(vectors=["clipboard"])
        assert len(box.sent) == n, "same copy twice is one event"
        clip.get_text = lambda: "NIK 3273024107850002"
        box.scan(vectors=["clipboard"])
        assert len(box.sent) == n + 1, "another NIK is a new event"
        assert "3273024107850002" not in json.dumps(box.sent)
        log = sqlite_rows(box.dir / "log.db")
        assert "3201011505900001" not in log and SECRET not in log, log
    finally:
        data_flow.clipboard_owner_app = lambda: ""
        box.close()


def sqlite_rows(path) -> str:
    import sqlite3
    with sqlite3.connect(str(path)) as c:
        return json.dumps(c.execute("SELECT * FROM activity_log").fetchall())


# ── bounds, caching, old configs ────────────────────────────────────────────
def test_hash_is_bounded_and_cached() -> None:
    d = TMP / "hash"
    d.mkdir()
    small, big = d / "a.csv", d / "b.csv"
    small.write_text("x" * 100)
    big.write_bytes(b"y" * 3000)
    hc = data_flow.HashCache(max_bytes=2048)
    assert hc.get(small) == _sha(small) and hc.get(big) == ""
    assert hc.get(small) and hc.computed == 1, "unchanged file is not hashed again"
    small.write_text("z" * 101)
    assert hc.get(small) == _sha(small) and hc.computed == 2


def test_index_is_bounded_private_and_survives_a_broken_file() -> None:
    state = TMP / ("idx%d" % next(_N))
    state.mkdir()
    idx = data_flow.OriginIndex(str(state), max_entries=100)
    for i in range(150):
        idx.see(hashlib.sha256(b"%d" % i).hexdigest(), "/x/%d.csv" % i, "local")
    sha = hashlib.sha256(b"149").hexdigest()
    for i in range(6):  # places per file are bounded too
        idx.see(sha, "/usb%d/149.csv" % i, "removable", now=time.time() + i)
    idx.save()
    assert len(idx) == 100
    again = data_flow.OriginIndex(str(state), max_entries=100)
    assert len(again) == 100 and len(again._data[sha]) == data_flow.OriginIndex.MAX_PLACES
    assert hashlib.sha256(b"0").hexdigest() not in again._data, "oldest dropped"
    if os.name == "posix":
        mode = stat.S_IMODE(os.stat(state / "origin_index.json").st_mode)
        assert mode == 0o600, oct(mode)
    (state / "origin_index.json").write_text("{not json")
    assert len(data_flow.OriginIndex(str(state))) == 0


def _git_show(rev_path: str) -> dict:
    out = subprocess.run(["git", "show", rev_path], cwd=ROOT, capture_output=True, text=True)
    if out.returncode:
        raise Skip("git show %s failed" % rev_path)
    return json.loads(out.stdout)


def test_old_config_files_still_work() -> None:
    """The 2.3.0 config (no new keys) and a minimal config without any of the
    endpoint keys still scan, ship and find the origin."""
    _fake_windows()
    old = _git_show("825066b:agent/python/dlp_config.json")
    for key in ("realtime_watch", "watch_settle_seconds", "origin_index_max", "hash_max_mb"):
        assert key not in old
    minimal = {k: old[k] for k in ("scan_paths", "file_extensions_to_scan",
                                   "classification_rules", "content_patterns", "policies",
                                   "actions_config", "endpoint_control", "anomaly_detection")}
    for cfg in (old, minimal):
        box = Box(config=dict(cfg))
        try:
            src = box.docs / "nasabah.csv"
            src.write_text(ROWS, "utf-8")
            shutil.copy2(src, box.usb / "nasabah.csv")
            s = box.scan()
            assert s["hits"] >= 2, s
            ev = box.event(box.usb / "nasabah.csv")
            assert ev["origin_path"] == str(src), ev
        finally:
            box.close()
    _real_os()


def test_upgrade_does_not_resend_what_2_3_already_sent() -> None:
    box = Box()
    try:
        src = box.docs / "nasabah.csv"
        src.write_text(ROWS, "utf-8")
        finding = box.agent.inspector.inspect_rich(ROWS)
        # dedup entry the way 2.3.0 wrote it (no hash in the key)
        box.agent._mark_dup(box.agent._dedup_key("local", str(src), finding["validators"]))
        box.scan()
        assert not [e for e in box.sent if e["path"] == str(src)], box.sent
        src.write_text(ROWS + "Cici Contoh,3201014101950003\n", "utf-8")
        box.scan()
        assert box.event(src)["sha256"] == _sha(src), "changed content is a new event"
    finally:
        box.close()


def test_unchanged_files_are_not_read_again() -> None:
    box = Box()
    try:
        for i in range(20):
            (box.docs / ("f%d.csv" % i)).write_text("tidak ada data %d\n" % i)
        calls = []
        real = box.agent._extract   # 2.6.0: dlp_document, legacy reader as fallback
        box.agent._extract = lambda p: (calls.append(p), real(p))[1]
        box.scan()
        first = len(calls)
        box.scan()
        assert first == 20 and len(calls) == 20, (first, len(calls))
    finally:
        box.close()


# ── file system notifications ───────────────────────────────────────────────
class FakeObserver:
    instances: list = []

    def __init__(self):
        self.watches = {}
        FakeObserver.instances.append(self)

    def start(self):
        pass

    def stop(self):
        pass

    def join(self, timeout=None):
        pass

    def schedule(self, handler, root, recursive=True):
        self.watches[root] = handler
        return root

    def unschedule(self, watch):
        self.watches.pop(watch, None)

    def fire(self, path):
        for root, handler in self.watches.items():
            if str(path).startswith(root):
                ev = type("E", (), {"is_directory": False, "event_type": "created",
                                    "src_path": str(path)})()
                handler.on_any_event(ev)


def test_daemon_sees_a_short_copy_to_usb_within_seconds() -> None:
    """Interval 600 s: only the notification can explain an event within seconds."""
    _fake_windows()
    box = Box({"watch_settle_seconds": 0.2})
    try:
        src = box.docs / "nasabah.csv"
        src.write_text(ROWS, "utf-8")
        box.agent.watcher = data_flow.FlowWatcher(box.agent.config["file_extensions_to_scan"],
                                                  observer_factory=FakeObserver)
        stop = threading.Event()
        t = threading.Thread(target=box.agent.run_daemon,
                             kwargs={"interval": 600, "config_refresh": 10**6,
                                     "stop_event": stop}, daemon=True)
        t.start()
        _wait(lambda: any(e["path"] == str(src) for e in box.sent), "first scan")
        obs = FakeObserver.instances[-1]
        assert str(box.usb) in obs.watches and str(box.docs) in obs.watches, obs.watches
        dst = box.usb / "nasabah.csv"
        start = time.time()
        shutil.copy2(src, dst)
        obs.fire(dst)
        _wait(lambda: any(e["path"] == str(dst) for e in box.sent), "usb event", 8)
        took = time.time() - start
        dst.unlink()  # gone again: the event is already out
        ev = box.event(dst)
        assert ev["origin_path"] == str(src) and ev["dest_device_serial"] == "SN-0012", ev
        assert took < 5, took
        # USB pulled: the watch goes at the next resync
        box.agent.vectors["removable"].list_drives = lambda: []
        box.agent._sync_watcher()
        assert str(box.usb) not in obs.watches
        stop.set()
        t.join(10)
        assert not t.is_alive()
    finally:
        box.close()
        _real_os()


def test_real_watchdog_notifications() -> None:
    if not data_flow.HAS_WATCHDOG:
        raise Skip("watchdog not installed (pip install watchdog)")
    d = TMP / ("wd%d" % next(_N))
    d.mkdir()
    w = data_flow.FlowWatcher([".csv"])
    try:
        w.sync([str(d)])
        (d / "a.csv").write_text("x")
        (d / "b.tmp").write_text("x")
        _wait(lambda: w.pending() >= 1, "notification", 5)
        time.sleep(0.3)
        assert w.drain(0.1) == [str(d / "a.csv")]
    finally:
        w.stop()


def test_daemon_with_real_watchdog_catches_copy_then_delete() -> None:
    if not data_flow.HAS_WATCHDOG:
        raise Skip("watchdog not installed (pip install watchdog)")
    _fake_windows()
    box = Box({"watch_settle_seconds": 0.5})
    stop = threading.Event()
    t = threading.Thread(target=box.agent.run_daemon,
                         kwargs={"interval": 600, "config_refresh": 10**6, "stop_event": stop},
                         daemon=True)
    try:
        src = box.docs / "nasabah.csv"
        src.write_text(ROWS, "utf-8")
        t.start()
        _wait(lambda: any(e["path"] == str(src) for e in box.sent), "first scan")
        time.sleep(0.5)
        dst = box.usb / "nasabah.csv"
        shutil.copy2(src, dst)
        _wait(lambda: any(e["path"] == str(dst) for e in box.sent), "usb event", 8)
        dst.unlink()
        assert box.event(dst)["origin_path"] == str(src)
    finally:
        stop.set()
        t.join(10)
        box.close()
        _real_os()


def _wait(fn, what, seconds=10.0):
    end = time.time() + seconds
    while time.time() < end:
        if fn():
            return
        time.sleep(0.05)
    raise AssertionError("timeout: " + what)


# ── server ──────────────────────────────────────────────────────────────────
def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_server_accepts_agent_events_and_flow_shows_origin() -> None:
    import uvicorn
    from fastapi.testclient import TestClient
    from server import app as webapp
    from server.core import auth, dlp, events, siem, soar
    for mod in (events, siem, soar, auth, dlp):
        mod.init_db()
    auth.ensure_superadmin()
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(webapp.app, host="127.0.0.1", port=port,
                                           log_level="warning", lifespan="off"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    _wait(lambda: server.started, "server start")
    _fake_windows()
    try:
        token = dlp.create_ingest_token("endpoint", "pc-uji")["token"]
        box = Box({"panel_url": "http://127.0.0.1:%d" % port, "dlp_token": token})
        try:
            src = box.docs / "payroll.csv"
            src.write_text(ROWS, "utf-8")
            box.agent.run_endpoint(ship=True)
            shutil.copy2(src, box.usb / "payroll.csv")
            s = box.agent.run_endpoint(ship=True)
            assert s["shipped"] >= 1 and box.agent.shipper.queue_size() == 0, s
        finally:
            box.close()
        auth.create_user("flow_admin", "Tes#2026-kuat", "admin", "x", actor="admin")
        hdr = {"Authorization": "Bearer " + auth.create_session(
            auth.get_user_by_username("flow_admin"))["token"]}
        r = TestClient(webapp.app).get("/api/dlp/flow?dest_type=removable", headers=hdr)
        assert r.status_code == 200, r.text
        evs = [e for e in r.json()["events"] if (e.get("file_name") or "") == "payroll.csv"]
        assert evs, r.json()
        e = evs[0]
        assert e["direction"] == "out" and e["origin_type"] == "local", e
        assert e["origin"] == str(box.docs) and not e["origin_derived"], e
        assert e["details"]["origin_path"] == str(src), e
        assert "SN-0012" in (e["dest"] or "") and "KINGSTON" in e["dest"], e
        assert e["sha256"] == _sha(src), e
        tl = TestClient(webapp.app).get("/api/dlp/flow/%d/timeline" % e["id"], headers=hdr)
        assert tl.status_code == 200 and tl.json()["basis"] == "sha256", tl.text
        assert len(tl.json()["events"]) >= 2, tl.json()
    finally:
        _real_os()
        server.should_exit = True
        t.join(10)


def main() -> int:
    failed = 0
    for name, fn in list(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print("PASS", name)
        except Skip as exc:
            print("SKIP", name, "->", exc)
        except AssertionError as exc:
            failed += 1
            print("FAIL", name, "line", traceback.extract_tb(exc.__traceback__)[-1].lineno,
                  "->", exc)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print("ERROR", name, "->", type(exc).__name__, exc)
            traceback.print_exc()
    shutil.rmtree(TMP, ignore_errors=True)
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
