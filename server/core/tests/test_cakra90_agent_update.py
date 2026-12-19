"""CAKRA-90: automatic agent update, panel side.

- packages come only from the downloads folder (per OS, SHA-256, broken side file = not
  offered); a panel user cannot upload one;
- only superadmin / admin see and change rollouts and the window; operator, supervisor,
  auditor and a foreign tenant's admin are refused; every change is audited;
- rollout rules: package must exist, >= 2.14.0, one active rollout, ring only widens;
- config pull: a PC in the ring gets a signed entry bound to tenant + PC + seq that the
  agent's own verifier accepts; a PC outside the ring, a paused or stopped rollout get
  none; another PC cannot use the entry; seq goes up on every change (replay guard);
- the package endpoint: PC token only, listed packages only, Range / resume;
- X-Cakra-Update reports: status per PC, a move to rolled_back / failed is logged and
  becomes an agent-health event (Event DLP + alert);
- page, script and Panduan pieces.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra90_agent_update.py
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
try:
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra90-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ.setdefault("GARUDA_DEMO_MODE", "1")

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "agent" / "python"))

from fastapi.testclient import TestClient  # noqa: E402

import cakra_updater  # noqa: E402
from agent_policy import PolicyRejected  # noqa: E402
from server import app as webapp  # noqa: E402
from server.core import (auth, dlp, dlp_agent_update, dlp_device_policy, dlp_playbooks,  # noqa: E402
                         dlp_token_bind, events, iam, secure_audit, siem, tenancy)

PW = "Rahasia#2026x"
client = TestClient(webapp.app)
PKG_DIR = Path(tmpdir(prefix="c90-downloads-"))
BLOBS: dict[str, bytes] = {}


def _pkg(name: str, size: int = 4000, side: str | None = None) -> None:
    data = hashlib.sha256(name.encode()).digest() * (size // 32)
    BLOBS[name] = data
    (PKG_DIR / name).write_bytes(data)
    sha = hashlib.sha256(data).hexdigest() if side is None else side
    (PKG_DIR / (name + ".sha256")).write_text("%s  %s\n" % (sha, name))


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    iam.init_db()
    dlp.init_db()
    dlp_playbooks.init_db()
    dlp_agent_update.init_db()
    dlp_device_policy.init_db()
    siem.init_db()
    from server.core import dspm, ueba
    dspm.init_db()
    ueba.init_db()
    tenancy.create_tenant("acme")
    dlp_agent_update.DOWNLOADS = PKG_DIR
    for name in ("cakra-dlp-python-2.14.1.zip", "cakra-dlp-linux-2.14.1.tar.gz",
                 "cakra-dlp-macos-2.14.1.tar.gz", "cakra-dlp-linux-2.13.0.tar.gz",
                 "cakra-dlp-python-2.13.0.zip", "cakra-dlp-linux-2.14.0.tar.gz"):
        _pkg(name)
    _pkg("cakra-dlp-python-2.14.0.zip", side="0" * 64)          # broken: side file disagrees
    (PKG_DIR / "notes.txt").write_text("x")
    (PKG_DIR / "cakra-dlp-windows-1.0.9-full.zip").write_bytes(b"old")


def _head(role: str, tenant: str = "default") -> dict:
    name = "c90-%s-%s" % (role, tenant)
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant=tenant)
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username(name))["token"]}


def _pc(host: str, tenant: str = "default", version: str = "2.14.0", osl: str = "Ubuntu 24.04") -> dict:
    t = dlp.create_ingest_token("endpoint", name=host, host=host, actor="t", tenant=tenant)
    return {"X-DLP-Token": t["token"], "X-Cakra-Host": host, "X-Cakra-Agent-Version": version,
            "X-Cakra-OS": osl}


def _pull(h: dict, extra: dict | None = None) -> dict:
    r = client.get("/api/dlp/agent/config", headers={**h, **(extra or {})})
    assert r.status_code == 200, r.text
    return r.json()


def _audit(action: str) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute("SELECT * FROM audit WHERE action=? ORDER BY id",
                                           (action,))]


def _stop_all(tenant_head=None) -> None:
    o = client.get("/api/dlp/agent-update", headers=tenant_head or _head("admin")).json()
    if o.get("active"):
        r = client.put("/api/dlp/agent-update/rollouts/%d" % o["active"]["id"],
                       headers=tenant_head or _head("admin"), json={"status": "stopped"})
        assert r.status_code == 200, r.text


def test_packages_listed_from_downloads_only() -> None:
    pk = dlp_agent_update.packages()
    names = {p["file"]: p for p in pk}
    assert "notes.txt" not in names and "cakra-dlp-windows-1.0.9-full.zip" not in names
    assert names["cakra-dlp-python-2.14.1.zip"]["os"] == "windows"
    assert names["cakra-dlp-macos-2.14.1.tar.gz"]["os"] == "macos"
    assert names["cakra-dlp-python-2.14.0.zip"]["broken"]
    assert not names["cakra-dlp-linux-2.13.0.tar.gz"]["auto"]
    vers = {v["version"]: v for v in dlp_agent_update.versions()}
    assert set(vers["2.14.1"]["os"]) == {"windows", "linux", "macos"}
    assert set(vers["2.14.0"]["os"]) == {"linux"}          # broken windows zip not offered
    assert dlp_agent_update.package_path("../app.py") is None
    assert dlp_agent_update.package_path("cakra-dlp-python-2.14.0.zip") is None


def test_roles() -> None:
    for role in ("operator", "supervisor", "auditor", "investigator"):
        h = _head(role)
        assert client.get("/api/dlp/agent-update", headers=h).status_code == 403, role
        r = client.post("/api/dlp/agent-update/rollouts", headers=h,
                        json={"version": "2.14.1", "stage": "all"})
        assert r.status_code == 403, role
        r = client.put("/api/dlp/agent-update/window", headers=h, json={"window": {"mode": "now"}})
        assert r.status_code == 403, role
    assert client.get("/api/dlp/agent-update").status_code in (401, 403)
    assert client.get("/api/dlp/agent-update", headers=_head("superadmin")).status_code == 200
    o = client.get("/api/dlp/agent-update", headers=_head("admin")).json()
    assert o["latest"] == "2.14.1" and o["min_auto"] == "2.14.0"
    assert o["window"]["mode"] == "window" and o["window"]["start"] == "19:00"


def test_rollout_validation() -> None:
    h = _head("admin")
    for body, want in (({"version": "9.9.9", "stage": "all"}, "tidak ada"),
                       ({"version": "2.13.0", "stage": "all"}, "2.14.0"),
                       ({"version": "2.14.1", "stage": "pilot"}, "PC pilot"),
                       ({"version": "2.14.1", "stage": "units"}, "departemen"),
                       ({"version": "2.14.1", "stage": "all", "action": "x"}, "aksi"),
                       ({"version": "2.14.1", "stage": "all", "unit_ids": [999]}, "departemen")):
        r = client.post("/api/dlp/agent-update/rollouts", headers=h, json=body)
        assert r.status_code == 400 and want in r.json()["detail"], (body, r.text)
    for w, want in (({"mode": "x"}, "segera"), ({"start": "25:00"}, "JJ:MM"),
                    ({"start": "19:00", "end": "19:00"}, "sama"), ({"jitter_minutes": 999}, "sebaran"),
                    ({"max_kbps": -1}, "kecepatan")):
        r = client.put("/api/dlp/agent-update/window", headers=h, json={"window": w})
        assert r.status_code == 400 and want in r.json()["detail"], (w, r.text)


def test_pilot_rollout_signed_entry() -> None:
    _stop_all()
    h = _head("admin")
    a, b = _pc("PC-IT-01"), _pc("PC-KEU-01")
    _pull(a), _pull(b)          # the PCs are known to the panel
    seq0 = dlp_agent_update.seq("default")
    r = client.post("/api/dlp/agent-update/rollouts", headers=h,
                    json={"version": "2.14.1", "stage": "pilot", "pilot_hosts": ["pc-it-01"],
                          "note": "uji pilot"})
    assert r.status_code == 200, r.text
    o = r.json()
    assert o["active"]["version"] == "2.14.1" and o["seq"] == seq0 + 1
    assert [x for x in o["hosts"] if x["host"] == "PC-IT-01"][0]["in_ring"]
    assert _audit("DLP_AGENT_UPDATE_ROLLOUT")
    # second active rollout refused
    r = client.post("/api/dlp/agent-update/rollouts", headers=h, json={"version": "2.14.1",
                                                                         "stage": "all"})
    assert r.status_code == 400 and "berjalan" in r.json()["detail"]
    ca, cb = _pull(a), _pull(b)
    assert "update_payload" in ca and "update_payload" not in cb
    body = json.loads(base64.b64decode(ca["update_payload"]))
    assert body["kind"] == "agent_update" and body["host"] == "PC-IT-01"
    assert set(body["packages"]) == {"windows", "linux", "macos"}
    assert body["packages"]["linux"]["sha256"] == hashlib.sha256(
        BLOBS["cakra-dlp-linux-2.14.1.tar.gz"]).hexdigest()
    fp = dlp_playbooks.key_fingerprint()
    got = cakra_updater.verify_entry(ca, fp, "default", "PC-IT-01", 0)
    assert got["version"] == "2.14.1" and got["seq"] == o["seq"]
    for pin, host, tenant in ((fp, "PC-KEU-01", "default"), (fp, "PC-IT-01", "acme"),
                              ("", "PC-IT-01", "default"), ("ab" * 32, "PC-IT-01", "default")):
        try:
            cakra_updater.verify_entry(ca, pin, tenant, host, 0)
            raise AssertionError("accepted %s %s" % (host, tenant))
        except PolicyRejected:
            pass
    try:   # replay below the high-water seq
        cakra_updater.verify_entry(ca, fp, "default", "PC-IT-01", o["seq"] + 1)
        raise AssertionError("replay accepted")
    except PolicyRejected:
        pass


def test_pause_resume_widen_stop() -> None:
    h = _head("admin")
    a, b = _pc("PC-IT-02"), _pc("PC-HR-01")
    o = client.get("/api/dlp/agent-update", headers=h).json()
    rid, s1 = o["active"]["id"], o["seq"]
    client.put("/api/dlp/agent-update/rollouts/%d" % rid, headers=h,
               json={"pilot_hosts": ["PC-IT-02"]})
    assert "update_payload" in _pull(a)
    r = client.put("/api/dlp/agent-update/rollouts/%d" % rid, headers=h, json={"status": "paused"})
    assert r.status_code == 200 and r.json()["active"]["status"] == "paused"
    assert "update_payload" not in _pull(a)
    r = client.put("/api/dlp/agent-update/rollouts/%d" % rid, headers=h, json={"status": "running"})
    s2 = r.json()["seq"]
    assert s2 > s1
    assert json.loads(base64.b64decode(_pull(a)["update_payload"]))["seq"] == s2
    # department ring
    uid = iam.create_unit("default", "HRD", "SDM", actor="t")["id"]
    dlp_device_policy.set_host_unit("default", "PC-HR-01", uid, "t")
    assert "update_payload" not in _pull(b)
    r = client.put("/api/dlp/agent-update/rollouts/%d" % rid, headers=h,
                   json={"stage": "units", "unit_ids": [uid]})
    assert r.status_code == 200, r.text
    assert "update_payload" in _pull(b)
    r = client.put("/api/dlp/agent-update/rollouts/%d" % rid, headers=h, json={"stage": "pilot"})
    assert r.status_code == 400 and "diperluas" in r.json()["detail"]
    r = client.put("/api/dlp/agent-update/rollouts/%d" % rid, headers=h, json={"stage": "all"})
    assert r.status_code == 200, r.text
    assert "update_payload" in _pull(_pc("PC-LAIN-09"))
    assert _audit("DLP_AGENT_UPDATE_ROLLOUT_CHANGED")
    # foreign tenant admin sees none of it and cannot change it
    acme = _head("admin", "acme")
    assert client.get("/api/dlp/agent-update", headers=acme).json()["active"] is None
    r = client.put("/api/dlp/agent-update/rollouts/%d" % rid, headers=acme, json={"status": "stopped"})
    assert r.status_code == 404
    assert "update_payload" not in _pull(_pc("PC-ACME-1", tenant="acme"))
    r = client.put("/api/dlp/agent-update/rollouts/%d" % rid, headers=h, json={"status": "stopped"})
    assert r.json()["active"] is None
    assert "update_payload" not in _pull(a)
    r = client.put("/api/dlp/agent-update/rollouts/%d" % rid, headers=h, json={"status": "running"})
    assert r.status_code == 400


def test_window_in_entry_and_audited() -> None:
    _stop_all()
    h = _head("admin")
    r = client.put("/api/dlp/agent-update/window", headers=h,
                   json={"window": {"mode": "now", "jitter_minutes": 5, "max_kbps": 512}})
    assert r.status_code == 200 and r.json()["window"]["mode"] == "now"
    assert _audit("DLP_AGENT_UPDATE_WINDOW")
    client.post("/api/dlp/agent-update/rollouts", headers=h,
                json={"version": "2.14.1", "stage": "all"})
    body = json.loads(base64.b64decode(_pull(_pc("PC-WIN-01"))["update_payload"]))
    assert body["window"]["mode"] == "now" and body["window"]["max_kbps"] == 512
    assert body["expires_at"] - body["issued_at"] == dlp_agent_update.UPDATE_TTL
    _stop_all()


def test_rollback_rollout_short_lived() -> None:
    _stop_all()
    h = _head("admin")
    r = client.post("/api/dlp/agent-update/rollouts", headers=h,
                    json={"version": "2.14.0", "stage": "all", "action": "rollback"})
    assert r.status_code == 200, r.text
    body = json.loads(base64.b64decode(_pull(_pc("PC-RB-01", version="2.14.1"))["update_payload"]))
    assert body["action"] == "rollback" and set(body["packages"]) == {"linux"}
    assert body["expires_at"] - body["issued_at"] == dlp_agent_update.ROLLBACK_TTL
    _stop_all()


def test_package_download() -> None:
    pc = _pc("PC-DL-01")
    name = "cakra-dlp-linux-2.14.1.tar.gz"
    data = BLOBS[name]
    assert client.get("/api/dlp/agent/update/package/" + name).status_code == 401
    r = client.get("/api/dlp/agent/update/package/" + name, headers=pc)
    assert r.status_code == 200 and r.content == data
    r = client.get("/api/dlp/agent/update/package/" + name, headers={**pc, "Range": "bytes=1000-"})
    assert r.status_code == 206 and r.content == data[1000:]
    assert r.headers["content-range"] == "bytes 1000-%d/%d" % (len(data) - 1, len(data))
    r = client.get("/api/dlp/agent/update/package/" + name,
                   headers={**pc, "Range": "bytes=%d-" % len(data)})
    assert r.status_code == 416
    for bad in ("cakra-dlp-python-2.14.0.zip", "notes.txt", "..%2Fapp.py", "x.tar.gz"):
        assert client.get("/api/dlp/agent/update/package/" + bad, headers=pc).status_code == 404, bad
    uid = iam.create_unit("default", "WEBX", "Web", actor="t")["id"]
    web = dlp.create_ingest_token("web", name="ext", actor="t", unit_id=uid)
    r = client.get("/api/dlp/agent/update/package/" + name, headers={"X-DLP-Token": web["token"]})
    assert r.status_code == 403


def test_status_report_and_alert() -> None:
    pc = _pc("PC-RPT-01")
    _pull(pc, {"X-Cakra-Update": "state=downloading target=2.14.1 rollout=7 seq=9"})
    o = client.get("/api/dlp/agent-update", headers=_head("admin")).json()
    row = [x for x in o["hosts"] if x["host"] == "PC-RPT-01"][0]
    assert row["upd_state"] == "downloading" and row["upd_target"] == "2.14.1"
    assert o["counts"]["updating"] >= 1
    _pull(pc, {"X-Cakra-Update": "state=rolled_back target=2.14.1 rollout=7 seq=9",
               "X-Cakra-Update-Detail": "agen 2.14.1 tidak melapor sehat dalam 10 menit"})
    _pull(pc, {"X-Cakra-Update": "state=rolled_back target=2.14.1 rollout=7 seq=9"})   # once
    o = client.get("/api/dlp/agent-update", headers=_head("admin")).json()
    logs = [x for x in o["log"] if x["host"] == "PC-RPT-01"]
    assert [x["state"] for x in logs] == ["rolled_back"], logs
    assert o["counts"]["rolled_back"] >= 1
    assert len(_audit("DLP_AGENT_UPDATE_ROLLED_BACK")) == 1
    state = client.get("/api/dlp/state", headers=_head("admin")).json()
    evs = [e for e in state["events"] if "Update agen gagal" in json.dumps(e)]
    assert evs, "rolled back update is not a DLP event"
    # garbage header ignored, nothing stored
    _pull(_pc("PC-RPT-02"), {"X-Cakra-Update": "state=pwned target=../x"})
    with events.db() as c:
        assert not c.execute("SELECT 1 FROM dlp_update_status WHERE host='PC-RPT-02'").fetchone()


def test_outdated_counts() -> None:
    _pull(_pc("PC-OLD-01", version="2.13.0", osl="Windows 11"))
    o = client.get("/api/dlp/agent-update", headers=_head("admin")).json()
    row = [x for x in o["hosts"] if x["host"] == "PC-OLD-01"][0]
    assert row["outdated"] and not row["auto"] and row["os"] == "windows"
    assert o["counts"]["manual"] >= 1
    assert any(v["version"] == "2.13.0" and v["windows"] >= 1 for v in o["per_version"])


def test_old_agents_ignore_and_other_payloads_differ() -> None:
    """A signed update entry is not a valid agent policy (kind / shape differ)."""
    import agent_policy
    _stop_all()
    h = _head("admin")
    client.post("/api/dlp/agent-update/rollouts", headers=h, json={"version": "2.14.1", "stage": "all"})
    cfg = _pull(_pc("PC-KIND-01"))
    fake = {"policy_version": 99, "policy_payload": cfg["update_payload"],
            "policy_signature": cfg["update_signature"], "policy_pubkey": cfg["update_pubkey"],
            "policy_key_sha256": cfg["update_key_sha256"], "tenant": "default"}
    store = agent_policy.PolicyStore(tmpdir(prefix="c90-pol-"), {}, log_fn=lambda *a: None)
    assert not store.offer(fake) and store.state == "rejected"
    _stop_all()


def test_ui_pieces() -> None:
    page = (ROOT / "server/web/templates/ui/pengaturan.html").read_text("utf-8")
    assert 'data-tab="update"' in page and 'id="panel-update"' in page
    assert "pengaturan-update.js?v=1" in page
    js = client.get("/static/ui/assets/js/pages/pengaturan-update.js")
    assert js.status_code == 200
    allow = js.text.split("CakraAct.allow(", 1)[1].split(")", 1)[0]
    for fn in ("upCreate", "upPause", "upWiden", "upStop", "upWindow", "upStage"):
        assert '"%s"' % fn in allow, fn
    stripped = js.text.replace("Cakra.confirm(", "").replace("Cakra.ask(", "")
    assert "confirm(" not in stripped and "alert(" not in stripped and "prompt(" not in stripped
    guide = (ROOT / "server/web/templates/ui/panduan.html").read_text("utf-8")
    assert "Update agen otomatis" in guide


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
