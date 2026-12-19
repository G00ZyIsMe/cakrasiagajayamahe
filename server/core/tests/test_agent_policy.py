"""CAKRA-35: endpoint agent policy per tenant, from the web to the Python agent.

Run from the project root:
    python3 -m server.core.tests.test_agent_policy
"""
from __future__ import annotations

import base64
import json
import os
import sys
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import traceback
import zipfile
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-agent-policy-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"  # auth on: roles count
os.environ.setdefault("GARUDA_DEMO_MODE", "1")

ROOT = Path(__file__).resolve().parents[3]
AGENT = ROOT / "agent" / "python"
sys.path.insert(0, str(AGENT))

import agent_policy  # noqa: E402
import dlp_agent  # noqa: E402
from server.core import (auth, dlp, dlp_playbooks, dlp_policy, events,  # noqa: E402
                         secure_audit, tenancy)

PW = "Rahasia#2026x"
TMP = Path(tmpdir(prefix="py-policy-"))
_N = iter(range(10**6))
_CLIENT = []


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    dlp.init_db()
    dlp_playbooks.init_db()
    tenancy.create_tenant("acme")


def _client():
    if not _CLIENT:
        from starlette.testclient import TestClient
        from server import app as appmod
        _CLIENT.append(TestClient(appmod.app))
    return _CLIENT[0]


def _head(role: str, tenant: str = "") -> dict:
    name = "pol-%s-%s" % (role, tenant or "default")
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant=tenant)
    return {"Authorization": "Bearer "
            + auth.create_session(auth.get_user_by_username(name))["token"]}


def _audit(action: str) -> list[dict]:
    return [a for a in secure_audit.list_log(1000) if a["action"] == action]


def _detail(row: dict) -> dict:
    raw = row.get("detail_json") or row.get("detail") or "{}"
    return raw if isinstance(raw, dict) else json.loads(raw)


def _raises(exc, fn, *a, **kw):
    try:
        fn(*a, **kw)
    except exc as e:  # noqa: BLE001
        return e
    raise AssertionError("no %s from %s" % (exc.__name__, getattr(fn, "__name__", fn)))


def _reset(tenant: str) -> None:
    with events.db(write=True) as c:
        for t in ("dlp_agent_policy", "dlp_agent_policy_history", "dlp_agent_status"):
            c.execute("DELETE FROM %s WHERE tenant_id=?" % t, (tenant,))
    dlp_policy._signed.clear()


def _token(tenant: str = "default", shared: bool = False) -> str:
    return dlp.create_ingest_token("endpoint", "pc", actor="test", tenant=tenant,
                                   shared=shared)["token"]


def _signed_body(body: dict) -> dict:
    """A payload signed with the real server key, with any content."""
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    return {"policy_version": body.get("version"),
            "policy_payload": base64.b64encode(raw).decode(),
            "policy_signature": dlp_playbooks.sign_bytes(raw),
            "policy_pubkey": dlp_playbooks.public_key(),
            "policy_key_sha256": dlp_playbooks.key_fingerprint(),
            "tenant": body.get("tenant")}


# ── server: validation and storage ──────────────────────────────────────────
def test_validation_refuses_bad_values() -> None:
    bad = [
        {"nope": 1},
        {"channels": {"clipboard": False, "removable": False, "print": False,
                      "cloud": False, "network": False, "local": False}},
        {"channels": {"usb": True}},
        {"channels": {"clipboard": "yes"}},
        {"watch_paths": ["relatif\\folder"]},
        {"watch_paths": ["C:\\Data\\..\\Windows"]},
        {"watch_paths": ["C:\\Da|ta"]},
        {"watch_paths": ["C:\\" + "a" * 300]},
        {"watch_paths": ["C:\\d%d" % i for i in range(51)]},
        {"file_types": ["exe!"]},
        {"file_types": []},
        {"max_file_mb": 0}, {"max_file_mb": 101}, {"max_file_mb": "8.5"}, {"max_file_mb": True},
        {"scan_interval": 5}, {"scan_interval": 99999},
        {"prevent_destinations": ["cloud"]},
        {"report_destinations": ["mars"]},
        {"prevent_destinations": ["removable"], "report_destinations": ["removable"]},
    ]
    for values in bad:
        _raises(dlp_policy.PolicyError, dlp_policy.validate, values)
    ok = dlp_policy.validate({"watch_paths": ["%USERPROFILE%\\Documents", "\\\\nas\\share",
                                              "C:\\Data", "c:\\data"],
                              "file_types": ["PDF", ".docx"], "max_file_mb": "20"})
    assert ok["watch_paths"] == ["%USERPROFILE%\\Documents", "\\\\nas\\share", "C:\\Data"], ok
    assert ok["file_types"] == [".pdf", ".docx"] and ok["max_file_mb"] == 20, ok


def test_save_versions_and_audits_old_and_new() -> None:
    _reset("default")
    assert dlp_policy.get("default")["version"] == 0
    first = dlp_policy.save({"watch_paths": ["C:\\Data"]}, "pol-admin", "default")
    assert first["version"] == 1, first
    second = dlp_policy.save({"watch_paths": ["C:\\Data", "D:\\Arsip"]}, "pol-admin", "default")
    assert second["version"] == 2, second
    same = dlp_policy.save({"watch_paths": ["C:\\Data", "D:\\Arsip"]}, "pol-admin", "default")
    assert same["version"] == 2 and same["changed"] == {}, same
    rows = _audit("DLP_AGENT_POLICY_CHANGED")
    last = _detail(rows[0])
    assert last["version"] == 2 and last["old_version"] == 1, last
    assert last["changes"]["watch_paths"] == {"old": ["C:\\Data"],
                                              "new": ["C:\\Data", "D:\\Arsip"]}, last
    assert len([r for r in rows if _detail(r)["tenant"] == "default"]) >= 2
    _raises(dlp_policy.VersionConflict, dlp_policy.save, {"max_file_mb": 9}, "pol-admin",
            "default", expected_version=1)
    assert [h["version"] for h in dlp_policy.history("default")][:2] == [2, 1]


def test_version_never_goes_below_what_pcs_run() -> None:
    """After a database restore PCs would refuse every new version as a replay."""
    _reset("acme")
    dlp_policy.record("acme", "WS-ACME-1", "2.5.0", "7", "applied")
    out = dlp_policy.save({"max_file_mb": 12}, "pol-admin", "acme")
    assert out["version"] == 8, out
    _reset("acme")


# ── server: API, roles, tenants ─────────────────────────────────────────────
def test_only_admins_change_policy() -> None:
    _reset("default")
    c = _client()
    body = {"policy": {"watch_paths": ["C:\\Rahasia"]}}
    for role in ("operator", "auditor", "supervisor", "investigator", "user"):
        r = c.put("/api/dlp/agent/policy", json=body, headers=_head(role))
        assert r.status_code == 403, (role, r.status_code)
        assert c.get("/api/dlp/agent/policy", headers=_head(role)).status_code == 403, role
        assert c.get("/api/settings/overview", headers=_head(role)).status_code == 403, role
    assert c.put("/api/dlp/agent/policy", json=body).status_code == 401
    assert dlp_policy.get("default")["version"] == 0
    for role in ("admin", "superadmin"):
        r = c.put("/api/dlp/agent/policy", json=body, headers=_head(role))
        assert r.status_code == 200, (role, r.text)
    r = c.put("/api/dlp/agent/policy", json={"policy": {"scan_interval": 1}},
              headers=_head("admin"))
    # CAKRA-41 U9: the message names the field as on screen, the key comes in `field`
    assert r.status_code == 400 and r.json()["field"] == "scan_interval", r.text
    assert r.json()["detail"].startswith("Interval scan (detik)"), r.text
    r = c.put("/api/dlp/agent/policy", json={**body, "expected_version": 0},
              headers=_head("admin"))
    assert r.status_code == 409, r.text
    g = c.get("/api/dlp/agent/policy", headers=_head("admin")).json()
    assert g["version"] == 1 and g["policy"]["watch_paths"] == ["C:\\Rahasia"], g
    actors = {r["actor"] for r in _audit("DLP_AGENT_POLICY_CHANGED")}
    assert "pol-admin-default" in actors, actors
    # every staff role may see which PCs are behind
    assert c.get("/api/dlp/agent/policy/status", headers=_head("auditor")).status_code == 200


def test_tenants_are_isolated() -> None:
    _reset("default")
    _reset("acme")
    c = _client()
    acme = _head("admin", "acme")
    r = c.put("/api/dlp/agent/policy", json={"policy": {"watch_paths": ["C:\\Acme"]}},
              headers=acme)
    assert r.status_code == 200 and r.json()["tenant"] == "acme", r.text
    assert dlp_policy.get("default")["version"] == 0
    # an acme admin cannot name another tenant
    r = c.put("/api/dlp/agent/policy?tenant=default",
              json={"policy": {"watch_paths": ["C:\\X"]}}, headers=acme)
    assert r.status_code == 403, r.text
    # superadmin picks one explicitly
    r = c.get("/api/dlp/agent/policy?tenant=acme", headers=_head("superadmin")).json()
    assert r["policy"]["watch_paths"] == ["C:\\Acme"], r
    # the agent of each tenant gets its own policy only
    conf_acme = c.get("/api/dlp/agent/config", headers={"X-DLP-Token": _token("acme"),
                                                        "X-Cakra-Host": "WS-ACME"}).json()
    conf_def = c.get("/api/dlp/agent/config", headers={"X-DLP-Token": _token("default"),
                                                       "X-Cakra-Host": "WS-DEF"}).json()
    assert conf_acme["policy_version"] == 1 and conf_def["policy_version"] == 0
    body = json.loads(base64.b64decode(conf_acme["policy_payload"]))
    assert body["tenant"] == "acme" and body["policy"]["watch_paths"] == ["C:\\Acme"], body
    hosts = {h["host"] for h in c.get("/api/dlp/agent/policy/status",
                                      headers=acme).json()["hosts"]}
    assert hosts == {"WS-ACME"}, hosts
    _reset("acme")


def test_config_pull_records_version_and_fleet() -> None:
    _reset("default")
    c = _client()
    tok = _token(shared=True)  # one old shared token reports four PCs (CAKRA-53)
    conf = c.get("/api/dlp/agent/config", headers={"X-DLP-Token": tok}).json()
    # no policy yet: the defaults that used to be fixed in code, no signed policy
    assert conf["policy_version"] == 0 and "policy_payload" not in conf, conf
    assert conf["prevent_destinations"] == ["removable", "clipboard"], conf
    dlp_policy.save({"prevent_destinations": ["removable"],
                     "report_destinations": ["clipboard", "local"]}, "pol-admin", "default")
    h = {"X-DLP-Token": tok, "X-Cakra-Host": "WS-01", "X-Cakra-Agent-Version": "2.5.0",
         "X-Cakra-Policy-Version": "1", "X-Cakra-Policy-State": "applied"}
    conf = c.get("/api/dlp/agent/config", headers=h).json()
    assert conf["policy_version"] == 1 and conf["prevent_destinations"] == ["removable"], conf
    c.get("/api/dlp/agent/config", headers={**h, "X-Cakra-Host": "WS-02",
                                            "X-Cakra-Policy-Version": "0",
                                            "X-Cakra-Policy-State": "local"})
    c.get("/api/dlp/agent/config", headers={**h, "X-Cakra-Host": "WS-03<script>",
                                            "X-Cakra-Agent-Version": "evil"})
    dlp_policy.save({"max_file_mb": 20}, "pol-admin", "default")
    c.get("/api/dlp/agent/config", headers={**h, "X-Cakra-Host": "WS-04",
                                            "X-Cakra-Policy-Version": "2"})
    fl = c.get("/api/dlp/agent/policy/status", headers=_head("admin")).json()
    by = {x["host"]: x for x in fl["hosts"]}
    assert fl["current_version"] == 2, fl
    assert by["WS-04"]["status"] == "current" and by["WS-01"]["status"] == "behind", by
    assert by["WS-02"]["status"] == "behind" and by["WS-02"]["policy_state"] == "local", by
    assert "WS-03script" in by and by["WS-03script"]["agent_version"] == "", by
    assert fl["counts"]["current"] == 1 and fl["counts"]["behind"] == 3, fl
    # a panel login (no token) does not show up as a PC
    c.get("/api/dlp/agent/config", headers={**_head("admin"), "X-Cakra-Host": "PANEL"})
    assert "PANEL" not in {x["host"] for x in dlp_policy.fleet("default")["hosts"]}


def test_overview_hides_secrets() -> None:
    os.environ["GARUDA_LDAP_URL"] = "ldaps://dc.contoh.id"
    os.environ["GARUDA_LDAP_BIND_DN"] = "CN=svc,DC=contoh,DC=id"
    os.environ["GARUDA_LDAP_BIND_PASSWORD"] = "SangatRahasia#99"
    os.environ["GARUDA_LDAP_BASE_DN"] = "DC=contoh,DC=id"
    try:
        r = _client().get("/api/settings/overview", headers=_head("admin"))
        assert r.status_code == 200, r.text
        assert "SangatRahasia" not in r.text, r.text
        o = r.json()
        assert o["ldap"]["configured"] and o["ldap"]["password_set"], o
        assert "retention_days" in o["remote"] and o["platform"] is True, o
        acme = _client().get("/api/settings/overview", headers=_head("admin", "acme")).json()
        assert acme["platform"] is False and acme["tenant"] == "acme", acme
    finally:
        for k in ("URL", "BIND_DN", "BIND_PASSWORD", "BASE_DN"):
            os.environ.pop("GARUDA_LDAP_" + k, None)


def test_settings_page_admin_only() -> None:
    c = _client()
    for role, code in (("admin", 200), ("superadmin", 200), ("operator", 403),
                       ("auditor", 403)):
        h = _head(role)
        c.cookies.clear()
        r = c.get("/pengaturan.html", headers=h, follow_redirects=False)
        assert r.status_code == code, (role, r.status_code)
        if code == 200:
            assert "Pengaturan" in r.text and "/api/dlp/agent/policy" in with_scripts(r.text)


# ── agent: verification ─────────────────────────────────────────────────────
def _store(cfg=None) -> agent_policy.PolicyStore:
    d = TMP / ("st%d" % next(_N)) / "state"   # high-water file sits in the parent
    d.mkdir(parents=True)
    return agent_policy.PolicyStore(str(d), cfg or {}, log_fn=lambda *a: None)


def _pull(tenant: str = "default") -> dict:
    return dlp.agent_config({"tenant_id": tenant})


def test_agent_refuses_unsigned_broken_and_old() -> None:
    _reset("default")
    dlp_policy.save({"watch_paths": ["C:\\V1"]}, "pol-admin", "default")
    v1 = _pull()
    st = _store()
    assert st.offer(v1) and st.version == 1 and st.state == "applied"
    dlp_policy.save({"watch_paths": ["C:\\V2"]}, "pol-admin", "default")
    v2 = _pull()
    # unsigned
    for strip in ("policy_signature", "policy_payload", "policy_pubkey"):
        bad = {k: v for k, v in v2.items() if k != strip}
        assert not st.offer(bad) and st.state == "rejected", strip
        assert st.policy["watch_paths"] == ["C:\\V1"]
    # payload changed after signing
    body = json.loads(base64.b64decode(v2["policy_payload"]))
    body["policy"]["watch_paths"] = ["C:\\Jahat"]
    forged = {**v2, "policy_payload": base64.b64encode(json.dumps(body).encode()).decode()}
    assert not st.offer(forged) and "tanda tangan" in st.error, st.error
    # a different key (an attacker's own signed policy)
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa, padding
    from cryptography.hazmat.primitives import hashes
    key = _rsa.generate_private_key(public_exponent=65537, key_size=2048)
    raw = base64.b64decode(v2["policy_payload"])
    nums = key.public_key().public_numbers()
    pub = {"n": base64.b64encode(nums.n.to_bytes(256, "big")).decode(),
           "e": base64.b64encode(nums.e.to_bytes(3, "big")).decode()}
    other = {**v2, "policy_pubkey": pub, "policy_key_sha256": agent_policy.key_fingerprint(pub),
             "policy_signature": base64.b64encode(key.sign(raw, padding.PKCS1v15(),
                                                           hashes.SHA256())).decode()}
    assert not st.offer(other) and "kunci" in st.error, st.error
    # the right one
    assert st.offer(v2) and st.version == 2 and st.policy["watch_paths"] == ["C:\\V2"]
    # replay of version 1
    assert not st.offer(v1) and "tidak lebih baru" in st.error, st.error
    assert st.version == 2 and st.state == "rejected"
    # the same version again is no change and clears the rejection
    assert not st.offer(v2) and st.state == "applied"


def test_agent_refuses_signed_but_invalid_content() -> None:
    st = _store()
    good = dict(dlp_policy.DEFAULT_POLICY)
    assert st.offer(_signed_body({"schema": 1, "tenant": "default", "version": 50,
                                  "policy": good}))
    for pol in ({**good, "max_file_mb": 5000}, {**good, "scan_interval": 1},
                {**good, "watch_paths": ["C:\\a\\..\\b"]}, {**good, "file_types": ["exe"]},
                {**good, "prevent_destinations": ["cloud"]},
                {**good, "channels": {k: False for k in good["channels"]}}, "x"):
        assert not st.offer(_signed_body({"schema": 1, "tenant": "default", "version": 51,
                                          "policy": pol})), pol
        assert st.version == 50, pol
    assert not st.offer(_signed_body({"schema": 2, "tenant": "default", "version": 52,
                                      "policy": good}))
    # a signed policy of another tenant
    assert not st.offer({**_signed_body({"schema": 1, "tenant": "acme", "version": 60,
                                         "policy": good}), "tenant": "acme"})
    assert "tenant" in st.error and st.version == 50, st.error


def test_agent_pin_and_saved_state() -> None:
    _reset("default")
    dlp_policy.save({"watch_paths": ["C:\\Pin"]}, "pol-admin", "default")
    conf = _pull()
    pinned = _store({"policy_key_sha256": "0" * 64})
    assert not pinned.offer(conf) and "pin" in pinned.error, pinned.error
    ok = _store({"policy_key_sha256": dlp_playbooks.key_fingerprint()})
    assert ok.offer(conf)
    # restart: the saved policy is checked again and used without the panel
    again = agent_policy.PolicyStore(os.path.dirname(ok.path), {}, log_fn=lambda *a: None)
    assert again.version == 1 and again.policy["watch_paths"] == ["C:\\Pin"]
    # somebody edits the saved file: not used
    saved = json.loads(Path(ok.path).read_text())
    body = json.loads(base64.b64decode(saved["payload"]))
    body["policy"]["watch_paths"] = ["C:\\Lain"]
    saved["payload"] = base64.b64encode(json.dumps(body).encode()).decode()
    Path(ok.path).write_text(json.dumps(saved))
    broken = agent_policy.PolicyStore(os.path.dirname(ok.path), {}, log_fn=lambda *a: None)
    assert broken.version == 0 and broken.policy is None


def test_agent_high_water_survives_deleted_state() -> None:
    """CAKRA-40 M4: deleting state/policy.json or reinstalling must not take the
    agent back to version 0 (old signed policy replayed) or to a new key."""
    _reset("default")
    dlp_policy.save({"watch_paths": ["C:\\H1"]}, "pol-admin", "default")
    v1 = _pull()
    dlp_policy.save({"watch_paths": ["C:\\H2"]}, "pol-admin", "default")
    v2 = _pull()
    st = _store()
    assert st.offer(v1) and st.offer(v2) and st.version == 2
    state_dir = os.path.dirname(st.path)
    assert os.path.exists(os.path.join(os.path.dirname(state_dir), "policy.highwater"))
    os.remove(st.path)                       # the empty-state rollback
    again = agent_policy.PolicyStore(state_dir, {}, log_fn=lambda *a: None)
    assert again.version == 0 and again.floor.get("version") == 2
    assert not again.offer(v1) and "tidak lebih baru" in again.error, again.error
    assert not again.offer(v2), "same version is not newer than the high-water mark"
    dlp_policy.save({"watch_paths": ["C:\\H3"]}, "pol-admin", "default")
    assert again.offer(_pull()) and again.version == 3
    # the key seen before is kept as the pin
    os.remove(again.path)
    third = agent_policy.PolicyStore(state_dir, {}, log_fn=lambda *a: None)
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa, padding
    from cryptography.hazmat.primitives import hashes
    key = _rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = key.public_key().public_numbers()
    pub = {"n": base64.b64encode(nums.n.to_bytes(256, "big")).decode(),
           "e": base64.b64encode(nums.e.to_bytes(3, "big")).decode()}
    nxt = _pull()
    body = json.loads(base64.b64decode(nxt["policy_payload"]))
    body["version"] = 99
    raw = json.dumps(body).encode()
    evil = {**nxt, "policy_payload": base64.b64encode(raw).decode(), "policy_pubkey": pub,
            "policy_key_sha256": agent_policy.key_fingerprint(pub), "policy_version": 99,
            "policy_signature": base64.b64encode(key.sign(raw, padding.PKCS1v15(),
                                                          hashes.SHA256())).decode()}
    assert not third.offer(evil) and "kunci" in third.error, third.error


def test_agent_high_water_is_bound_to_its_panel() -> None:
    """A PC moved to another panel (or given another -PolicyKeyPin) by an admin must
    not refuse every policy of the new panel; the same panel stays protected."""
    _reset("default")
    dlp_policy.save({"watch_paths": ["C:\\P1"]}, "pol-admin", "default")
    v1 = _pull()
    dlp_policy.save({"watch_paths": ["C:\\P2"]}, "pol-admin", "default")
    v2 = _pull()
    a = _store({"panel_url": "https://Panel-A.test:8443/"})
    assert a.offer(v1) and a.offer(v2) and a.version == 2
    state_dir = os.path.dirname(a.path)
    os.remove(a.path)
    quiet = lambda *x: None  # noqa: E731
    same = agent_policy.PolicyStore(state_dir, {"panel_url": "https://panel-a.test:8443"}, quiet)
    assert same.floor.get("version") == 2 and not same.offer(v1), "same panel: replay refused"
    moved = agent_policy.PolicyStore(state_dir, {"panel_url": "https://panel-b.test"}, quiet)
    assert moved.floor == {} and moved.offer(v1) and moved.version == 1
    os.remove(moved.path)
    repinned = agent_policy.PolicyStore(state_dir, {"panel_url": "https://panel-b.test",
                                                    "policy_key_sha256": "f" * 64}, quiet)
    assert repinned.floor == {}, "another pin from the installer starts clean"


def test_agent_refuses_weak_panel_keys() -> None:
    import cakra_shipper as _sh  # noqa: F401
    def b64(i, n):
        return base64.b64encode(i.to_bytes(n, "big")).decode()
    big = (1 << 2047) | 1
    assert agent_policy.check_pubkey({"n": b64(big, 256), "e": b64(65537, 3)}) is None
    for n, e in ((((1 << 1023) | 1), 65537), (big, 3), (big, 65538), (big, 1)):
        try:
            agent_policy.check_pubkey({"n": b64(n, 256), "e": b64(e, 4)})
        except agent_policy.PolicyRejected:
            continue
        raise AssertionError("weak key accepted: %d bits e=%d" % (n.bit_length(), e))
    for bad in ({}, {"n": "!!", "e": "AQAB"}):
        try:
            agent_policy.check_pubkey(bad)
        except agent_policy.PolicyRejected:
            continue
        raise AssertionError("unreadable key accepted")


# ── agent: applying it ──────────────────────────────────────────────────────
class Pc:
    """An agent wired to the test server through the shipper's _request."""

    def __init__(self, config=None, token="", tenant="default"):
        n = next(_N)
        self.dir = TMP / ("pc%d" % n)
        self.local = self.dir / "Lokal"
        self.web = self.dir / "DariPanel"
        for d in (self.local, self.web):
            d.mkdir(parents=True)
        cfg = config if config is not None else json.loads(
            (AGENT / "dlp_config.json").read_text("utf-8"))
        cfg.update({"scan_paths": [str(self.local)], "watch_paths": [str(self.local)],
                    "agent_state_dir": str(self.dir / "state"),
                    "panel_url": "https://panel.test", "dlp_token": token or _token(tenant),
                    "actions_config": {"quarantine_dir": str(self.dir / "q"),
                                       "encrypted_dir": str(self.dir / "e"),
                                       "log_db_path": str(self.dir / "log.db"),
                                       "report_dir": str(self.dir / "r")}})
        self.cfg_path = self.dir / "config.json"
        self.cfg_path.write_text(json.dumps(cfg), "utf-8")
        self.seen = []
        self.agent = dlp_agent.DLPAgent(config_path=str(self.cfg_path))
        self._wire()

    def _wire(self):
        client, tok = _client(), self.agent.config["dlp_token"]

        def req(method, path, payload=None, timeout=None, extra_headers=None):
            self.seen.append(dict(extra_headers or {}))
            r = client.request(method, path, json=payload,
                               headers={"X-DLP-Token": tok, **(extra_headers or {})})
            return 200 <= r.status_code < 300, r.status_code, r.text
        self.agent.shipper._request = req

    def roots(self):
        return self.agent.vectors["local"].roots()

    def close(self):
        self.agent.close()


def test_watched_folder_change_reaches_agent_on_next_pull() -> None:
    _reset("default")
    pc = Pc()
    try:
        info = pc.agent.apply_server_config()
        assert info and info["policy_version"] == 0, info
        assert [os.path.abspath(r) for r in pc.roots()] == [str(pc.local)], pc.roots()
        # admin changes the watched folder in the web
        r = _client().put("/api/dlp/agent/policy", headers=_head("admin"), json={
            "policy": {"watch_paths": [str(pc.web)], "file_types": [".csv"],
                       "scan_interval": 120,
                       "channels": {"clipboard": False}}})
        assert r.status_code == 200, r.text
        info = pc.agent.apply_server_config()  # the next pull
        assert info["policy_version"] == 1 and info["policy_state"] == "applied", info
        assert [os.path.abspath(r) for r in pc.roots()] == [str(pc.web)], pc.roots()
        assert pc.agent.config["file_extensions_to_scan"] == [".csv"]
        assert pc.agent.config["policy_scan_interval"] == 120
        assert "clipboard" not in pc.agent.enabled_vectors()
        # the pull after that tells the panel which version runs
        pc.agent.apply_server_config()
        assert pc.seen[-1]["X-Cakra-Policy-Version"] == "1", pc.seen[-1]
        by = {h["host"]: h for h in dlp_policy.fleet("default")["hosts"]}
        me = by[pc.agent.shipper.status_headers()["X-Cakra-Host"]]
        assert me["status"] == "current" and me["agent_version"] == "2.11.0", me
        # panel down: the last good policy stays
        pc.agent.shipper._request = lambda *a, **k: (False, 0, "down")
        assert pc.agent.apply_server_config() is None
        assert [os.path.abspath(r) for r in pc.roots()] == [str(pc.web)]
        # restart while the panel is down: still the panel's folders
        pc.close()
        pc.agent = dlp_agent.DLPAgent(config_path=str(pc.cfg_path))
        assert [os.path.abspath(r) for r in pc.roots()] == [str(pc.web)], pc.roots()
        assert pc.agent.policy_store.version == 1
        pc._wire()
        # an empty folder list in the panel means: the local file again
        dlp_policy.save({"watch_paths": []}, "pol-admin", "default")
        pc.agent.apply_server_config()
        assert [os.path.abspath(r) for r in pc.roots()] == [str(pc.local)], pc.roots()
        assert pc.agent.config["file_extensions_to_scan"] == dlp_policy.DEFAULT_POLICY["file_types"]
    finally:
        pc.close()


def test_invalid_new_policy_keeps_last_good_on_agent() -> None:
    _reset("default")
    dlp_policy.save({"watch_paths": ["C:\\Baik"]}, "pol-admin", "default")
    pc = Pc()
    try:
        pc.agent.apply_server_config()
        assert pc.agent.policy_store.version == 1
        # somebody writes a bad policy straight into the database and the server
        # signs it: the agent still refuses it
        with events.db(write=True) as c:
            c.execute("UPDATE dlp_agent_policy SET version=2, policy_json=? WHERE tenant_id=?",
                      (json.dumps({**dlp_policy.DEFAULT_POLICY, "max_file_mb": 9999}), "default"))
        dlp_policy._signed.clear()
        pc.agent.apply_server_config()
        st = pc.agent.policy_store
        assert st.version == 1 and st.state == "rejected", (st.version, st.state)
        assert pc.agent.config["max_file_mb"] == 8 and pc.agent.config["watch_paths"] == ["C:\\Baik"]
        pc.agent.apply_server_config()
        assert pc.seen[-1]["X-Cakra-Policy-State"] == "rejected", pc.seen[-1]
        assert "max_file_mb" in pc.seen[-1].get("X-Cakra-Policy-Error", ""), pc.seen[-1]
    finally:
        pc.close()


def test_allowed_folder_and_report_list() -> None:
    _reset("default")
    pc = Pc()
    try:
        secret = "nama,nik\nBudi Contoh,3201011505900001\nAni Contoh,3273024107850002\n"
        skip = pc.local / "boleh"
        skip.mkdir()
        (skip / "a.csv").write_text(secret, "utf-8")
        (pc.local / "b.csv").write_text(secret, "utf-8")
        dlp_policy.save({"allowed_paths": [str(skip)]}, "pol-admin", "default")
        pc.agent.apply_server_config()
        sent = []
        pc.agent.shipper.enqueue = sent.append
        pc.agent.shipper.flush = lambda *a, **k: True
        out = pc.agent.run_endpoint(ship=True, vectors=["local"])
        paths = [e["path"] for e in sent]
        assert str(pc.local / "b.csv") in paths and not any("boleh" in p for p in paths), paths
        assert out["hits"] == 1, out
        # local taken off both lists: still logged on the PC, not sent
        dlp_policy.save({"allowed_paths": [str(skip)], "report_destinations": ["cloud"]},
                        "pol-admin", "default")
        pc.agent.apply_server_config()
        (pc.local / "c.csv").write_text(secret + "x\n", "utf-8")
        sent.clear()
        out = pc.agent.run_endpoint(ship=True, vectors=["local"])
        assert out["hits"] == 1 and sent == [], (out, sent)
    finally:
        pc.close()


def test_old_config_file_still_works() -> None:
    """A dlp_config.json from 2.4.0 (no policy keys) and a panel without a policy."""
    _reset("default")
    cfg = json.loads((AGENT / "dlp_config.json").read_text("utf-8"))
    for k in ("policy_key_sha256", "_catatan_kebijakan", "realtime_watch",
              "watch_settle_seconds", "origin_index_max"):
        cfg.pop(k, None)
    cfg["agent_version"] = "2.4.0"
    pc = Pc(config=cfg)
    try:
        info = pc.agent.apply_server_config()
        assert info and info["policy_state"] == "local", info
        assert [os.path.abspath(r) for r in pc.roots()] == [str(pc.local)]
        assert pc.agent.config["server_prevent_destinations"] == ["removable", "clipboard"]
        assert "policy_scan_interval" not in pc.agent.config
        assert set(pc.agent.enabled_vectors()) == set(pc.agent.vectors)
    finally:
        pc.close()


def test_old_agent_still_gets_destination_lists() -> None:
    """Agents before 2.5.0 only read the top level lists; they follow the policy."""
    _reset("default")
    dlp_policy.save({"prevent_destinations": ["removable", "print"],
                     "report_destinations": ["network", "cloud", "local"]}, "pol-admin",
                    "default")
    conf = _client().get("/api/dlp/agent/config",
                         headers={"X-DLP-Token": _token(), "User-Agent": "CakraDlpPy/2.4.0"}).json()
    assert conf["prevent_destinations"] == ["removable", "print"], conf
    assert conf["mode"] in ("detect", "prevent") and conf["confidence_min"] == 0.85, conf
    assert dlp_policy.fleet("default")["hosts"] == []  # no host header, not listed


def test_installer_panel_check_reads_real_answer() -> None:
    """CAKRA-75: panel_check.py accepts this server's config pull and finds the same
    key as the installer pin shown in Pengaturan > Kebijakan."""
    import panel_check
    r = _client().get("/api/dlp/agent/config", headers={"X-DLP-Token": _token("default")})
    shp = type("S", (), {"panel_url": "https://panel", "cfg": {}})()
    res = panel_check.explain(shp, r.status_code == 200, r.status_code, r.text)
    assert res.ok, res.message
    assert panel_check.panel_keys(res.config) == {dlp_playbooks.key_fingerprint()}, res.config
    bad = _client().get("/api/dlp/agent/config", headers={"X-DLP-Token": "cakra_dlp_no"})
    res = panel_check.explain(shp, False, bad.status_code, bad.text)
    assert res.kind == "token" and "dicabut" in res.message, res.message


# ── bundle ──────────────────────────────────────────────────────────────────
def test_bundle_has_policy_module() -> None:
    import remote_agent
    downloads = ROOT / "server" / "web" / "static" / "downloads"
    zips = sorted(downloads.glob("cakra-dlp-python*.zip"))
    assert [z.name for z in zips] == ["cakra-dlp-python-%s.zip" % remote_agent.VERSION], zips
    assert remote_agent.VERSION == "2.11.0"
    with zipfile.ZipFile(zips[0]) as z:
        names = set(z.namelist())
        assert "agent_policy.py" in names, names
        cfg = json.loads(z.read("dlp_config.json"))
        assert cfg["agent_version"] == "2.11.0" and cfg["policy_key_sha256"] == "", cfg
        ps1 = z.read("Install-PythonAgent.ps1").decode("utf-8", "replace")
        assert '"agent_policy.py"' in ps1 and "PolicyKeyPin" in ps1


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
