"""CAKRA-63: USB block policy from the web, a REST API for other systems, and the
signed policy set for the agent 2.7.0 policy engine.

- panel: USB policies per tenant / department / PC, on and off, admin only;
- signed set on GET /api/dlp/agent/config (`policy_set`) that Rangga's
  verify_policy_set accepts; per PC; empty but signed when everything is off;
- API keys: hashed, shown once, scoped, rate limited, revocable, per tenant;
- every change audited with who (user or key), before and after;
- agents up to 2.6.1 keep working (CAKRA-35 policy, top level lists).

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra63_usb_policy_api.py
"""
from __future__ import annotations

import json
import os
import sys
try:  # CAKRA-57: temp dirs removed on exit
    from _pagesrc import with_scripts  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402
    import _rangga_policy_verify as rangga  # noqa: E402
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import with_scripts  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
    from server.core.tests import _rangga_policy_verify as rangga  # noqa: E402
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra63-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ.setdefault("GARUDA_DEMO_MODE", "1")

ROOT = Path(__file__).resolve().parents[3]
AGENT = ROOT / "agent" / "python"
sys.path.insert(0, str(AGENT))

from fastapi.testclient import TestClient  # noqa: E402

import agent_policy  # noqa: E402  (agent 2.6.1, the "old" agent here)
import dlp_agent  # noqa: E402
from server import app as webapp  # noqa: E402
from server.core import (auth, dlp, dlp_device_policy as ddp, dlp_playbooks,  # noqa: E402
                         dlp_policy, events, iam, secure_audit, tenancy)

PW = "Rahasia#2026x"
TMP = Path(tmpdir(prefix="c63-pc-"))
client = TestClient(webapp.app)
_N = iter(range(10**6))
UNITS: dict[str, int] = {}


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    iam.init_db()
    dlp.init_db()
    dlp_playbooks.init_db()
    for t in ("acme", "beta"):
        tenancy.create_tenant(t)
    UNITS["keu"] = iam.create_unit("default", "KEU", "Keuangan", actor="t")["id"]
    UNITS["sdm"] = iam.create_unit("default", "SDM", "SDM", actor="t")["id"]


def _head(role: str, tenant: str = "default") -> dict:
    name = "c63-%s-%s" % (role, tenant)
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant=tenant)
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username(name))["token"]}


def _reset(tenant: str = "default") -> None:
    with events.db(write=True) as c:
        for t in ("dlp_device_policies", "dlp_device_policyset", "dlp_device_host_units",
                  "dlp_device_status", "dlp_device_policy_log", "dlp_api_keys",
                  "dlp_agent_policy", "dlp_agent_policy_history", "dlp_agent_status"):
            c.execute("DELETE FROM %s WHERE tenant_id=?" % t, (tenant,))
    ddp._signed.clear()
    ddp._rate.clear()
    dlp_policy._signed.clear()


def _pc_token(host: str, tenant: str = "default") -> str:
    return dlp.create_ingest_token("endpoint", "pc", actor="t", tenant=tenant, host=host)["token"]


def _pull(host: str, tenant: str = "default", extra: dict | None = None) -> dict:
    r = client.get("/api/dlp/agent/config", headers={
        "X-DLP-Token": _pc_token(host, tenant), "X-Cakra-Host": host, **(extra or {})})
    assert r.status_code == 200, r.text
    return r.json()


def _new(body: dict, role: str = "admin", tenant: str = "default"):
    return client.post("/api/dlp/device-policies", headers=_head(role, tenant), json=body)


def _key(scopes, rate=60, tenant: str = "default") -> str:
    r = client.post("/api/dlp/api-keys", headers=_head("admin", tenant),
                    json={"name": "Web Satlinta", "scopes": scopes, "rate_per_min": rate})
    assert r.status_code == 200, r.text
    return r.json()["key"]


def _audit(action: str) -> list[dict]:
    out = []
    for a in secure_audit.list_log(2000):
        if a["action"] == action:
            raw = a.get("detail_json") or a.get("detail") or "{}"
            a["d"] = raw if isinstance(raw, dict) else json.loads(raw)
            out.append(a)
    return out


# ── panel ───────────────────────────────────────────────────────────────────
def test_admin_makes_tenant_block_and_others_cannot() -> None:
    _reset()
    for role in ("operator", "auditor", "investigator"):
        assert _new({"name": "Blokir USB", "enabled": True}, role).status_code == 403, role
    r = _new({"name": "Blokir semua USB", "action": "block", "scope": "tenant", "enabled": True})
    assert r.status_code == 200, r.text
    p = r.json()["policy"]
    assert p["policy_id"] == "usb-block-all" and p["enabled"] and p["priority"] == 30, p
    # the same rule twice is refused, bad input says why
    assert _new({"name": "Lagi", "scope": "tenant"}).status_code == 400
    assert _new({"name": "x", "scope": "tenant"}).status_code == 400
    assert _new({"name": "Unit hilang", "scope": "unit", "unit_id": 999999}).status_code == 400
    assert _new({"name": "Aksi aneh", "action": "wipe"}).status_code == 400
    # auditor reads, operator cannot toggle
    lst = client.get("/api/dlp/device-policies", headers=_head("auditor")).json()
    assert [x["policy_id"] for x in lst["policies"]] == ["usb-block-all"] and lst["version"] == 1
    assert client.put("/api/dlp/device-policies/usb-block-all/state", headers=_head("operator"),
                      json={"enabled": False}).status_code == 403


def test_toggle_off_and_on_bumps_version_and_is_audited() -> None:
    _reset()
    _new({"name": "Blokir semua USB", "enabled": True})
    h = _head("admin")
    r = client.put("/api/dlp/device-policies/usb-block-all/state", headers=h,
                   json={"enabled": False, "reason": "pindah file laporan"})
    assert r.status_code == 200 and r.json()["changed"] and r.json()["version"] == 2, r.text
    # same state again: nothing changes, no new version
    again = client.put("/api/dlp/device-policies/usb-block-all/state", headers=h,
                       json={"enabled": False}).json()
    assert again == {**again, "changed": False, "version": 2}, again
    client.put("/api/dlp/device-policies/usb-block-all/state", headers=h, json={"enabled": True})
    rows = _audit("DLP_DEVICE_POLICY_TOGGLE")
    off = next(a for a in rows if a["d"]["after"]["enabled"] is False)
    assert off["actor"] == "c63-admin-default" and off["d"]["before"]["enabled"] is True
    assert off["d"]["via"] == "panel" and off["d"]["reason"] == "pindah file laporan"
    hist = ddp.history("default")
    assert [x["change"] for x in hist[:3]] == ["enable", "disable", "create"], hist
    assert hist[1]["before"]["enabled"] is True and hist[1]["after"]["enabled"] is False


# ── signed set ──────────────────────────────────────────────────────────────
def test_signed_set_verifies_with_rangga_engine_and_blocks_usb() -> None:
    _reset()
    _new({"name": "Blokir semua USB", "enabled": True})
    conf = _pull("PC-KEU-01")
    s = conf["policy_set"]
    assert rangga.verify_policy_set(s, dlp_playbooks.public_key()), s
    assert rangga.verify_policy_set(s, s["pubkey"])
    assert s["key_sha256"] == dlp_playbooks.key_fingerprint() == conf.get("policy_key_sha256",
                                                                         s["key_sha256"])
    assert s["version"] == 1 and s["tenant"] == "default" and s["host"] == "PC-KEU-01"
    [p] = s["policies"]
    assert p["match"] == {"vector": ["removable"]} and p["action"] == "block", p
    assert p["device_control"] == {"removable": "block_write"} and p["version"] == 1
    assert p["scope"] == {"kind": "tenant", "tenant": "default"}
    # tampering breaks it: action, version, and another key
    for bad in ({**s, "version": 2},
                {**s, "policies": [{**p, "action": "report"}]},
                {**s, "signature": ""}):
        assert not rangga.verify_policy_set(bad, s["pubkey"])
    other = {"n": s["pubkey"]["n"][:-4] + "AQAB", "e": "AQAB"}
    assert not rangga.verify_policy_set(s, other)


def test_cakra71_signature_v2_covers_tenant_and_host() -> None:
    _reset()
    _new({"name": "Blokir semua USB", "enabled": True})
    s = _pull("PC-KEU-01")["policy_set"]
    env = ddp.envelope_v2(s)
    assert env["host"] == "PC-KEU-01" and env["tenant"] == "default"
    assert rangga.rsa_verify_sha256(rangga.canonical_json(env), s["signature_v2"], s["pubkey"])
    for bad in ({**s, "host": "PC-LAIN"}, {**s, "host": ""}, {**s, "tenant": "beta"},
                {**s, "schema": 2}):
        assert not rangga.rsa_verify_sha256(rangga.canonical_json(ddp.envelope_v2(bad)),
                                            s["signature_v2"], s["pubkey"]), bad
    # v1 signature stays for agent 2.8.0
    assert rangga.verify_policy_set(s, s["pubkey"])


def test_turned_off_set_is_empty_but_signed_and_newer() -> None:
    _reset()
    _new({"name": "Blokir semua USB", "enabled": True})
    v1 = _pull("PC-1")["policy_set"]["version"]
    ddp.set_enabled("default", "usb-block-all", False, "t")
    s = _pull("PC-1")["policy_set"]
    assert s["policies"] == [] and s["version"] > v1, s
    assert rangga.verify_policy_set(s, s["pubkey"])


def test_tenant_without_usb_policy_sends_no_set() -> None:
    _reset()
    _reset("beta")
    assert "policy_set" not in _pull("PC-B1", "beta")


def test_scopes_department_and_pc_and_most_specific_wins() -> None:
    _reset()
    keu = _new({"name": "Blokir Keuangan", "scope": "unit", "unit_id": UNITS["keu"],
                "enabled": True}).json()["policy"]
    allow = _new({"name": "PC-KEU-07 boleh", "action": "allow", "scope": "host",
                  "host": "PC-KEU-07", "enabled": True}).json()["policy"]
    h = _head("admin")
    for host in ("PC-KEU-01", "PC-KEU-07"):
        r = client.put("/api/dlp/device-policies/hosts/%s/unit" % host, headers=h,
                       json={"unit_id": UNITS["keu"]})
        assert r.status_code == 200, r.text
    s1 = _pull("PC-KEU-01")["policy_set"]
    assert [p["policy_id"] for p in s1["policies"]] == [keu["policy_id"]], s1
    assert s1["policies"][0]["scope"]["unit"] == "KEU"
    s7 = _pull("PC-KEU-07")["policy_set"]
    assert [p["policy_id"] for p in s7["policies"]] == [allow["policy_id"], keu["policy_id"]]
    assert s7["policies"][0]["device_control"] == {"removable": "allow"}
    assert all(rangga.verify_policy_set(s, s["pubkey"]) for s in (s1, s7))
    # PC in another department or none: no policy
    assert _pull("PC-SDM-01")["policy_set"]["policies"] == []
    assert ddp.effective("default", "PC-KEU-01")["removable"] == "block"
    assert ddp.effective("default", "pc-keu-07.corp.local")["removable"] == "allow"
    assert ddp.effective("default", "PC-SDM-01")["removable"] == "none"
    # moving a PC out of the department changes its set (new version)
    v = ddp.set_version("default")
    client.put("/api/dlp/device-policies/hosts/PC-KEU-01/unit", headers=h, json={"unit_id": None})
    s1b = _pull("PC-KEU-01")["policy_set"]
    assert s1b["policies"] == [] and s1b["version"] > v
    # the panel listing shows the PCs, what they should do
    hosts = {x["host"]: x for x in client.get("/api/dlp/device-policies", headers=h).json()["hosts"]}
    assert hosts["PC-KEU-07"]["should"] == "allow" and hosts["PC-KEU-07"]["unit"]["code"] == "KEU"


def test_shared_token_or_panel_pull_only_gets_tenant_wide() -> None:
    _reset()
    _new({"name": "Blokir semua", "enabled": True})
    _new({"name": "PC-X boleh", "action": "allow", "scope": "host", "host": "PC-X",
          "enabled": True})
    conf = client.get("/api/dlp/agent/config", headers=_head("admin")).json()
    assert [p["policy_id"] for p in conf["policy_set"]["policies"]] == ["usb-block-all"]
    assert conf["policy_set"]["host"] == ""


def test_agent_reports_what_it_runs() -> None:
    _reset()
    _new({"name": "Blokir semua", "enabled": True})
    v = ddp.set_version("default")
    _pull("PC-R1", extra={"X-Cakra-Policyset-Version": str(v), "X-Cakra-Usb-State": "blocked",
                          "X-Cakra-Usb-Detail": "native read_only E:\x01"})
    _pull("PC-R2", extra={"X-Cakra-Policyset-Version": "99999999", "X-Cakra-Usb-State": "evil"})
    _pull("PC-R3")  # 2.6.x: no header
    hosts = {x["host"]: x for x in ddp.hosts("default")}
    assert hosts["PC-R1"]["applied"] and hosts["PC-R1"]["usb_state"] == "blocked"
    assert "\x01" not in hosts["PC-R1"]["detail"]
    assert hosts["PC-R2"]["set_version"] == 0 and hosts["PC-R2"]["usb_state"] == ""
    assert hosts["PC-R3"]["set_version"] is None and hosts["PC-R3"]["should"] == "block"


def test_version_never_goes_back_after_restore() -> None:
    """A database restore lowers the stored set version; PCs already run a higher one."""
    _reset()
    _new({"name": "Blokir semua", "enabled": True})
    ddp.record("default", "PC-OLD", "40", "blocked")
    ddp.set_enabled("default", "usb-block-all", False, "t")
    assert ddp.set_version("default") == 41


# ── API keys ────────────────────────────────────────────────────────────────
def test_api_key_hashed_shown_once_and_admin_only() -> None:
    _reset()
    assert client.post("/api/dlp/api-keys", headers=_head("operator"),
                       json={"name": "x sistem", "scopes": ["policy:read"]}).status_code == 403
    raw = _key(["policy:read"])
    assert raw.startswith("cks_") and len(raw) > 40
    with events.db() as c:
        row = dict(c.execute("SELECT * FROM dlp_api_keys WHERE tenant_id='default'").fetchone())
    assert raw not in json.dumps(row) and row["key_hash"] != raw and len(row["key_hash"]) == 64
    lst = client.get("/api/dlp/api-keys", headers=_head("admin")).json()["keys"]
    assert raw not in json.dumps(lst) and lst[0]["prefix"] == raw[:12]
    assert client.post("/api/dlp/api-keys", headers=_head("admin"),
                       json={"name": "jahat", "scopes": ["admin:all"]}).status_code == 400
    assert client.post("/api/dlp/api-keys", headers=_head("admin"),
                       json={"name": "cepat", "scopes": ["policy:read"],
                             "rate_per_min": 100000}).status_code == 400


def test_api_read_scope_lists_and_reads_but_cannot_toggle() -> None:
    _reset()
    _new({"name": "Blokir semua USB", "enabled": True})
    k = {"X-Cakra-Api-Key": _key(["policy:read"])}
    r = client.get("/api/v1/policies", headers=k)
    assert r.status_code == 200 and r.json()["policies"][0]["policy_id"] == "usb-block-all", r.text
    one = client.get("/api/v1/policies/usb-block-all", headers=k).json()["policy"]
    assert one["enabled"] is True and "hosts" in one
    assert client.get("/api/v1/policies/tidak-ada", headers=k).status_code == 404
    r = client.post("/api/v1/policies/usb-block-all/disable", headers=k)
    assert r.status_code == 403 and "policy:write" in r.text
    assert ddp.get_policy("default", "usb-block-all")["policy"]["enabled"] is True
    # a session alone is not a key
    assert client.get("/api/v1/policies", headers=_head("admin")).status_code == 401


def test_api_write_toggles_and_is_audited_with_key() -> None:
    _reset()
    _new({"name": "Blokir semua USB", "enabled": True})
    raw = _key(["policy:write"])  # write implies read
    k = {"X-Cakra-Api-Key": raw}
    assert client.get("/api/v1/policies", headers=k).status_code == 200
    r = client.post("/api/v1/policies/usb-block-all/disable", headers=k,
                    json={"reason": "tiket SAT-12: salin laporan"})
    assert r.status_code == 200 and r.json()["changed"] and not r.json()["policy"]["enabled"]
    assert _pull("PC-API")["policy_set"]["policies"] == []
    r = client.post("/api/v1/policies/usb-block-all/enable", headers=k)  # no body is fine
    assert r.status_code == 200 and r.json()["policy"]["enabled"]
    assert [p["policy_id"] for p in _pull("PC-API")["policy_set"]["policies"]] == ["usb-block-all"]
    kid = ddp.list_keys("default")[0]["id"]
    off = next(a for a in _audit("DLP_DEVICE_POLICY_TOGGLE") if a["d"].get("via") == "api"
               and a["d"]["after"]["enabled"] is False)
    assert off["actor"] == "apikey:%d:Web Satlinta" % kid and off["d"]["key_id"] == kid
    assert off["d"]["before"]["enabled"] is True and off["d"]["reason"].startswith("tiket SAT-12")
    log = ddp.history("default", "usb-block-all")
    assert log[0]["via"] == "api" and log[0]["key_id"] == kid and log[0]["change"] == "enable"
    # unknown policy: refused and audited
    assert client.post("/api/v1/policies/nope/enable", headers=k).status_code == 404
    assert _audit("DLP_DEVICE_POLICY_TOGGLE_REFUSED")[0]["d"]["policy_id"] == "nope"
    # reads are audited too (access log of the chain)
    secure_audit.flush_access()
    assert any(a["actor"].startswith("apikey:%d" % kid) and a["action"] != "DLP_DEVICE_POLICY_TOGGLE"
               for a in secure_audit.list_log(2000)), "read not audited"


def test_api_key_revoked_and_wrong_keys() -> None:
    _reset()
    _new({"name": "Blokir semua USB", "enabled": True})
    raw = _key(["policy:read"])
    kid = ddp.list_keys("default")[0]["id"]
    assert client.get("/api/v1/policies", headers={"X-Cakra-Api-Key": raw}).status_code == 200
    assert client.delete("/api/dlp/api-keys/%d" % kid, headers=_head("operator")).status_code == 403
    assert client.delete("/api/dlp/api-keys/%d" % kid, headers=_head("admin")).status_code == 200
    assert client.get("/api/v1/policies", headers={"X-Cakra-Api-Key": raw}).status_code == 401
    assert _audit("API_KEY_REVOKE")[0]["d"]["key_id"] == kid
    for bad in ("", "cks_salah", "Bearer " + raw, raw + "x"):
        assert client.get("/api/v1/policies", headers={"X-Cakra-Api-Key": bad}).status_code == 401


def test_api_key_is_per_tenant() -> None:
    _reset()
    _reset("acme")
    _new({"name": "Blokir semua USB", "enabled": True})
    k = {"X-Cakra-Api-Key": _key(["policy:write"], tenant="acme")}
    assert client.get("/api/v1/policies", headers=k).json()["policies"] == []
    assert client.post("/api/v1/policies/usb-block-all/disable", headers=k).status_code == 404
    assert ddp.get_policy("default", "usb-block-all")["policy"]["enabled"] is True


def test_api_rate_limit() -> None:
    _reset()
    k = {"X-Cakra-Api-Key": _key(["policy:read"], rate=3)}
    codes = [client.get("/api/v1/policies", headers=k).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429], codes
    r = client.get("/api/v1/policies", headers=k)
    assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1


# ── old agents ──────────────────────────────────────────────────────────────
class Pc:
    """Agent 2.6.1 (agent/python) wired to the test server."""

    def __init__(self, host: str):
        n = next(_N)
        self.dir = TMP / ("pc%d" % n)
        (self.dir / "Lokal").mkdir(parents=True)
        cfg = json.loads((AGENT / "dlp_config.json").read_text("utf-8"))
        cfg.update({"scan_paths": [str(self.dir / "Lokal")], "watch_paths": [str(self.dir / "Lokal")],
                    "agent_state_dir": str(self.dir / "state"), "panel_url": "https://panel.test",
                    "dlp_token": dlp.create_ingest_token("endpoint", "pc", actor="t")["token"],
                    "actions_config": {"quarantine_dir": str(self.dir / "q"),
                                       "encrypted_dir": str(self.dir / "e"),
                                       "log_db_path": str(self.dir / "log.db"),
                                       "report_dir": str(self.dir / "r")}})
        (self.dir / "config.json").write_text(json.dumps(cfg), "utf-8")
        self.agent = dlp_agent.DLPAgent(config_path=str(self.dir / "config.json"))
        tok = cfg["dlp_token"]

        def req(method, path, payload=None, timeout=None, extra_headers=None):
            r = client.request(method, path, json=payload,
                               headers={"X-DLP-Token": tok, **(extra_headers or {})})
            return 200 <= r.status_code < 300, r.status_code, r.text
        self.agent.shipper._request = req


def test_old_agent_still_applies_cakra35_policy_with_usb_set_present() -> None:
    _reset()
    dlp_policy.save({"prevent_destinations": ["removable", "print"],
                     "report_destinations": ["network", "cloud", "local"]}, "t", "default")
    _new({"name": "Blokir semua USB", "enabled": True})
    pc = Pc("PC-OLD-01")
    try:
        info = pc.agent.apply_server_config()
        assert info and info["policy_state"] == "applied", info
        assert info["policy_version"] == dlp_policy.get("default")["version"], info
        assert pc.agent.config["server_prevent_destinations"] == ["removable", "print"]
    finally:
        pc.agent.close()
    # the same config through the 2.6.1 policy store directly
    conf = _pull("PC-OLD-02")
    assert "policy_set" in conf and conf["policy_payload"] and conf["prevent_destinations"]
    d = TMP / ("st%d" % next(_N)) / "state"
    d.mkdir(parents=True)
    store = agent_policy.PolicyStore(str(d), {}, log_fn=lambda *a: None)
    assert store.offer(conf) is True and store.state == "applied"


# ── page and docs ───────────────────────────────────────────────────────────
def test_settings_page_has_usb_tab_without_inline_script() -> None:
    client.cookies.clear()
    r = client.get("/pengaturan.html", headers=_head("admin"), follow_redirects=False)
    assert r.status_code == 200
    page = r.text
    assert 'data-tab="usb"' in page and 'id="panel-usb"' in page
    assert "/static/ui/assets/js/pages/pengaturan-usb.js" in page
    assert " onclick=" not in page and " onchange=" not in page
    js = with_scripts(page)
    for needle in ("/api/dlp/device-policies", "/api/dlp/api-keys", "CakraAct.allow(\"usbScope\""):
        assert needle in js, needle
    s = client.get("/static/ui/assets/js/pages/pengaturan-usb.js")
    assert s.status_code == 200 and "usbToggle" in s.text


def test_docs_have_curl_examples() -> None:
    doc = (ROOT / "docs" / "API-KEBIJAKAN-USB.md").read_text("utf-8")
    for needle in ("X-Cakra-Api-Key", "curl", "/api/v1/policies", "/disable", "/enable",
                   "policy:write", "429", "policy_set", "verify_policy_set"):
        assert needle in doc, needle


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
