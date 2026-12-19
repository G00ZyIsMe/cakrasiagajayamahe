"""CAKRA-68: on-screen watermark with the end user's identity, panel side.

- validation of the `watermark` key of the agent policy (default off, bounds,
  placeholders, scope), errors named as on the screen;
- a save without the key keeps the stored watermark (older page / API client);
- scope per department is resolved by the server into signed `targets`, and a PC
  moved to another department issues a new policy version;
- the agent's PolicyStore accepts the signed policy and cakra_watermark decides
  per PC whether to show it;
- API: admin only, refuses before a first policy, audited;
- what the agent reports (X-Cakra-Watermark) is kept per PC and the DLP daemon's
  pull (without the header) does not overwrite it;
- the page has the card, no native dialogs.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra68_watermark.py
"""
from __future__ import annotations

import base64
import json
import os
import sys
try:  # CAKRA-57: temp dirs removed on exit
    from _pagesrc import page_source  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import page_source  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra68-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ.setdefault("GARUDA_DEMO_MODE", "1")

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "agent" / "python"))

import agent_policy  # noqa: E402
import cakra_watermark  # noqa: E402
from server.core import (auth, dlp, dlp_device_policy, dlp_playbooks, dlp_policy,  # noqa: E402
                         dlp_watermark, events, iam, secure_audit, siem, tenancy)

PW = "Rahasia#2026x"
_CLIENT = []
_HEADS: dict = {}
UNITS: dict = {}


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    iam.init_db()
    siem.init_db()
    dlp.init_db()
    dlp_playbooks.init_db()
    tenancy.create_tenant("acme")
    UNITS["keu"] = iam.create_unit("default", "KEU", "Keuangan", actor="t")["id"]
    UNITS["sdm"] = iam.create_unit("default", "SDM", "SDM", actor="t")["id"]
    UNITS["acme"] = iam.create_unit("acme", "OPS", "Operasi", actor="t")["id"]


def _client():
    if not _CLIENT:
        from starlette.testclient import TestClient
        from server import app as appmod
        _CLIENT.append(TestClient(appmod.app))
    return _CLIENT[0]


def _head(role: str, tenant: str = "") -> dict:
    key = (role, tenant)
    if key not in _HEADS:
        name = "c68-%s-%s" % (role, tenant or "default")
        if not auth.get_user_by_username(name):
            auth.create_user(name, PW, role, actor="admin", tenant=tenant)
        _HEADS[key] = {"Authorization": "Bearer "
                       + auth.create_session(auth.get_user_by_username(name))["token"]}
    return _HEADS[key]


def _token(host: str) -> dict:
    t = dlp.create_ingest_token("endpoint", name="c68-" + host, actor="t")
    return {"X-DLP-Token": t["token"], "X-Cakra-Host": host}


def _reset(tenant: str = "default") -> None:
    with events.db(write=True) as c:
        for t in ("dlp_agent_policy", "dlp_agent_policy_history", "dlp_agent_status",
                  "dlp_watermark_status", "dlp_device_host_units"):
            c.execute("DELETE FROM %s WHERE tenant_id=?" % t, (tenant,))
    dlp_policy._signed.clear()
    dlp_watermark.forget_refresh()


def _raises(exc, fn, *a, **kw):
    try:
        fn(*a, **kw)
    except exc as e:  # noqa: BLE001
        return e
    raise AssertionError("no %s" % exc.__name__)


def _body(tenant="default") -> dict:
    return json.loads(base64.b64decode(dlp_policy.signed(tenant)["policy_payload"]))


WM_ON = {"enabled": True, "scope": "all", "template": "{nama} · {pc} · {tanggal} {jam}",
         "opacity": 15, "font_size": 16, "angle": 30, "density": 3}


# ── validation ──────────────────────────────────────────────────────────────
def test_default_is_off() -> None:
    d = dlp_policy.validate({})["watermark"]
    assert d["enabled"] is False and d["scope"] == "all", d
    assert "{nama}" in d["template"]
    assert dlp_policy.complete({"max_file_mb": 8})["watermark"]["enabled"] is False


def test_validation_bounds_and_placeholders() -> None:
    bad = [{"enabled": "ya"}, {"scope": "lantai"}, {"opacity": 0}, {"opacity": 41},
           {"font_size": 9}, {"font_size": 49}, {"angle": 91}, {"angle": -91},
           {"density": 0}, {"density": 6}, {"density": 2.5}, {"opacity": True},
           {"template": "{nama} {nik}"}, {"template": "{pc} {tanggal}"},   # no user
           {"template": "x"}, {"template": "{nama} " + "a" * 130},
           {"template": "{nama} {"}, {"template": "{nama}\x07"},
           {"enabled": True, "scope": "units", "units": []},
           {"enabled": True, "scope": "hosts", "hosts": []},
           {"scope": "hosts", "hosts": ["PC 01!"]}, {"units": ["abc"]},
           {"warna": "merah"}]
    for b in bad:
        err = _raises(dlp_policy.PolicyError, dlp_policy.validate, {"watermark": b})
        assert err.field == "watermark" and str(err).startswith("Watermark layar"), (b, err)
    ok = dlp_policy.validate({"watermark": {**WM_ON, "template": "  {user}   {pc}  "}})
    assert ok["watermark"]["template"] == "{user} {pc}", ok["watermark"]
    hosts = dlp_policy.validate({"watermark": {**WM_ON, "scope": "hosts",
                                               "hosts": ["PC-01", "pc-01.corp", "PC-02"],
                                               "units": [UNITS["keu"]]}})["watermark"]
    assert hosts["hosts"] == ["PC-01", "PC-02"] and hosts["units"] == [], hosts
    # derived keys sent back by the page are ignored, not trusted
    got = dlp_policy.validate({"watermark": {**WM_ON, "targets": ["EVIL"]}})["watermark"]
    assert "targets" not in got


def test_unit_of_other_tenant_is_refused() -> None:
    _reset()
    dlp_policy.save({}, "adm", "default")
    err = _raises(dlp_policy.PolicyError, dlp_policy.save,
                  {"watermark": {**WM_ON, "scope": "units", "units": [UNITS["acme"]]}},
                  "adm", "default")
    assert err.field == "watermark" and "departemen" in str(err), err


# ── storage, derived part, signing ──────────────────────────────────────────
def test_save_without_key_keeps_watermark() -> None:
    _reset()
    dlp_policy.save({"watermark": WM_ON}, "adm", "default")
    v = dlp_policy.get("default")["version"]
    out = dlp_policy.save({"max_file_mb": 9}, "adm", "default")   # older page / API client
    assert out["version"] == v + 1
    assert dlp_policy.get("default")["policy"]["watermark"]["enabled"] is True
    assert "watermark" not in out["changed"], out["changed"]


def test_scope_units_resolves_and_follows_department_moves() -> None:
    _reset()
    dlp_device_policy.set_host_unit("default", "PC-KEU-01", UNITS["keu"], "t")
    dlp_device_policy.set_host_unit("default", "PC-SDM-01", UNITS["sdm"], "t")
    dlp_policy.save({"watermark": {**WM_ON, "scope": "units", "units": [UNITS["keu"]],
                                   "template": "{nama} {unit}"}}, "adm", "default")
    body = _body()
    wm = body["policy"]["watermark"]
    assert wm["targets"] == ["PC-KEU-01"], wm
    assert wm["unit_names"] == {"PC-KEU-01": "Keuangan"}, wm
    v1 = body["version"]
    # PC-SDM-01 moves to Keuangan: next config pull issues a new version
    dlp_device_policy.set_host_unit("default", "pc-sdm-01.corp.local", UNITS["keu"], "t")
    dlp_watermark.forget_refresh()
    body2 = _body()
    assert body2["version"] == v1 + 1, (v1, body2["version"])
    assert body2["policy"]["watermark"]["targets"] == ["PC-KEU-01", "PC-SDM-01"]
    hist = dlp_policy.history("default")
    assert hist[0]["actor"] == dlp_watermark.SYSTEM_ACTOR, hist[0]
    # nothing moved: no new version, and the check is throttled
    dlp_watermark.forget_refresh()
    assert _body()["version"] == v1 + 1


def test_scope_hosts_targets_are_canonical() -> None:
    _reset()
    dlp_policy.save({"watermark": {**WM_ON, "scope": "hosts",
                                   "hosts": ["pc-01.corp.local", "WS-02"]}}, "adm", "default")
    assert _body()["policy"]["watermark"]["targets"] == ["PC-01", "WS-02"]


def test_agent_store_accepts_and_decides_per_pc() -> None:
    _reset()
    dlp_policy.save({"watermark": {**WM_ON, "scope": "hosts", "hosts": ["PC-01"]}},
                    "adm", "default")
    d = tmpdir(prefix="c68-store-")
    os.makedirs(os.path.join(d, "state"))
    store = agent_policy.PolicyStore(os.path.join(d, "state"), {}, log_fn=lambda *a: None,
                                     reg_value="WatermarkPolicyHighWater")
    assert store.offer({**dlp_policy.signed("default"), "tenant": "default"}), store.error
    wm = store.policy["watermark"]
    who = {"user": "budi", "display": "Budi Santoso", "domain": "KANTOR"}
    on = cakra_watermark.plan(wm, "pc-01", who)
    assert on["show"] and on["text"].startswith("Budi Santoso · pc-01 · "), on
    assert not cakra_watermark.plan(wm, "PC-02", who)["show"]
    # a tampered watermark in a re-signed body is refused by the agent's validation
    body = _body()
    body["policy"]["watermark"]["opacity"] = 100
    _raises(agent_policy.PolicyRejected, agent_policy.check_policy, body["policy"])


def test_old_agent_policy_check_ignores_nothing_else() -> None:
    """The policy with a watermark still passes the agent's full check (no new
    required key), and a policy without it is unchanged."""
    _reset()
    dlp_policy.save({}, "adm", "default")
    agent_policy.check_policy(_body()["policy"])
    pol = dict(_body()["policy"])
    pol.pop("watermark")
    agent_policy.check_policy(pol)


# ── API ─────────────────────────────────────────────────────────────────────
def test_api_admin_only_refuses_before_first_policy_and_audits() -> None:
    _reset("acme")
    c = _client()
    admin, ops = _head("admin", "acme"), _head("operator", "acme")
    assert c.get("/api/dlp/agent/watermark", headers=ops).status_code == 403
    r = c.get("/api/dlp/agent/watermark", headers=admin)
    assert r.status_code == 200 and r.json()["version"] == 0, r.text
    assert [u["name"] for u in r.json()["units"]] == ["Operasi"]
    r = c.put("/api/dlp/agent/watermark", headers=admin, json={"watermark": WM_ON})
    assert r.status_code == 400 and "kebijakan agent PC dulu" in r.json()["detail"], r.text
    dlp_policy.save({}, "adm", "acme")
    assert c.put("/api/dlp/agent/watermark", headers=ops, json={"watermark": WM_ON}).status_code == 403
    r = c.put("/api/dlp/agent/watermark", headers=admin,
              json={"watermark": {**WM_ON, "opacity": 99}, "expected_version": 1})
    assert r.status_code == 400 and r.json()["field"] == "watermark", r.text
    assert "Kepekatan" in r.json()["detail"] or "kepekatan" in r.json()["detail"], r.text
    r = c.put("/api/dlp/agent/watermark", headers=admin,
              json={"watermark": WM_ON, "expected_version": 1})
    assert r.status_code == 200 and r.json()["saved_version"] == 2 and r.json()["changed"], r.text
    assert r.json()["watermark"]["enabled"] is True
    r = c.put("/api/dlp/agent/watermark", headers=admin,
              json={"watermark": WM_ON, "expected_version": 1})
    assert r.status_code == 409, r.text
    # rest of the policy unchanged by the watermark save
    assert dlp_policy.get("acme")["policy"]["max_file_mb"] == dlp_policy.DEFAULT_POLICY["max_file_mb"]
    audits = [a for a in secure_audit.list_log(1000) if a["action"] == "DLP_AGENT_POLICY_CHANGED"
              and "watermark" in json.dumps(a)]
    assert audits, "watermark change not audited"
    # the default tenant does not see acme's setting
    assert c.get("/api/dlp/agent/watermark", headers=_head("admin")).json()["tenant"] == "default"


def test_agent_report_is_kept_and_not_overwritten_by_daemon_pull() -> None:
    _reset()
    dlp_policy.save({"watermark": WM_ON}, "adm", "default")
    c = _client()
    tok = _token("PC-WM-01")
    r = c.get("/api/dlp/agent/config", headers={**tok, "X-Cakra-Watermark": "on",
                                               "X-Cakra-Watermark-Detail": "screens=2"})
    assert r.status_code == 200, r.text
    assert json.loads(base64.b64decode(r.json()["policy_payload"]))["policy"]["watermark"]["enabled"]
    r = c.get("/api/dlp/agent/config", headers=tok)   # DLP daemon: no watermark header
    assert r.status_code == 200
    st = {s["host"]: s for s in dlp_watermark.status("default")}
    assert st["PC-WM-01"]["state"] == "on" and st["PC-WM-01"]["screens"] == 2, st
    assert st["PC-WM-01"]["reporting"]
    c.get("/api/dlp/agent/config", headers={**tok, "X-Cakra-Watermark": "bogus"})
    assert dlp_watermark.status("default")[0]["state"] == "on"
    c.get("/api/dlp/agent/config", headers={**tok, "X-Cakra-Watermark": "error",
                                           "X-Cakra-Watermark-Detail": "overlay: gagal\x01"})
    s = dlp_watermark.status("default")[0]
    assert s["state"] == "error" and "\x01" not in s["detail"], s
    page = _client().get("/api/dlp/agent/watermark", headers=_head("admin")).json()
    assert page["status"][0]["host"] == "PC-WM-01" and page["status"][0]["expected"] is True


# ── page ────────────────────────────────────────────────────────────────────
def test_page_has_the_card() -> None:
    src = page_source("pengaturan")
    for needle in ("wm-card", "Watermark layar", "Simpan watermark", "wmSave",
                   "/api/dlp/agent/watermark", "pengaturan-watermark.js?v=1", "wm-preview"):
        assert needle in src, needle
    for native in ("prompt(", "alert(", "confirm("):
        assert native not in src.replace("Cakra.confirm(", ""), native
    js = (ROOT / "server/web/ui/assets/js/pages/pengaturan-watermark.js").read_text()
    # the preview tiles like the agent: same gap tables
    assert "WM_GX={1:1.5,2:1.0,3:0.6,4:0.35,5:0.15}" in js
    assert cakra_watermark.GAP_X == {1: 1.5, 2: 1.0, 3: 0.6, 4: 0.35, 5: 0.15}
    assert cakra_watermark.GAP_Y == {1: 8.0, 2: 6.0, 3: 4.5, 4: 3.0, 5: 1.8}
    assert "WM_GY={1:8,2:6,3:4.5,4:3,5:1.8}" in js


def test_server_and_agent_rules_match() -> None:
    assert tuple(dlp_watermark.PLACEHOLDERS) == tuple(cakra_watermark.PLACEHOLDERS)
    assert tuple(dlp_watermark.SCOPES) == tuple(cakra_watermark.SCOPES)
    for k, v in cakra_watermark.LIMITS.items():
        assert dlp_watermark.LIMITS[k] == v, k
    for host in ("pc-01.corp.local", "PC_01", "  ws-9 "):
        assert cakra_watermark.canon(host) == __import__(
            "server.core.dlp_token_bind", fromlist=["canon"]).canon(host), host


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
