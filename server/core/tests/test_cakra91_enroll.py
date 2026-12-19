"""CAKRA-91: enrollment codes for installing the agent on many PCs.

- only Super Admin and admin make, list and revoke codes; the code is shown once,
  stored as a hash, audited without the code itself;
- the installer trades the code for a per-PC DLP token (bound to that PC) and,
  when the code says so, a Remote Assist token; the PC is counted on the code;
- refused: wrong (rate limited per IP: brute force), expired, revoked, used-up
  code; a PC that is already registered, unless the same install asks again or an
  admin allowed re-enrollment (then the old token is revoked);
- tenants are separate; tokens and codes never reach the logs or the audit trail;
- uninstall codes (CAKRA-66) work for enrolled PCs;
- the agent side (panel_check.py --enroll) keeps tokens off stdout;
- Pengaturan, Panduan and deploy/mass-install scripts are in place.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra91_enroll.py
"""
from __future__ import annotations

import html
import io
import json
import logging
import os
import re
import sys
import time
import traceback
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

try:
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra91-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ["ENABLE_REMOTE_ASSIST"] = "true"
os.environ.setdefault("GARUDA_DEMO_MODE", "1")

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "agent" / "python"))

from fastapi.testclient import TestClient  # noqa: E402

import panel_check  # noqa: E402
from server import app as webapp  # noqa: E402
from server.core import (auth, dlp, dlp_enroll, dlp_playbooks, events, iam, remote_assist,  # noqa: E402
                         secure_audit, siem, tenancy)

PW = "Rahasia#2026x"
client = TestClient(webapp.app)
SECRETS: list[str] = []   # every code and token seen; none may reach a log
LOG = io.StringIO()


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    iam.init_db()
    dlp.init_db()
    siem.init_db()
    remote_assist.init_db()
    dlp_playbooks.init_db()
    tenancy.create_tenant("acme")
    h = logging.StreamHandler(LOG)
    h.setLevel(logging.DEBUG)
    root = logging.getLogger()
    root.addHandler(h)
    root.setLevel(logging.DEBUG)


def _head(role: str, tenant: str = "default") -> dict:
    name = "c91-%s-%s" % (role, tenant)
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant=tenant)
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username(name))["token"]}


def _code(head: dict | None = None, **kw) -> dict:
    body = {"name": "Gelombang 1", "max_pcs": 5, **kw}
    r = client.post("/api/dlp/enroll-codes", headers=head or _head("admin"), json=body)
    assert r.status_code == 200, r.text
    out = r.json()
    SECRETS.append(out["code"])
    return out


def _key(n: int = 1) -> str:
    return ("k%02d" % n) * 16


def _enroll(code: str, host: str, key: str | None = None, **kw):
    body = {"code": code, "host": host, "os": "Windows 11", "install_key": key or _key(), **kw}
    r = client.post("/api/dlp/agent/enroll", json=body, headers={"X-Cakra-Host": host})
    if r.status_code == 200:
        j = r.json()
        SECRETS.append(j["dlp_token"])
        if j.get("remote_token"):
            SECRETS.append(j["remote_token"])
    return r


def _tok(tid: int) -> dict | None:
    return next((t for t in dlp.list_ingest_tokens(None) if t["id"] == tid), None)


def test_codes_admin_only_shown_once_audited() -> None:
    dlp_enroll.reset_limits()
    for role in ("operator", "supervisor", "investigator", "auditor", "user"):
        h = _head(role)
        assert client.post("/api/dlp/enroll-codes", headers=h,
                           json={"name": "x", "max_pcs": 1}).status_code == 403, role
        assert client.get("/api/dlp/enroll-codes", headers=h).status_code == 403, role
    for role in ("superadmin", "admin"):
        c = _code(_head(role), name="kode " + role)
        assert c["code"].startswith("CKE-") and len(dlp_enroll.normalize(c["code"])) == 25
        assert c["expires_at"] - time.time() > 6.9 * 86400  # default 7 days
        lst = client.get("/api/dlp/enroll-codes", headers=_head(role)).json()
        row = next(x for x in lst["codes"] if x["id"] == c["id"])
        assert row["status"] == "active" and row["remaining"] == 5 and row["used"] == 0
        assert "code" not in row and "code_hash" not in row
        assert c["code"] not in json.dumps(lst)
    with events.db() as db:
        rows = [dict(r) for r in db.execute("SELECT * FROM dlp_enroll_codes")]
    assert all(r["code_hash"] != r["name"] and len(r["code_hash"]) == 64 for r in rows)
    with events.db() as db:
        audit = " ".join(r["detail"] for r in db.execute(
            "SELECT detail FROM audit WHERE action='DLP_ENROLL_CODE_ADD'"))
    assert audit and not any(s in audit for s in SECRETS)
    h = _head("admin")
    for bad in ({"max_pcs": 0}, {"max_pcs": 5001}, {"expires_days": 91},
                {"expires_days": 0}, {"name": ""}, {"unit_id": 999}):
        r = client.post("/api/dlp/enroll-codes", headers=h, json={"name": "x", "max_pcs": 1, **bad})
        assert r.status_code == 400, (bad, r.text)
    assert _code(h, expires_days=90)["expires_at"] - time.time() > 89.9 * 86400


def test_enroll_issues_bound_token_counted() -> None:
    dlp_enroll.reset_limits()
    c = _code(name="Keuangan", ring="pilot")
    r = _enroll(c["code"].lower().replace("-", " "), "PC-KEU-01")  # typed loosely
    assert r.status_code == 200, r.text
    assert r.headers.get("cache-control") == "no-store"
    j = r.json()
    assert j["host"] == "PC-KEU-01" and j["dlp_token"].startswith("cakra_dlp_") and j["ring"] == "pilot"
    t = _tok(j["token_id"])
    assert t["bound_host"] == "PC-KEU-01" and t["binding"] == "pc" and t["channel"] == "endpoint"
    assert t["enroll_code"] == "Keuangan" and t["ring"] == "pilot"
    # the token works for that PC only (CAKRA-53)
    ok = client.get("/api/dlp/agent/config", headers={"X-DLP-Token": j["dlp_token"],
                                                      "X-Cakra-Host": "PC-KEU-01"})
    assert ok.status_code == 200, ok.text
    other = client.get("/api/dlp/agent/config", headers={"X-DLP-Token": j["dlp_token"],
                                                         "X-Cakra-Host": "PC-LAIN"})
    assert other.status_code == 403
    row = next(x for x in client.get("/api/dlp/enroll-codes", headers=_head("admin")).json()["codes"]
               if x["id"] == c["id"])
    assert row["used"] == 1 and row["remaining"] == 4
    # the header must name the same PC as the body
    r = client.post("/api/dlp/agent/enroll", headers={"X-Cakra-Host": "PC-A"},
                    json={"code": c["code"], "host": "PC-B", "install_key": _key()})
    assert r.status_code == 400
    # bad input
    assert _enroll(c["code"], "PC-X", key="short").status_code == 400
    assert _enroll(c["code"], "!!!").status_code == 400


def test_exhausted_expired_revoked() -> None:
    dlp_enroll.reset_limits()
    c = _code(max_pcs=2)
    assert _enroll(c["code"], "PC-Q1").status_code == 200
    assert _enroll(c["code"], "PC-Q2").status_code == 200
    r = _enroll(c["code"], "PC-Q3")
    assert r.status_code == 403 and r.json()["reason"] == "used_up", r.text
    e = _code()
    with events.db() as db:
        db.execute("UPDATE dlp_enroll_codes SET expires_at=? WHERE id=?", (time.time() - 1, e["id"]))
    r = _enroll(e["code"], "PC-E1")
    assert r.status_code == 403 and r.json()["reason"] == "expired"
    v = _code()
    assert client.delete("/api/dlp/enroll-codes/%d?reason=bocor" % v["id"],
                         headers=_head("operator")).status_code == 403
    d = client.delete("/api/dlp/enroll-codes/%d?reason=bocor" % v["id"], headers=_head("admin"))
    assert d.status_code == 200 and d.json()["revoked"] is True
    r = _enroll(v["code"], "PC-V1")
    assert r.status_code == 403 and r.json()["reason"] == "revoked"
    st = {x["id"]: x["status"] for x in client.get("/api/dlp/enroll-codes",
                                                   headers=_head("admin")).json()["codes"]}
    assert st[c["id"]] == "used_up" and st[e["id"]] == "expired" and st[v["id"]] == "revoked"
    with events.db() as db:
        acts = {r["action"] for r in db.execute("SELECT action FROM audit WHERE action LIKE 'DLP_ENROLL%'")}
    assert {"DLP_ENROLL_OK", "DLP_ENROLL_REFUSED", "DLP_ENROLL_CODE_DEL"} <= acts


def test_brute_force_limited_per_ip() -> None:
    dlp_enroll.reset_limits()
    good = _code()
    for i in range(dlp_enroll.BAD_PER_IP):
        r = _enroll("CKE-AAAAA-BBBBB-CCCCC-DDDDD-%05d" % i, "PC-BF")
        assert r.status_code == 403 and r.json()["reason"] == "bad_code"
        assert "AAAAA" not in r.text
    r = _enroll(good["code"], "PC-BF")  # even the right code: this IP waits now
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0
    # another address is not affected
    out = dlp_enroll.enroll(good["code"], "PC-BF", "", _key(), ip="10.9.9.9")
    SECRETS.append(out["dlp_token"])
    with events.db() as db:
        n = db.execute("SELECT COUNT(*) FROM audit WHERE action='DLP_ENROLL_BAD_CODE'").fetchone()[0]
    assert n == 1  # one audit line per IP per 5 minutes, not one per try
    # per code per minute
    dlp_enroll.reset_limits()
    many = _code(max_pcs=50)
    with mock.patch.object(dlp_enroll, "PER_CODE_PER_MIN", 3):
        codes = [_enroll(many["code"], "PC-R%d" % i).status_code for i in range(4)]
    assert codes == [200, 200, 200, 429], codes


def test_reenroll_rules() -> None:
    dlp_enroll.reset_limits()
    c = _code(max_pcs=10)
    first = _enroll(c["code"], "PC-RE", key=_key(1)).json()
    # another install (other key) of the same PC name: refused
    r = _enroll(c["code"], "pc-re.corp.local", key=_key(2))
    assert r.status_code == 409 and r.json()["reason"] == "exists", r.text
    # a manual token for a PC also blocks enrollment of that PC
    dlp.create_ingest_token("endpoint", "PC-MAN", host="PC-MAN", actor="t")
    assert _enroll(c["code"], "PC-MAN").status_code == 409
    # the same install again (installer re-run): new token, old one revoked, quota unchanged
    again = _enroll(c["code"], "PC-RE", key=_key(1))
    assert again.status_code == 200 and again.json()["replaced"] == 1
    assert _tok(first["token_id"]) is None and _tok(again.json()["token_id"])
    used = next(x for x in client.get("/api/dlp/enroll-codes", headers=_head("admin")).json()["codes"]
                if x["id"] == c["id"])["used"]
    assert used == 1
    # the admin allows re-enrollment (operator may not)
    tid = again.json()["token_id"]
    assert client.post("/api/dlp/tokens/%d/allow-reenroll" % tid,
                       headers=_head("operator")).status_code == 403
    ok = client.post("/api/dlp/tokens/%d/allow-reenroll" % tid, headers=_head("admin"))
    assert ok.status_code == 200 and ok.json()["host"] == "PC-RE"
    assert _tok(tid)["reenroll_until"] > time.time()
    new = _enroll(c["code"], "PC-RE", key=_key(3))
    assert new.status_code == 200, new.text
    assert _tok(tid) is None  # the old token stopped working
    gone = client.get("/api/dlp/agent/config", headers={"X-DLP-Token": again.json()["dlp_token"],
                                                        "X-Cakra-Host": "PC-RE"})
    assert gone.status_code == 401
    # allow-reenroll is for tokens of one PC only
    web = dlp.create_ingest_token("email", "e", allow_legacy=True)
    assert client.post("/api/dlp/tokens/%d/allow-reenroll" % web["id"],
                       headers=_head("admin")).status_code == 400


def test_tenants_are_separate() -> None:
    dlp_enroll.reset_limits()
    mine = _code(name="default-kode")
    acme_h = _head("admin", "acme")
    theirs = _code(acme_h, name="acme-kode")
    lst = client.get("/api/dlp/enroll-codes", headers=acme_h).json()["codes"]
    assert [x["name"] for x in lst] == ["acme-kode"]
    assert client.delete("/api/dlp/enroll-codes/%d" % mine["id"], headers=acme_h).status_code == 404
    assert client.get("/api/dlp/enroll-codes?tenant=default", headers=acme_h).status_code == 403
    # the same PC name in two tenants: each tenant has its own PC
    a = _enroll(mine["code"], "PC-SAMA").json()
    b = _enroll(theirs["code"], "PC-SAMA")
    assert b.status_code == 200, b.text
    assert _tok(a["token_id"])["tenant_id"] == "default"
    assert _tok(b.json()["token_id"])["tenant_id"] == "acme"
    assert all(t["tenant_id"] == "acme" for t in dlp.list_ingest_tokens("acme"))
    # a token of another tenant cannot be opened for re-enrollment
    assert client.post("/api/dlp/tokens/%d/allow-reenroll" % a["token_id"],
                       headers=acme_h).status_code == 404


def test_remote_token_and_uninstall_code() -> None:
    dlp_enroll.reset_limits()
    c = _code(issue_remote=True)
    j = _enroll(c["code"], "PC-RA1").json()
    assert j["remote_token"] and j["remote_agent_id"] == "PC-RA1"
    assert remote_assist.verify_agent_token(j["remote_token"])["tenant_id"] == "default"
    no = _code()
    assert not _enroll(no["code"], "PC-RA2").json()["remote_token"]
    # a PC with a Remote Assist agent already counts as registered
    remote_assist.provision_agent("PC-RA3", "PC-RA3", "admin", "default")
    assert _enroll(c["code"], "PC-RA3").status_code == 409
    with mock.patch.dict(os.environ, ENABLE_REMOTE_ASSIST="false"):
        k = _enroll(c["code"], "PC-RA4").json()
    assert not k["remote_token"] and "tidak aktif" in k["remote_note"]
    # a Mac has no Remote Assist yet: no unused remote token is created for it
    m = _enroll(c["code"], "MAC-RA5", os="macOS 15.4 (Intel)").json()
    assert m["dlp_token"] and not m["remote_token"] and "Mac" in m["remote_note"]
    # CAKRA-66: the enrolled PC gets uninstall codes like any PC token
    r = client.post("/api/dlp/tokens/%d/uninstall-code" % j["token_id"], headers=_head("admin"),
                    json={"reason": "PC diganti"})
    assert r.status_code == 200 and r.json()["host"] == "PC-RA1", r.text


def test_nothing_secret_in_logs() -> None:
    dlp_enroll.reset_limits()
    c = _code()
    _enroll(c["code"], "PC-LOG")
    with events.db() as db:
        text = json.dumps([dict(r) for r in db.execute("SELECT * FROM audit")])
        text += json.dumps([dict(r) for r in db.execute("SELECT * FROM dlp_enroll_log")])
        text += json.dumps([dict(r) for r in db.execute("SELECT * FROM dlp_enroll_codes")])
    text += Path(events.AUDIT_PATH).read_text("utf-8") if Path(events.AUDIT_PATH).exists() else ""
    text += LOG.getvalue()
    assert SECRETS and len(SECRETS) > 10
    for s in SECRETS:
        assert s not in text and dlp_enroll.normalize(s) not in text, "secret in logs"
    log = client.get("/api/dlp/enroll-codes", headers=_head("admin")).json()["log"]
    assert any(x["host"] == "PC-LOG" and x["result"] == "ok" for x in log)


class _FakeShipper:
    """Stands in for CakraShipper in panel_check.enroll (no network)."""
    answer = (True, 200, "{}")
    sent: list = []

    def __init__(self, cfg, state_dir, log_fn=None):
        self.cfg, self.host, self.last_exception = cfg, "PC-AGENT", None

    def status_headers(self):
        return {"X-Cakra-Host": self.host, "X-Cakra-OS": "Windows 11"}

    def _request(self, method, path, payload=None, timeout=None, extra_headers=None):
        _FakeShipper.sent.append((method, path, payload, self.cfg.get("dlp_token")))
        return _FakeShipper.answer


def test_agent_enroll_mode() -> None:
    tmp = Path(tmpdir(prefix="c91-agent-"))
    keyf, out = tmp / "sub" / "enroll.key", tmp / "tokens.json"
    secret = "cakra_dlp_" + "z" * 40
    _FakeShipper.answer = (True, 200, json.dumps({"ok": True, "host": "PC-AGENT", "token_id": 7,
                                                  "dlp_token": secret, "remote_token": "eyJ.x.y",
                                                  "remote_agent_id": "PC-AGENT", "replaced": 0}))
    buf = io.StringIO()
    with mock.patch.object(panel_check, "CakraShipper", _FakeShipper), \
            mock.patch.dict(os.environ, CAKRA_ENROLL_CODE="CKE-11111-22222-33333-44444-55555"), \
            redirect_stdout(buf):
        rc = panel_check.main(["--enroll", "--panel-url", "https://panel.test",
                               "--key-file", str(keyf), "--out", str(out)])
        rc2 = panel_check.main(["--enroll", "--panel-url", "https://panel.test",
                                "--key-file", str(keyf), "--out", str(out)])
    assert rc == 0 and rc2 == 0, buf.getvalue()
    assert secret not in buf.getvalue() and "11111" not in buf.getvalue()
    assert "[OK] PC PC-AGENT terdaftar" in buf.getvalue()
    data = json.loads(out.read_text())
    assert data["dlp_token"] == secret and data["remote_token"] == "eyJ.x.y"
    assert (out.stat().st_mode & 0o777) == 0o600 and (keyf.stat().st_mode & 0o777) == 0o600
    m, path, payload, tok = _FakeShipper.sent[-1]
    assert (m, path, tok) == ("POST", "/api/dlp/agent/enroll", "")
    assert payload["host"] == "PC-AGENT" and payload["os"] == "Windows 11"
    assert _FakeShipper.sent[-1][2]["install_key"] == _FakeShipper.sent[-2][2]["install_key"]
    # refused: clear message, exit code 18, no token file, no key file left behind
    out.unlink()
    keyf.unlink()
    _FakeShipper.answer = (False, 409, json.dumps({"detail": "PC PC-AGENT sudah terdaftar"}))
    buf = io.StringIO()
    with mock.patch.object(panel_check, "CakraShipper", _FakeShipper), \
            mock.patch.dict(os.environ, CAKRA_ENROLL_CODE="CKE-x"), redirect_stdout(buf):
        rc = panel_check.main(["--enroll", "--panel-url", "https://panel.test",
                               "--key-file", str(keyf), "--out", str(out)])
    assert rc == 18 and "sudah terdaftar" in buf.getvalue() and not out.exists()
    assert not keyf.exists()
    _FakeShipper.answer = (False, 404, "")
    with mock.patch.object(panel_check, "CakraShipper", _FakeShipper), \
            mock.patch.dict(os.environ, CAKRA_ENROLL_CODE="CKE-x"), redirect_stdout(io.StringIO()):
        assert panel_check.main(["--enroll", "--panel-url", "https://panel.test",
                                 "--key-file", str(keyf), "--out", str(out)]) == 16


def test_installers_and_guide() -> None:
    ps = (ROOT / "agent/python/Install-PythonAgent.ps1").read_text("utf-8")
    for needle in ("$EnrollCode", "CAKRA_ENROLL_CODE", "--enroll", "BEGIN CAKRA-91"):
        assert needle in ps, needle
    for sh in ("install-linux.sh", "install-macos.sh"):
        text = (ROOT / "agent/python" / sh).read_text("utf-8")
        for needle in ("--enroll-code", "CAKRA_ENROLL_CODE", "--enroll", "BEGIN CAKRA-91"):
            assert needle in text, (sh, needle)
    mass = ROOT / "deploy/mass-install"
    for f in ("gpo-startup.ps1", "intune-install.ps1", "intune-uninstall.ps1", "intune-detect.ps1",
              "ansible-cakra-dlp.yml", "jamf-install.sh", "README.md"):
        assert (mass / f).is_file(), f
        text = (mass / f).read_text("utf-8")  # no real token or code in a script
        assert not re.search(r"cakra_dlp_[A-Za-z0-9_-]{20,}|CKE-[0-9A-Z]{5}-", text), f
    page = (ROOT / "server/web/templates/ui/pengaturan.html").read_text("utf-8")
    assert 'id="enr-card"' in page and "pengaturan-enroll.js" in page
    js = client.get("/static/ui/assets/js/pages/pengaturan-enroll.js")
    assert js.status_code == 200
    allow = js.text.split("CakraAct.allow(", 1)[1].split(")", 1)[0]
    for fn in ("createEnroll", "revokeEnroll", "copyEnroll", "allowReenroll"):
        assert '"%s"' % fn in allow, fn
    assert "confirm(" not in js.text.replace("Cakra.confirm(", "")
    assert "alert(" not in js.text and "prompt(" not in js.text
    guide = (ROOT / "server/web/templates/ui/panduan.html").read_text("utf-8")
    assert "Pasang di banyak PC" in guide and "CAKRA_ENROLL_CODE" in guide
    assert 'id="massal"' in guide and 'href="#massal"' in guide
    # the scripts shown in the guide are exactly the files in deploy/mass-install
    shown = dict(re.findall(r'<pre class="cmd" tabindex="0" data-file="([^"]+)">(.*?)</pre>', guide, re.S))
    assert set(shown) == {"gpo-startup.ps1", "intune-install.ps1", "intune-uninstall.ps1",
                          "intune-detect.ps1", "ansible-cakra-dlp.yml", "jamf-install.sh"}, shown.keys()
    for name, body in shown.items():
        assert html.unescape(body) == (mass / name).read_text("utf-8"), name + " differs from the guide"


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
