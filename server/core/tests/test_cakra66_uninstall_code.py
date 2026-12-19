"""CAKRA-66: the agent is removed only with an uninstall code from the panel.

- an admin makes a code for ONE PC (endpoint token bound to a PC), shown once,
  audited; operators and viewers cannot; shared / unused / web tokens cannot;
- online check by the agent of that PC: right code = OK once (single use), wrong,
  used, replaced, expired or another PC's code = refused, audited, stored as a
  DLP event that becomes a DLP-TAMPER-001 alert; many wrong tries = 429;
- the signed offline list in the agent config: the agent's own store accepts it
  and checks codes with it without the panel; it holds no code and no secret;
- offline results reported later mark the code used / raise the alert.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra66_uninstall_code.py
"""
from __future__ import annotations

import json
import os
import sys
try:
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import base64
import time
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra66-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ.setdefault("GARUDA_DEMO_MODE", "1")

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "agent" / "python"))

from fastapi.testclient import TestClient  # noqa: E402

import uninstall_guard  # noqa: E402
from server import app as webapp  # noqa: E402
from server.core import (auth, dlp, dlp_playbooks, dlp_uninstall, events, iam,  # noqa: E402
                         secure_audit, siem, tenancy)

PW = "Rahasia#2026x"
client = TestClient(webapp.app)


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    iam.init_db()
    dlp.init_db()
    dlp_playbooks.init_db()
    siem.init_db()
    from server.core import dspm, ueba
    dspm.init_db()
    ueba.init_db()
    tenancy.create_tenant("acme")


def _head(role: str, tenant: str = "default") -> dict:
    name = "c66-%s-%s" % (role, tenant)
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant=tenant)
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username(name))["token"]}


def _pc(host: str, tenant: str = "default") -> tuple[int, dict]:
    t = dlp.create_ingest_token("endpoint", name=host, host=host, actor="t", tenant=tenant)
    return t["id"], {"X-DLP-Token": t["token"], "X-Cakra-Host": host}


def _issue(tid: int, head: dict | None = None, reason: str = "PC diganti") -> dict:
    r = client.post("/api/dlp/tokens/%d/uninstall-code" % tid, headers=head or _head("admin"),
                    json={"reason": reason})
    assert r.status_code == 200, r.text
    return r.json()


def _check(tok: dict, code: str):
    return client.post("/api/dlp/agent/uninstall", headers=tok, json={"code": code, "user": "budi"})


def _audit(action: str) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute("SELECT * FROM audit WHERE action=? ORDER BY id",
                                           (action,))]


def test_issue_admin_only_once_and_audited() -> None:
    tid, _tok = _pc("PC-KEU-01")
    assert client.post("/api/dlp/tokens/%d/uninstall-code" % tid,
                       json={"reason": "x"}).status_code in (401, 403)
    for role in ("user", "operator"):
        r = client.post("/api/dlp/tokens/%d/uninstall-code" % tid, headers=_head(role),
                        json={"reason": "x"})
        assert r.status_code == 403, (role, r.status_code)
    r = client.post("/api/dlp/tokens/%d/uninstall-code" % tid, headers=_head("admin"),
                    json={"reason": "  "})
    assert r.status_code == 400 and "alasan" in r.json()["detail"]
    out = _issue(tid)
    assert out["host"] == "PC-KEU-01" and out["hours"] == 24
    assert len(out["code"]) == 19 and out["code"].count("-") == 3
    assert abs(out["expires_at"] - time.time() - 24 * 3600) < 60
    # the code is in no table and in no audit line
    raw = dlp_uninstall.normalize(out["code"])
    with events.db() as c:
        dump = json.dumps([dict(r) for t in ("dlp_uninstall_codes", "audit", "dlp_uninstall_state")
                           for r in c.execute("SELECT * FROM %s" % t)])
    assert raw not in dump and out["code"] not in dump
    rows = _audit("DLP_UNINSTALL_CODE_ISSUED")
    assert rows and "PC-KEU-01" in rows[-1]["detail"] and "PC diganti" in rows[-1]["detail"]
    ov = client.get("/api/dlp/uninstall", headers=_head("admin")).json()
    assert ov["codes"][0]["host"] == "PC-KEU-01" and ov["codes"][0]["state"] == "live"
    assert "code" not in ov["codes"][0]
    assert client.get("/api/dlp/uninstall", headers=_head("user")).status_code == 403


def test_only_for_a_token_of_one_pc() -> None:
    shared = dlp.create_ingest_token("endpoint", name="lama", actor="t", shared=True)
    r = client.post("/api/dlp/tokens/%d/uninstall-code" % shared["id"], headers=_head("admin"),
                    json={"reason": "x"})
    assert r.status_code == 400 and "per PC" in r.json()["detail"]
    unused = dlp.create_ingest_token("endpoint", name="baru", actor="t")
    r = client.post("/api/dlp/tokens/%d/uninstall-code" % unused["id"], headers=_head("admin"),
                    json={"reason": "x"})
    assert r.status_code == 400 and "belum dipakai" in r.json()["detail"]
    other, _ = _pc("PC-ACME-01", tenant="acme")
    r = client.post("/api/dlp/tokens/%d/uninstall-code" % other, headers=_head("admin"),
                    json={"reason": "x"})
    assert r.status_code == 400   # token of another tenant: not found
    old_tid, _ = _pc("PC-OLD-01")
    dlp.revoke_ingest_token(old_tid, "t", "default", "uji")
    r = client.post("/api/dlp/tokens/%d/uninstall-code" % old_tid, headers=_head("admin"),
                    json={"reason": "x"})
    assert r.status_code == 400   # revoked = deleted: not found


def test_online_single_use_and_binding() -> None:
    tid, tok = _pc("PC-SDM-02")
    code = _issue(tid)["code"]
    _tid2, tok2 = _pc("PC-SDM-03")
    # another PC's token cannot use it (and it is not burned by that)
    r = _check(tok2, code)
    assert r.status_code == 403 and r.json()["refused"] is True
    # the same token claiming another PC name is refused by the token binding
    r = _check({**tok, "X-Cakra-Host": "PC-LAIN"}, code)
    assert r.status_code == 403
    # typed in lower case with spaces and O for 0: still fine
    typed = code.lower().replace("-", " ").replace("0", "o")
    r = _check(tok, typed)
    assert r.status_code == 200 and r.json()["ok"] is True, r.text
    r = _check(tok, code)
    assert r.status_code == 403 and "sudah dipakai" in r.json()["detail"]
    assert _audit("DLP_UNINSTALL_CODE_USED")


def test_replaced_and_expired() -> None:
    tid, tok = _pc("PC-IT-04")
    first = _issue(tid)["code"]
    second = _issue(tid)["code"]
    assert first != second
    r = _check(tok, first)
    assert r.status_code == 403 and "diganti" in r.json()["detail"]
    with events.db() as c:
        c.execute("UPDATE dlp_uninstall_codes SET expires_at=? WHERE token_id=? AND state='live'",
                  (time.time() - 1, tid))
    r = _check(tok, second)
    assert r.status_code == 403 and "kedaluwarsa" in r.json()["detail"]


def test_refused_try_is_an_alert_and_rate_limited() -> None:
    tid, tok = _pc("PC-HRD-05")
    _issue(tid)
    r = _check(tok, "AAAA-BBBB-CCCC-DDDD")
    assert r.status_code == 403
    assert _audit("DLP_UNINSTALL_REFUSED")
    state = client.get("/api/dlp/state", headers=_head("admin")).json()
    ev = [e for e in state["events"] if (e.get("signals") or {}).get("policy") == "agent-uninstall"]
    assert ev, "refused uninstall is not a DLP event"
    dets = [d for d in state["detections"] if d["rule_id"] == "DLP-TAMPER-001"]
    assert dets and "PC-HRD-05" in dets[0]["title"], [d["rule_id"] for d in state["detections"]]
    assert not [d for d in state["detections"] if d["rule_id"] == "DLP-ENDPOINT-001"
                and "PC-HRD-05" in str(d.get("entity"))]
    ov = client.get("/api/dlp/uninstall", headers=_head("admin")).json()
    assert ov["refused_30d"].get(str(tid), ov["refused_30d"].get(tid)) >= 1
    for _ in range(dlp_uninstall.FAIL_LIMIT):
        _check(tok, "AAAA-BBBB-CCCC-DDDD")
    assert _check(tok, "AAAA-BBBB-CCCC-DDDD").status_code == 429


def test_signed_offline_list_checked_by_the_agent() -> None:
    tid, tok = _pc("PC-OFF-06")
    cfg = client.get("/api/dlp/agent/config", headers=tok).json()
    assert cfg["uninstall_version"] >= 1 and cfg["uninstall_payload"]
    issued = _issue(tid)
    cfg = client.get("/api/dlp/agent/config", headers=tok).json()
    body = json.loads(base64.b64decode(cfg["uninstall_payload"]))
    assert body["kind"] == "uninstall_codes" and body["host"] == "PC-OFF-06"
    assert len(body["codes"]) == dlp_uninstall.OFFLINE_WINDOW
    assert issued["n"] == body["codes"][0]["n"] and body["codes"][0].get("expires_at")
    raw = dlp_uninstall.normalize(issued["code"])
    assert raw not in cfg["uninstall_payload"] and raw not in json.dumps(body)
    # the panel itself and a shared token get no list
    assert "uninstall_payload" not in client.get("/api/dlp/agent/config",
                                                 headers=_head("admin")).json()
    fp = dlp_playbooks.key_fingerprint()
    state = tmpdir(prefix="c66-state-")
    store = uninstall_guard.CodeStore(state, {"policy_key_sha256": fp})
    assert store.offer(cfg, "default"), store.error
    ok, n, why = store.check(issued["code"].lower())
    assert ok and n == issued["n"], why
    store.consume(n)
    ok, _n, why = store.check(issued["code"])
    assert not ok and "dipakai" in why
    ok, _n, _why = store.check("AAAA-BBBB-CCCC-DDDD")
    assert not ok
    # another tenant's / forged list is refused
    other = uninstall_guard.CodeStore(tmpdir(prefix="c66-state2-"), {"policy_key_sha256": fp})
    assert not other.offer(cfg, "acme")
    forged = dict(cfg, uninstall_payload=base64.b64encode(json.dumps(
        dict(body, version=body["version"] + 5)).encode()).decode())
    assert not uninstall_guard.CodeStore(tmpdir(prefix="c66-state3-"),
                                         {"policy_key_sha256": fp}).offer(forged, "default")
    # offline use reported later: the code is used on the panel too
    r = client.post("/api/dlp/agent/uninstall/report", headers=tok,
                    json={"items": [{"result": "ok", "n": n, "ts": time.time(), "user": "budi",
                                     "proof": store.proof(issued["code"], n)},
                                    {"result": "refused", "reason": "kode salah", "user": "budi"}]})
    assert r.status_code == 200 and r.json()["taken"] == 2, r.text
    assert _check(tok, issued["code"]).status_code == 403
    cfg2 = client.get("/api/dlp/agent/config", headers=tok).json()
    assert cfg2["uninstall_version"] > cfg["uninstall_version"]
    assert json.loads(base64.b64decode(cfg2["uninstall_payload"]))["codes"][0]["n"] > n


# ── CAKRA-84: review CAKRA-82 N4, N5, N16-N19 ─────────────────────────────
def _report(tok: dict, items: list[dict]):
    return client.post("/api/dlp/agent/uninstall/report", headers=tok, json={"items": items})


def test_n4_offline_ok_needs_proof() -> None:
    """PoC poc_cakra66.py: a token alone burned a live code, moved the list with
    n=1e9 and crashed with n=1e30. Now only the proof of an issued code counts."""
    tid, tok = _pc("PC-N4-01")
    issued = _issue(tid)
    n = issued["n"]
    cfg0 = client.get("/api/dlp/agent/config", headers=tok).json()
    # 2.11.0 style item (no proof), wrong proof, absurd n: nothing changes
    r = _report(tok, [{"result": "ok", "n": n, "user": "budi"},
                      {"result": "ok", "n": n, "proof": "0" * 64},
                      {"result": "ok", "n": 10 ** 9, "proof": "0" * 64},
                      {"result": "ok", "n": 10 ** 30},
                      {"result": "ok", "n": "abc"}])
    assert r.status_code == 200, r.text
    assert r.json()["taken"] == 0 and r.json()["unproven"] == 5, r.json()
    cfg1 = client.get("/api/dlp/agent/config", headers=tok).json()
    b0 = json.loads(base64.b64decode(cfg0["uninstall_payload"]))
    b1 = json.loads(base64.b64decode(cfg1["uninstall_payload"]))
    assert b1["spent"] == b0["spent"], "unproven report moved the offline list"
    assert _audit("DLP_UNINSTALL_REPORT_UNPROVEN")
    ov = client.get("/api/dlp/uninstall", headers=_head("admin")).json()
    assert any(a["result"] == "unproven" and a["host"] == "PC-N4-01" for a in ov["attempts"])
    # a proof for a code that was never issued (n+3) is refused even if it is "right"
    future = n + 3
    fake = dlp_uninstall.report_proof("default", tid, future,
                                      dlp_uninstall._code("default", tid, future))
    r = _report(tok, [{"result": "ok", "n": future, "proof": fake}])
    assert r.json()["taken"] == 0
    # the live code still works online
    assert _check(tok, issued["code"]).status_code == 200


def test_n5_refused_reports_capped_and_history_per_pc() -> None:
    tid_a, tok_a = _pc("PC-N5-A")
    tid_b, tok_b = _pc("PC-N5-B")
    assert _report(tok_b, [{"result": "refused", "reason": "salah"}]).status_code == 200
    items = [{"result": "refused", "reason": "banjir"}] * 50
    r = _report(tok_a, items)
    assert r.status_code == 200
    assert r.json()["taken"] == dlp_uninstall.REPORT_REFUSED_LIMIT and r.json()["dropped"] == 30
    assert _report(tok_a, items).json()["taken"] == 0
    assert _audit("DLP_UNINSTALL_REPORT_CAPPED")
    old_keep = dlp_uninstall.ATTEMPTS_KEEP_TOKEN
    dlp_uninstall.ATTEMPTS_KEEP_TOKEN = 5
    try:
        for _ in range(3):
            _report(tok_a, [{"result": "ok", "n": 1}])     # unproven rows for PC A
    finally:
        dlp_uninstall.ATTEMPTS_KEEP_TOKEN = old_keep
    with events.db() as c:
        n_a = c.execute("SELECT COUNT(*) n FROM dlp_uninstall_attempts WHERE token_id=?",
                        (tid_a,)).fetchone()["n"]
        n_b = c.execute("SELECT COUNT(*) n FROM dlp_uninstall_attempts WHERE token_id=?",
                        (tid_b,)).fetchone()["n"]
    assert n_a <= 5 and n_b == 1, (n_a, n_b)
    # the agent routes use the ingest rate limit
    old = dlp._RL_CONF.get("limits")
    dlp._RL_CONF["limits"] = (time.monotonic() + 3600, (2, 1000))
    try:
        codes = [_report(tok_b, []).status_code for _ in range(4)]
    finally:
        if old is None:
            dlp._RL_CONF.pop("limits", None)
        else:
            dlp._RL_CONF["limits"] = old
        dlp._RL.pop(int(tid_b), None)
    assert 429 in codes, codes


def test_n17_lockout_does_not_block_the_real_code() -> None:
    tid, tok = _pc("PC-N17-01")
    for _ in range(dlp_uninstall.FAIL_LIMIT):
        _check(tok, "AAAA-BBBB-CCCC-DDDD")
    for _ in range(5):
        assert _check(tok, "AAAA-BBBB-CCCC-DDDD").status_code == 429
    with events.db() as c:
        counted = c.execute("SELECT COUNT(*) n FROM dlp_uninstall_attempts WHERE token_id=? AND "
                            "result='refused'", (tid,)).fetchone()["n"]
    assert counted == dlp_uninstall.FAIL_LIMIT, counted     # blocked tries do not extend it
    code = _issue(tid)["code"]
    r = _check(tok, code)
    assert r.status_code == 200 and r.json()["ok"], r.text


def test_n18_shared_token_writes_nothing() -> None:
    shared = dlp.create_ingest_token("endpoint", name="lama-n18", actor="t", shared=True)
    head = {"X-DLP-Token": shared["token"], "X-Cakra-Host": "CEO-LAPTOP"}
    with events.db() as c:
        before = c.execute("SELECT COUNT(*) n FROM dlp_uninstall_attempts").fetchone()["n"]
    r = _check(head, "AAAA-BBBB-CCCC-DDDD")
    assert r.status_code == 403 and r.json()["refused"] is True
    r = _report(head, [{"result": "refused", "reason": "x"}])
    assert r.status_code == 403
    with events.db() as c:
        after = c.execute("SELECT COUNT(*) n FROM dlp_uninstall_attempts").fetchone()["n"]
        ceo = c.execute("SELECT COUNT(*) n FROM dlp_uninstall_attempts WHERE host='CEO-LAPTOP'"
                        ).fetchone()["n"]
    assert after == before and ceo == 0


def test_n19_every_offline_code_expires_and_online_use_is_local() -> None:
    tid, tok = _pc("PC-N19-01")
    _issue(tid)
    cfg = client.get("/api/dlp/agent/config", headers=tok).json()
    body = json.loads(base64.b64decode(cfg["uninstall_payload"]))
    assert all(isinstance(it.get("expires_at"), (int, float)) for it in body["codes"])
    limit = time.time() + dlp_uninstall.OFFLINE_DAYS * 86400 + 60
    assert all(it["expires_at"] <= limit for it in body["codes"])
    # the agent store refuses a not-yet-issued code once its time is over
    fp = dlp_playbooks.key_fingerprint()
    store = uninstall_guard.CodeStore(tmpdir(prefix="c84-n19-"), {"policy_key_sha256": fp})
    assert store.offer(cfg, "default")
    later = body["codes"][2]
    code = dlp_uninstall.pretty(dlp_uninstall._code("default", tid, later["n"]))
    assert store.check(code)[0]
    ok, _n, why = store.check(code, now=later["expires_at"] + 1)
    assert not ok and "kedaluwarsa" in why


def test_ui_pieces() -> None:
    js = client.get("/static/ui/assets/js/pages/pengaturan.js")
    assert js.status_code == 200 and "uninstallCode" in js.text
    allow = js.text.split("CakraAct.allow(", 1)[1].split(")", 1)[0]
    assert '"uninstallCode"' in allow    # data-on-click handlers must be allowed
    assert "confirm(" not in js.text.replace("Cakra.confirm(", "")
    page = (ROOT / "server/web/templates/ui/pengaturan.html").read_text("utf-8")
    assert 'id="uninst-body"' in page
    guide = (ROOT / "server/web/templates/ui/panduan.html").read_text("utf-8")
    assert "Kode uninstall" in guide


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
