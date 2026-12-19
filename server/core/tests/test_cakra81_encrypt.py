"""CAKRA-81: encrypt as a policy action (per tenant key, signed delivery, admin open
with audit) and how the panel shows the new `encrypt` action.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra81_encrypt.py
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
import time
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra81-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ.setdefault("GARUDA_DEMO_MODE", "1")

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "agent" / "python"))

import agent_policy  # noqa: E402
import cakra_encrypt  # noqa: E402
from server.core import (auth, dlp, dlp_encrypt, dlp_flow, dlp_playbooks, dlp_policy,  # noqa: E402
                         events, secure_audit, siem, summary, tenancy)

PW = "Rahasia#2026x"
_CLIENT = []
_HEADS: dict = {}


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    siem.init_db()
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
    key = (role, tenant)
    if key not in _HEADS:
        name = "c81-%s-%s" % (role, tenant or "default")
        if not auth.get_user_by_username(name):
            auth.create_user(name, PW, role, actor="admin", tenant=tenant)
        _HEADS[key] = {"Authorization": "Bearer "
                       + auth.create_session(auth.get_user_by_username(name))["token"]}
    return _HEADS[key]


def _reset(tenant: str) -> None:
    with events.db(write=True) as c:
        for t in ("dlp_agent_policy", "dlp_agent_policy_history", "dlp_agent_status"):
            c.execute("DELETE FROM %s WHERE tenant_id=?" % t, (tenant,))
    dlp_policy._signed.clear()


def _raises(exc, fn, *a, **kw):
    try:
        fn(*a, **kw)
    except exc as e:  # noqa: BLE001
        return e
    raise AssertionError("no %s" % exc.__name__)


def _audit(action: str) -> list[dict]:
    return [a for a in secure_audit.list_log(1000) if a["action"] == action]


ENC = {"prevent_destinations": ["clipboard", "print"], "encrypt_destinations": ["removable"],
       "report_destinations": ["network"], "encrypt_labels": ["Rahasia"]}


def _body(tenant="default") -> dict:
    return json.loads(base64.b64decode(dlp_policy.signed(tenant)["policy_payload"]))


# ── policy validation ───────────────────────────────────────────────────────
def test_validation() -> None:
    for bad in ({"encrypt_destinations": ["clipboard"]},
                {"encrypt_destinations": ["print"]},
                {"encrypt_destinations": "removable"},
                {"encrypt_destinations": ["mars"]},
                {"encrypt_destinations": ["removable"], "encrypt_labels": []},
                {"encrypt_destinations": ["removable"], "encrypt_labels": ["Publik"]},
                {"encrypt_labels": "Rahasia"},
                {"prevent_destinations": ["removable"], "encrypt_destinations": ["removable"]}):
        _raises(dlp_policy.PolicyError, dlp_policy.validate, bad)
    ok = dlp_policy.validate({**ENC, "encrypt_labels": ["rahasia", "INTERNAL"]})
    assert ok["encrypt_labels"] == ["Rahasia", "Internal"], ok
    assert "removable" in ok["report_destinations"], ok   # older agents still report it
    assert ok["encrypt_destinations"] == ["removable"]
    err = _raises(dlp_policy.PolicyError, dlp_policy.validate, {"encrypt_destinations": ["mars"]})
    assert "Tujuan yang dienkripsi" in str(err) and err.field == "encrypt_destinations", err


def test_default_is_opt_in() -> None:
    d = dlp_policy.validate({})
    assert d["encrypt_destinations"] == [] and d["prevent_destinations"] == ["removable", "clipboard"]
    _reset("acme")
    dlp_policy.save({}, "a", "acme")
    assert "encryption" not in _body("acme")
    assert dlp_encrypt.public_info("acme") is None   # no key until a tenant asks for encryption


# ── key per tenant and signed delivery ──────────────────────────────────────
def test_key_is_made_once_per_tenant_and_only_public_part_is_signed() -> None:
    _reset("default")
    dlp_policy.save(ENC, "pol-admin", "default")
    info = dlp_encrypt.public_info("default")
    assert info and len(info["kid"]) == 32 and "BEGIN PUBLIC KEY" in info["public_key_pem"]
    body = _body("default")
    assert body["encryption"] == info and body["tenant"] == "default"
    dump = json.dumps(body)
    assert "PRIVATE" not in dump and "private" not in dump.lower()
    # saving again keeps the same key
    dlp_policy.save({**ENC, "encrypt_labels": ["Rahasia", "Internal"]}, "pol-admin", "default")
    assert dlp_encrypt.public_info("default")["kid"] == info["kid"]
    assert len(_audit("DLP_ENCRYPT_KEY_CREATED")) == 1
    # another tenant gets its own key
    _reset("acme")
    dlp_policy.save(ENC, "pol-admin", "acme")
    other = dlp_encrypt.public_info("acme")
    assert other["kid"] != info["kid"] and other["tenant"] == "acme"
    assert _body("acme")["encryption"]["kid"] == other["kid"]


def test_private_key_is_sealed_at_rest_and_never_in_get_policy() -> None:
    _reset("default")
    dlp_policy.save(ENC, "pol-admin", "default")
    with events.db() as c:
        row = c.execute("SELECT private_sealed FROM dlp_encrypt_keys WHERE active=1 "
                        "AND tenant_id='default'").fetchone()
    assert b"PRIVATE KEY" not in bytes(row["private_sealed"])
    got = dlp_policy.get("default")
    assert "PRIVATE" not in json.dumps(got) and got["encryption"]["active"]["kid"]
    assert got["encryptable"] == ["removable", "cloud", "network", "local"]


def test_agent_accepts_the_signed_policy_and_encrypts_for_the_panel() -> None:
    _reset("default")
    dlp_policy.save(ENC, "pol-admin", "default")
    d = tmpdir(prefix="c81-store-")
    os.makedirs(os.path.join(d, "state"))   # the high-water file sits next to state/
    store = agent_policy.PolicyStore(os.path.join(d, "state"), {}, log_fn=lambda *a: None)
    sig = dlp_policy.signed("default")
    assert store.offer({**sig, "tenant": "default"}), store.error
    assert store.encryption["kid"] == dlp_encrypt.public_info("default")["kid"]
    f = os.path.join(d, "gaji.txt")
    open(f, "wb").write(b"NIK 3201011505900001")
    res = cakra_encrypt.encrypt_file(f, store.encryption, host="PC-1")
    assert res["ok"] and not os.path.exists(f), res
    name, plain, summ = dlp_encrypt.decrypt(open(res["dest"], "rb").read(), "pol-admin", "default")
    assert (name, plain, summ["host"]) == ("gaji.txt", b"NIK 3201011505900001", "PC-1")
    assert summ["header_verified"] is False


# ── opening a file ──────────────────────────────────────────────────────────
def _make_cakra(tenant="default", data=b"rahasia penting") -> bytes:
    dlp_policy.save(ENC, "pol-admin", tenant)
    d = tmpdir(prefix="c81-f-")
    f = os.path.join(d, "x.docx")
    open(f, "wb").write(data)
    res = cakra_encrypt.encrypt_file(f, dlp_encrypt.public_info(tenant), host="PC-9")
    assert res["ok"], res
    return open(res["dest"], "rb").read()


def test_decrypt_audits_and_refuses_tampering_and_other_tenants() -> None:
    _reset("default")
    blob = _make_cakra()
    before = len(_audit("DLP_FILE_DECRYPTED"))
    name, plain, _ = dlp_encrypt.decrypt(blob, "pol-admin", "default", ip="10.0.0.5")
    assert (name, plain) == ("x.docx", b"rahasia penting")
    rows = _audit("DLP_FILE_DECRYPTED")
    assert len(rows) == before + 1
    detail = rows[0].get("detail_json") or rows[0].get("detail")
    detail = detail if isinstance(detail, dict) else json.loads(detail)
    assert detail["name"] == "x.docx" and detail["host"] == "PC-9" and detail["tenant"] == "default"
    # CAKRA-84 (N21): the header is what the file says, not proof of its origin
    assert detail["header"] == dlp_encrypt.HEADER_NOTE
    assert "rahasia penting" not in json.dumps(detail)
    bad = bytearray(blob)
    bad[-3] ^= 1
    n = len(_audit("DLP_FILE_DECRYPT_FAILED"))
    _raises(dlp_encrypt.DecryptError, dlp_encrypt.decrypt, bytes(bad), "pol-admin", "default")
    _raises(dlp_encrypt.DecryptError, dlp_encrypt.decrypt, blob, "pol-admin", "acme")
    _raises(dlp_encrypt.DecryptError, dlp_encrypt.decrypt, b"bukan file", "pol-admin", "default")
    assert len(_audit("DLP_FILE_DECRYPT_FAILED")) == n + 3


def test_decrypt_api_is_admin_only_and_audited() -> None:
    _reset("default")
    blob = _make_cakra()
    c = _client()
    files = {"file": ("x.docx.cakra", blob, "application/octet-stream")}
    assert c.post("/api/dlp/encrypt/decrypt", files=files).status_code in (401, 403)
    for role in ("operator", "investigator", "auditor"):
        r = c.post("/api/dlp/encrypt/decrypt", files=files, headers=_head(role))
        assert r.status_code == 403, (role, r.status_code)
    n = len(_audit("DLP_FILE_DECRYPTED"))
    r = c.post("/api/dlp/encrypt/decrypt", files=files, headers=_head("admin"))
    assert r.status_code == 200 and r.content == b"rahasia penting", r.status_code
    assert "x.docx" in r.headers["content-disposition"] and r.headers["cache-control"] == "no-store"
    assert len(_audit("DLP_FILE_DECRYPTED")) == n + 1
    r = c.post("/api/dlp/encrypt/decrypt", files={"file": ("a.cakra", b"junk", "x")},
               headers=_head("admin"))
    assert r.status_code == 400 and "bukan file" in r.json()["detail"]
    # an admin of another tenant cannot open it
    r = c.post("/api/dlp/encrypt/decrypt", files=files, headers=_head("admin", "acme"))
    assert r.status_code == 400, r.status_code


def test_policy_api_shows_key_without_private_part() -> None:
    _reset("default")
    dlp_policy.save(ENC, "pol-admin", "default")
    r = _client().get("/api/dlp/agent/policy", headers=_head("admin"))
    assert r.status_code == 200
    j = r.json()
    assert j["policy"]["encrypt_destinations"] == ["removable"] and j["encryption"]["active"]
    assert "PRIVATE" not in r.text


def test_cli_decrypts(tmp=None) -> None:
    _reset("default")
    blob = _make_cakra()
    d = tmpdir(prefix="c81-cli-")
    src, out = os.path.join(d, "a.cakra"), os.path.join(d, "a.out")
    open(src, "wb").write(blob)
    assert dlp_encrypt.main(["decrypt", "--tenant", "default", "--actor", "ops", src, out]) == 0
    assert open(out, "rb").read() == b"rahasia penting"
    assert any("cli:ops" in a["actor"] for a in _audit("DLP_FILE_DECRYPTED"))
    open(src, "wb").write(b"junk")
    assert dlp_encrypt.main(["decrypt", src, out]) == 2


# ── events: the `encrypt` action shows up everywhere ───────────────────────
def _event(action: str, **extra) -> dict:
    ev = {"channel": "endpoint", "ts": time.time(), "host": "PC-01", "user": "budi",
          "policy": "endpoint-encrypt:removable", "action": action, "severity": "high",
          "data_class": "PII", "destination": "E:\\", "destination_type": "removable",
          "path": "E:\\gaji-%d.xlsx" % time.time_ns(), "bytes": 10, "confidence": 0.98,
          "validators": ["nik"], "match_count": 2, "evidence": "NIK ****01", **extra}
    assert dlp.ingest("endpoint", [ev], actor="test", tenant="default")["accepted"] == 1
    return ev


def test_encrypt_event_is_stored_counted_and_shown() -> None:
    with events.db(write=True) as c:
        c.execute("DELETE FROM siem_events")
    kid = "a" * 32
    _event("encrypt", encrypted_as="gaji.xlsx.cakra", encrypt_kid=kid)
    _event("block")
    _event("report")
    evs = dlp_flow.search("default")["events"]
    enc = [e for e in evs if e["action"] == "encrypt"]
    assert len(enc) == 1, [e["action"] for e in evs]
    d = enc[0]["details"]
    assert d["encrypted_as"] == "gaji.xlsx.cakra" and d["encrypt_kid"] == kid
    s = summary.counts("default")
    assert s["blocked_24h"] == 2 and s["encrypted_24h"] == 1 and s["reported_24h"] == 1, s
    st = dlp.stats("default")
    assert st["blocked_24h"] == 2 and st["encrypted_24h"] == 1, st
    # an encrypt event is kept even when audit mode says "never prevents"
    _event("encrypt", encrypted_as="../evil", encrypt_kid="zz")
    bad = [e for e in dlp_flow.search("default")["events"]
           if e["action"] == "report" and "encrypted_as" in e["details"]]
    assert not bad
    for e in dlp_flow.search("default")["events"]:
        if e["action"] == "encrypt":
            assert e["details"].get("encrypted_as", "") != "../evil"


def test_audit_mode_turns_encrypt_into_report() -> None:
    with events.db(write=True) as c:
        c.execute("DELETE FROM siem_events")
    _event("encrypt", audit=True, activity="removable", event_id="b" * 64,
           content_sha256="c" * 64, score=0.99, strength="strong", reason_codes=["PASS"],
           checks={}, pipeline_version="x")
    actions = [e["action"] for e in dlp_flow.search("default")["events"]]
    assert actions == ["report"], actions


# ── the pages ───────────────────────────────────────────────────────────────
def test_pages_label_and_offer_the_option() -> None:
    peng = page_source("pengaturan")
    assert "Enkripsi (mode prevent)" in peng and "encrypt_destinations" in peng
    assert "openCakra" in peng and "File terenkripsi" in peng and "pol-enc-labels" in peng
    for native in ("prompt(", "alert(", "confirm("):
        assert native not in peng.replace("Cakra.confirm(", ""), native
    garuda = (ROOT / "server/web/ui/assets/js/garuda.js").read_text()
    assert "encrypt: 'dienkripsi'" in garuda
    dlp_page = page_source("dlp")
    assert "'encrypt'" in dlp_page and "Disimpan terenkripsi sebagai" in dlp_page
    assert "k-blocked-sub" in page_source("index") and "encrypted_24h" in page_source("index")
    # CAKRA-80: the report page counts on the server (/api/dlp/report)
    flow = (ROOT / "server/core/dlp_flow.py").read_text()
    report_src = flow[flow.index("def report("):]
    assert "'block','quarantine','encrypt'" in report_src
    assert "IN ('block','quarantine')) AS blocked" not in report_src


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
