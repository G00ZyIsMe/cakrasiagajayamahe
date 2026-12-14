"""CAKRA-53 (CAKRA-40 M5): one DLP agent token per PC.

- a token made with a PC name is bound to it; without a name it is pinned to the
  first PC that uses it (config pull or ingest);
- a request naming another PC (header, event host, decision_stats.host) is refused
  with 403, counted on the token and audited; nothing of it is stored;
- events and decision stats are stored under the token's PC, not the payload's;
- old endpoint tokens become "shared": they keep working, list their PCs, and are
  refused once the tenant turns on "Tolak token bersama (lama)";
- web (browser extension) tokens are not bound;
- bulk create, the token card in Pengaturan > Koneksi, Panduan, agent header.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra53_token_per_pc.py
"""
from __future__ import annotations

import hashlib
import os
import time
try:  # CAKRA-57: temp dirs removed on exit
    from _pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra53-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import (auth, dlp, dlp_policy, dlp_token_bind, events,  # noqa: E402
                         secure_audit, siem, soar, tenancy)

ROOT = Path(__file__).resolve().parents[3]
UI = ROOT / "server" / "web" / "templates" / "ui"
PW = "Rahasia#2026x"
client = TestClient(webapp.app)


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    for mod in (siem, soar, dlp):
        mod.init_db()
    auth.ensure_superadmin()
    for t in ("acme", "lama", "lain", "bulk"):
        tenancy.create_tenant(t)


def _head(role: str, tenant: str = "default") -> dict:
    name = "%s-c53-%s" % (role, tenant)
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant=tenant)
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username(name))["token"]}


def _hex(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _event(n: str, host: str | None = "PC-A", **over) -> dict:
    ev = {"channel": "endpoint", "user": "budi", "policy": "ENDPOINT-PII", "action": "report",
          "severity": "high", "data_class": "PII", "destination": "E:\\",
          "path": "C:\\Data\\f-%s.xlsx" % n, "event_id": _hex("c53-" + n + str(time.time())),
          "content_sha256": _hex("c53c-" + n), "activity": "removable", "score": 0.97,
          "strength": "strong", "reason_codes": ["PASS_STRONG"],
          "checks": {"data": "nik", "valid": True, "context": True, "not_sample": True},
          "pipeline_version": "2", "audit": False}
    if host is not None:
        ev["host"] = host
    ev.update(over)
    return ev


def _stats(start: float, host: str | None = None) -> dict:
    st = {"window_start": start, "window_end": start + 300, "counts": {"NO_CONTEXT": 3},
          "samples": []}
    if host is not None:
        st["host"] = host
    return st


def _tok(tid: int) -> dict:
    return next(t for t in dlp.list_ingest_tokens() if t["id"] == tid)


def _audits(action: str) -> list[str]:
    with events.db() as c:
        return [r["detail"] for r in c.execute("SELECT detail FROM audit WHERE action=?", (action,))]


def _stats_hosts(tenant: str = "default") -> set[str]:
    with events.db() as c:
        return {r["host"] for r in c.execute(
            "SELECT host FROM dlp_decision_stats WHERE tenant_id=?", (tenant,))}


def _event_hosts(path_part: str) -> list[str]:
    with events.db() as c:
        return [r["host"] for r in c.execute(
            "SELECT host FROM siem_events WHERE raw_json LIKE ?", ("%" + path_part + "%",))]


def _ingest(token: str, body: dict, host: str = ""):
    h = {"X-DLP-Token": token}
    if host:
        h["X-Cakra-Host"] = host
    return client.post("/api/dlp/ingest", json=body, headers=h)


def _reset_throttles() -> None:
    dlp_token_bind._AUDITED.clear()
    dlp_token_bind._SEEN.clear()


# ── per-PC tokens ────────────────────────────────────────────────────────────
def test_named_token_is_bound_and_mismatch_refused_and_audited() -> None:
    _reset_throttles()
    made = dlp.create_ingest_token("endpoint", "", host="PC-A")
    assert made["bound_host"] == "PC-A"
    t = _tok(made["id"])
    assert t["binding"] == "pc" and t["bound_host"] == "PC-A" and t["name"] == "PC-A", t
    r = _ingest(made["token"], {"events": [_event("n1")]}, host="PC-A")
    assert r.status_code == 200 and r.json()["accepted"] == 1, r.text
    # another PC in the header
    r = _ingest(made["token"], {"events": [_event("n2", host=None)]}, host="PC-B")
    assert r.status_code == 403 and "PC-A" in r.text and "PC-B" in r.text, r.text
    # another PC in one event of the batch: the whole batch is refused
    r = _ingest(made["token"], {"events": [_event("n3"), _event("n4", host="PC-C")]})
    assert r.status_code == 403, r.text
    assert not _event_hosts("f-n3") and not _event_hosts("f-n4"), "refused batch stored nothing"
    t = _tok(made["id"])
    assert t["mismatch_count"] == 2 and t["last_mismatch_host"] == "PC-C", t
    au = _audits("DLP_TOKEN_HOST_MISMATCH")
    assert any("#%d" % made["id"] in a and "PC-B" in a for a in au), au
    assert any("#%d" % made["id"] in a and "PC-C" in a for a in au), au
    # a repeat within 5 minutes is counted but not audited again
    n = len(au)
    _ingest(made["token"], {"events": [_event("n5", host=None)]}, host="PC-B")
    assert len(_audits("DLP_TOKEN_HOST_MISMATCH")) == n
    assert _tok(made["id"])["mismatch_count"] == 3


def test_name_compare_ignores_case_and_domain() -> None:
    made = dlp.create_ingest_token("endpoint", "", host="pc-keu-01")
    r = _ingest(made["token"], {"events": [_event("c1", host="PC-KEU-01.kantor.local")]},
                host="PC-KEU-01")
    assert r.status_code == 200 and r.json()["accepted"] == 1, r.text


def test_bad_pc_name_refused_on_create() -> None:
    try:
        dlp.create_ingest_token("endpoint", "", host="<>!")
        raise AssertionError("expected ValueError")
    except ValueError as e:
        assert "Nama PC" in str(e)
    r = client.post("/api/dlp/tokens", headers=_head("operator"),
                    json={"channel": "endpoint", "host": "   "})
    assert r.status_code == 200 and r.json()["bound_host"] == "", r.text


def test_pinned_on_first_use_by_config_pull() -> None:
    _reset_throttles()
    made = dlp.create_ingest_token("endpoint", "baru")
    assert _tok(made["id"])["bound_host"] in (None, "")
    h = {"X-DLP-Token": made["token"], "X-Cakra-Host": "WS-PIN-01",
         "X-Cakra-Agent-Version": "2.6.0", "X-Cakra-Policy-Version": "0"}
    r = client.get("/api/dlp/agent/config", headers=h)
    assert r.status_code == 200, r.text
    assert _tok(made["id"])["bound_host"] == "WS-PIN-01"
    assert any("#%d WS-PIN-01" % made["id"] in a for a in _audits("DLP_TOKEN_PIN"))
    # policy fetch from another PC with the same token is refused
    r = client.get("/api/dlp/agent/config", headers={**h, "X-Cakra-Host": "WS-PIN-02"})
    assert r.status_code == 403, r.text
    hosts = {x["host"] for x in dlp_policy.fleet("default")["hosts"]}
    assert "WS-PIN-01" in hosts and "WS-PIN-02" not in hosts, hosts
    # a pull without a host header is still served and recorded for the token's PC
    r = client.get("/api/dlp/agent/config", headers={"X-DLP-Token": made["token"]})
    assert r.status_code == 200
    # ingest from another PC is refused, the pinned one works
    assert _ingest(made["token"], {"events": [_event("p1", host="WS-PIN-02")]}).status_code == 403
    assert _ingest(made["token"], {"events": [_event("p2", host="WS-PIN-01")]}).status_code == 200


def test_pinned_on_first_use_by_ingest_event_host() -> None:
    made = dlp.create_ingest_token("endpoint", "baru2")
    r = _ingest(made["token"], {"events": [_event("e1", host="WS-EV-01")]})
    assert r.status_code == 200, r.text
    assert _tok(made["id"])["bound_host"] == "WS-EV-01"
    assert _ingest(made["token"], {"events": [_event("e2", host="WS-EV-02")]}).status_code == 403


def test_unbound_token_without_any_host_is_not_pinned() -> None:
    made = dlp.create_ingest_token("endpoint", "tanpa-host")
    r = _ingest(made["token"], {"events": [_event("u1", host=None)]})
    assert r.status_code == 200, r.text
    assert _tok(made["id"])["bound_host"] in (None, "")


def test_events_and_stats_stored_under_the_token_pc() -> None:
    made = dlp.create_ingest_token("endpoint", "", host="WS-STAT-01", tenant="acme")
    now = time.time()
    # events without a host and stats without a host get the token's PC
    r = _ingest(made["token"], {"events": [_event("s1", host=None)],
                                "decision_stats": _stats(now - 900)})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["decision_stats"]["stored"] and j["decision_stats"]["host"] == "WS-STAT-01", j
    assert _event_hosts("f-s1") == ["WS-STAT-01"], _event_hosts("f-s1")
    # the same name in another spelling is stored under the token's spelling
    r = _ingest(made["token"], {"decision_stats": _stats(now - 600, host="ws-stat-01")})
    assert r.status_code == 200 and r.json()["decision_stats"]["host"] == "WS-STAT-01", r.text
    # stats claiming another PC: refused, nothing stored for that PC
    r = _ingest(made["token"], {"decision_stats": _stats(now - 300, host="WS-BOSS")})
    assert r.status_code == 403, r.text
    assert _stats_hosts("acme") == {"WS-STAT-01"}, _stats_hosts("acme")
    rs = client.get("/api/dlp/reasons?period=24h", headers=_head("auditor", "acme")).json()
    assert rs["drops"]["hosts"] == 1, rs


# ── old shared tokens ───────────────────────────────────────────────────────
def test_upgrade_marks_old_endpoint_tokens_shared() -> None:
    _reset_throttles()
    ep = dlp.create_ingest_token("endpoint", "lama-ep", tenant="lama")
    web = dlp.create_ingest_token("web", "lama-web", tenant="lama", shared=True)
    with events.db() as c:
        for col in ("shared", "bound_host", "bound_at", "last_host", "mismatch_count",
                    "last_mismatch_host", "last_mismatch_at"):
            c.execute("ALTER TABLE dlp_ingest_tokens DROP COLUMN %s" % col)
    dlp.init_db()
    dlp.init_db()  # idempotent
    toks = {t["id"]: t for t in dlp.list_ingest_tokens("lama")}
    assert toks[ep["id"]]["binding"] == "shared" and toks[ep["id"]]["shared"] == 1
    assert toks[web["id"]]["binding"] == "nodept" and toks[web["id"]]["shared"] == 0
    # new endpoint tokens after the upgrade are per PC
    assert dlp.create_ingest_token("endpoint", "baru", tenant="lama")["id"] not in toks
    assert dlp.list_ingest_tokens("lama")[0]["binding"] == "pc"
    # the old token keeps working for many PCs, which are listed
    now = time.time()
    for i, pc in enumerate(("WS-L1", "WS-L2", "WS-L3")):
        r = _ingest(ep["token"], {"events": [_event("l%d" % i, host=pc)],
                                  "decision_stats": _stats(now - 3000 + i * 400, host=pc)}, host=pc)
        assert r.status_code == 200 and r.json()["decision_stats"]["host"] == pc, r.text
    t = next(x for x in dlp.list_ingest_tokens("lama") if x["id"] == ep["id"])
    assert t["host_count"] == 3 and {h["host"] for h in t["hosts"]} == {"WS-L1", "WS-L2", "WS-L3"}, t
    assert t["mismatch_count"] == 0
    # admin turns on "refuse shared": old token refused (ingest and config), new one works
    ad = _head("admin", "lama")
    assert client.get("/api/dlp/tokens/shared-policy", headers=ad).json()["refuse_shared"] is False
    r = client.put("/api/dlp/tokens/shared-policy", headers=ad, json={"refuse_shared": True})
    assert r.status_code == 200 and r.json()["refuse_shared"], r.text
    assert client.put("/api/dlp/tokens/shared-policy", headers=_head("operator", "lama"),
                      json={"refuse_shared": False}).status_code == 403
    r = _ingest(ep["token"], {"events": [_event("l9", host="WS-L1")]}, host="WS-L1")
    assert r.status_code == 403 and "Token bersama" in r.text, r.text
    assert client.get("/api/dlp/agent/config",
                      headers={"X-DLP-Token": ep["token"]}).status_code == 403
    assert any("#%d" % ep["id"] in a for a in _audits("DLP_TOKEN_SHARED_REFUSED"))
    assert _ingest(web["token"], {"events": [{"channel": "web", "user": "budi", "url": "https://x.example/u",
                                              "host": "WS-L1"}]}).status_code == 200
    # other tenants are not affected
    other = dlp.create_ingest_token("endpoint", "x", tenant="lain", shared=True)
    assert _ingest(other["token"], {"events": [_event("o1", host="WS-O")]}).status_code == 200
    client.put("/api/dlp/tokens/shared-policy", headers=ad, json={"refuse_shared": False})
    assert _ingest(ep["token"], {"events": [_event("l10", host="WS-L2")]}).status_code == 200


def test_web_token_is_not_bound() -> None:
    made = dlp.create_ingest_token("web", "ekstensi", host="PC-IGNORED", shared=True)
    assert made["bound_host"] == ""
    t = _tok(made["id"])
    assert t["binding"] == "nodept" and not t["bound_host"]
    for pc in ("WS-W1", "WS-W2"):
        r = _ingest(made["token"], {"events": [{"channel": "web", "user": "budi",
                                                "url": "https://y.example/%s" % pc, "host": pc}]}, host=pc)
        assert r.status_code == 200, r.text
    assert dlp_token_bind.binding(_tok(made["id"])) == "nodept"


def test_panel_ingest_is_not_bound() -> None:
    r = client.post("/api/dlp/ingest", headers=_head("operator"),
                    json={"channel": "endpoint", "events": [_event("pn1", host="WS-P1"),
                                                            _event("pn2", host="WS-P2")]})
    assert r.status_code == 200, r.text


def test_revoke_forgets_seen_pcs() -> None:
    made = dlp.create_ingest_token("endpoint", "x", shared=True)
    _ingest(made["token"], {"events": [_event("rv1", host="WS-R1")]})
    assert dlp_token_bind.hosts_of([made["id"]])
    assert client.delete("/api/dlp/tokens/%d" % made["id"], headers=_head("operator")).status_code == 200
    assert not dlp_token_bind.hosts_of([made["id"]])


# ── bulk create ─────────────────────────────────────────────────────────────
def test_bulk_create_one_token_per_pc() -> None:
    op = _head("operator", "bulk")
    csv = "nama pc,lokasi\nPC-1,lantai 1\npc-1,dobel\n\"PC-2\";x\n\nPC 3\n"
    r = client.post("/api/dlp/tokens/bulk", headers=op, json={"hosts": csv, "note": "lantai 1"})
    assert r.status_code == 200, r.text
    j = r.json()
    assert [t["host"] for t in j["tokens"]] == ["PC-1", "PC-2", "PC3"], j
    assert len({t["token"] for t in j["tokens"]}) == 3
    toks = {t["bound_host"]: t for t in dlp.list_ingest_tokens("bulk")}
    assert set(toks) == {"PC-1", "PC-2", "PC3"} and all(t["binding"] == "pc" for t in toks.values())
    assert all(t["tenant_id"] == "bulk" for t in toks.values())
    # each token works for its own PC only
    tok1 = j["tokens"][0]["token"]
    assert _ingest(tok1, {"events": [_event("b1", host="PC-1")]}).status_code == 200
    assert _ingest(tok1, {"events": [_event("b2", host="PC-2")]}).status_code == 403
    # again for PC-1: allowed, but flagged
    r = client.post("/api/dlp/tokens/bulk", headers=op, json={"hosts": ["PC-1", "PC-9"]})
    assert [t["already_had_token"] for t in r.json()["tokens"]] == [True, False], r.text
    assert client.post("/api/dlp/tokens/bulk", headers=op, json={"hosts": " \n "}).status_code == 400
    many = "\n".join("PC-%d" % i for i in range(dlp_token_bind.BULK_MAX + 1))
    assert client.post("/api/dlp/tokens/bulk", headers=op, json={"hosts": many}).status_code == 400
    assert client.post("/api/dlp/tokens/bulk", headers=_head("auditor", "bulk"),
                       json={"hosts": "PC-X"}).status_code == 403
    assert client.post("/api/dlp/tokens/bulk", json={"hosts": "PC-X"}).status_code == 401


def test_token_list_shows_pc_and_last_seen() -> None:
    made = dlp.create_ingest_token("endpoint", "", host="WS-LIST")
    _reset_throttles()
    _ingest(made["token"], {"events": [_event("ls1", host="WS-LIST")]})
    r = client.get("/api/dlp/tokens", headers=_head("auditor"))
    t = next(x for x in r.json()["tokens"] if x["id"] == made["id"])
    assert t["bound_host"] == "WS-LIST" and t["last_used"] and t["host_count"] == 1, t
    assert t["hosts"][0]["last_seen"], t
    assert "token_hash" not in t


# ── UI, docs, agent ─────────────────────────────────────────────────────────
def test_token_card_in_pengaturan() -> None:
    html = with_scripts(client.get("/pengaturan.html", headers=_head("admin")).text)
    for need in ('id="tok-hosts"', 'id="tok-csv"', "/api/dlp/tokens/bulk", "/api/dlp/tokens/shared-policy",
                 "Ganti per PC", "Bersama (lama)", "Tolak token bersama (lama)", "Unduh CSV token",
                 "<th>PC</th>", "<th>Ditolak</th>", "Satu token untuk satu PC", "Cakra.confirm"):
        assert need in html, need
    script = page_script("pengaturan")
    for bad in ("confirm(", "alert(", "prompt("):
        assert all(seg.endswith(("Cakra.", ".")) for seg in script.split(bad)[:-1]), bad


def test_panduan_and_docs_say_one_token_per_pc() -> None:
    g = page_source(UI / "panduan.html")
    assert "satu token untuk satu pc" in g.lower(), "panduan"
    assert "Ganti per PC" in g and "Tolak token bersama (lama)" in g
    assert "tokens/bulk" in (ROOT / "docs" / "DLP-INTEGRASI.md").read_text()
    rb = (ROOT / "agent" / "windows" / "RUNBOOK-NEW-ENDPOINT.md").read_text()
    assert "satu token untuk satu pc" in rb.lower()


def test_windows_agent_sends_its_pc_name() -> None:
    ps = (ROOT / "agent" / "windows" / "CakraDlpAgent.ps1").read_text()
    assert '$req.Headers.Add("X-Cakra-Host"' in ps
    setup = (ROOT / "agent" / "windows" / "Setup-NewEndpoint.ps1").read_text()
    assert "one token per PC" in setup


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
