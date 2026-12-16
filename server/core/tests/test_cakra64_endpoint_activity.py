"""CAKRA-64: endpoint activity (visibility events) shipped by the PC agent.

- POST /api/dlp/activity/ingest takes only an endpoint X-DLP-Token; a per-PC token
  pins and decides the PC, a request naming another PC is refused as a whole;
- idempotent on event_id (repeats count as duplicates), one bad event is rejected
  alone, batch and body size and the per-token rate are limited;
- PII: e-mail and long digit runs are masked, `extra` keeps known keys only,
  clipboard events never carry text;
- retention per tenant (default 90 days), purge in batches, audited setting;
- panel list with filters (PC, user, type, group, time, text) and paging, facets,
  tenant separation, CSV export (case roles only, audited, formula-safe);
- the page: own template + page script, menu entry, no inline code.

All data here is synthetic.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra64_endpoint_activity.py
"""
from __future__ import annotations

import csv
import io
import os
import time
import uuid
try:  # CAKRA-57: temp dirs removed on exit
    from _pagesrc import page_source  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import page_source  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra64-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import (auth, dlp, endpoint_activity as act, events,  # noqa: E402
                         secure_audit, siem, soar, tenancy)

ROOT = Path(__file__).resolve().parents[3]
PW = "Rahasia#2026x"
URL = "/api/dlp/activity/ingest"
client = TestClient(webapp.app)


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    for mod in (siem, soar, dlp, act):
        mod.init_db()
    auth.ensure_superadmin()
    for t in ("acme", "beta"):
        tenancy.create_tenant(t)


def _head(role: str, tenant: str = "default") -> dict:
    name = "%s-c64-%s" % (role, tenant)
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant=tenant)
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username(name))["token"]}


def _token(host: str = "", tenant: str = "default", channel: str = "endpoint") -> str:
    return dlp.create_ingest_token(channel, "c64-%s" % uuid.uuid4().hex[:6], host=host,
                                   tenant=tenant)["token"]


def _ev(etype: str = "process.start", ts: float | None = None, **over) -> dict:
    ev = {"event_id": uuid.uuid4().hex, "ts": ts or time.time() - 60, "event_type": etype,
          "host": "PC-A", "user": "PC-A\\budi", "session_id": "1", "pid": 4242, "ppid": 4,
          "process_name": "notepad.exe", "process_path": "C:\\Windows\\notepad.exe",
          "path": "C:\\Windows\\notepad.exe", "source": "process", "severity": "info",
          "size": 0, "detail": "", "raw": {"create_time": 1.5, "duration": 0.0,
                                           "publisher": "Microsoft"}}
    ev.update(over)
    return ev


def _send(tok: str, evs, host: str = "PC-A"):
    head = {"X-DLP-Token": tok}
    if host:
        head["X-Cakra-Host"] = host
    return client.post(URL, json={"events": evs}, headers=head)


def _count(tenant: str = "default", **where) -> int:
    sql = "SELECT COUNT(*) FROM endpoint_activity WHERE tenant_id=?"
    args = [tenant]
    for k, v in where.items():
        sql += " AND %s=?" % k
        args.append(v)
    with events.db() as c:
        return c.execute(sql, args).fetchone()[0]


def _audit(action: str):
    with events.db() as c:
        r = c.execute("SELECT * FROM audit WHERE action=? ORDER BY id DESC LIMIT 1",
                      (action,)).fetchone()
    return dict(r) if r else None


# ── auth ──────────────────────────────────────────────────────────────────
def test_needs_an_endpoint_token() -> None:
    assert client.post(URL, json={"events": [_ev()]}).status_code == 401
    assert _send("cdlp_" + "x" * 40, [_ev()]).status_code == 401
    # a panel session is not enough: only agents send activity
    r = client.post(URL, json={"events": [_ev()]}, headers=_head("superadmin"))
    assert r.status_code == 401, r.text
    email = dlp.create_ingest_token("email", "c64-mail", allow_legacy=True)["token"]
    assert _send(email, [_ev()]).status_code == 403
    revoked = dlp.create_ingest_token("endpoint", "c64-rev", host="PC-R")
    dlp.revoke_ingest_token(revoked["id"], "admin", "default")
    assert _send(revoked["token"], [_ev(host="PC-R")], host="PC-R").status_code == 401


def test_bound_token_decides_the_pc() -> None:
    tok = _token(host="PC-BIND")
    e1 = _ev(host="pc-bind.corp.local")
    r = _send(tok, [e1], host="PC-BIND")
    assert r.status_code == 200 and r.json()["accepted"] == 1, r.text
    assert r.json()["host"] == "PC-BIND"
    assert _count(event_id=e1["event_id"], host="PC-BIND") == 1
    # another PC named in the header or in one event: the whole batch is refused
    e2, e3 = _ev(host="PC-BIND"), _ev(host="PC-OTHER")
    assert _send(tok, [e2, e3], host="PC-BIND").status_code == 403
    assert _send(tok, [_ev(host="PC-BIND")], host="PC-OTHER").status_code == 403
    assert _count(event_id=e2["event_id"]) == 0
    # an event without host gets the token's PC
    e4 = _ev()
    e4.pop("host")
    assert _send(tok, [e4], host="").status_code == 200
    assert _count(event_id=e4["event_id"], host="PC-BIND") == 1


def test_unbound_token_pins_to_first_pc() -> None:
    tok = _token()
    assert _send(tok, [_ev(host="PC-PIN")], host="PC-PIN").status_code == 200
    assert _send(tok, [_ev(host="PC-NOPE")], host="PC-NOPE").status_code == 403


def test_shared_token_refused_when_tenant_says_so() -> None:
    made = dlp.create_ingest_token("endpoint", "c64-shared", tenant="beta", host="PC-S")
    with events.db() as c:
        c.execute("UPDATE dlp_ingest_tokens SET shared=1, bound_host=NULL WHERE id=?", (made["id"],))
    e = _ev(host="PC-S1")
    assert _send(made["token"], [e], host="PC-S1").status_code == 200
    assert _count("beta", event_id=e["event_id"], host="PC-S1") == 1  # shared: payload's PC
    from server.core import dlp_token_bind
    dlp_token_bind.set_refuse_shared("beta", True, "admin")
    assert _send(made["token"], [_ev(host="PC-S1")], host="PC-S1").status_code == 403
    dlp_token_bind.set_refuse_shared("beta", False, "admin")


# ── idempotency, validation, limits ───────────────────────────────────────
def test_idempotent_on_event_id() -> None:
    tok = _token(host="PC-IDEM")
    evs = [_ev(host="PC-IDEM") for _ in range(3)]
    first = _send(tok, evs, host="PC-IDEM").json()
    assert (first["accepted"], first["duplicates"]) == (3, 0), first
    again = _send(tok, evs + [evs[0]], host="PC-IDEM").json()
    assert (again["accepted"], again["duplicates"], again["rejected"]) == (0, 4, []), again
    for e in evs:
        assert _count(event_id=e["event_id"]) == 1


def test_bad_events_are_rejected_one_by_one() -> None:
    tok = _token(host="PC-VAL")
    good = _ev(host="PC-VAL")
    bad = [_ev(host="PC-VAL", event_id="short"), _ev(host="PC-VAL", event_type="DROP TABLE"),
           _ev(host="PC-VAL", ts="kemarin"), _ev(host="PC-VAL", ts=time.time() + 3 * 86400),
           _ev(host="PC-VAL", ts=12345), "bukan objek"]
    r = _send(tok, [good] + bad, host="PC-VAL").json()
    assert r["accepted"] == 1 and len(r["rejected"]) == len(bad), r
    assert [x["index"] for x in r["rejected"]] == list(range(1, len(bad) + 1))
    # whole-request errors
    head = {"X-DLP-Token": tok, "X-Cakra-Host": "PC-VAL"}
    assert client.post(URL, json={"events": []}, headers=head).status_code == 400
    assert client.post(URL, json=[good], headers=head).status_code == 400
    assert client.post(URL, content=b"{nope", headers=head).status_code == 400
    many = [_ev(host="PC-VAL") for _ in range(act.MAX_BATCH + 1)]
    assert client.post(URL, json={"events": many}, headers=head).status_code == 400
    # odd values are normalised, not refused
    odd = _ev(host="PC-VAL", severity="DOOM", sha256="xyz", pid="abc", size=-5,
              event_type="File.Modify")
    assert _send(tok, [odd], host="PC-VAL").json()["accepted"] == 1
    with events.db() as c:
        row = dict(c.execute("SELECT * FROM endpoint_activity WHERE event_id=?",
                             (odd["event_id"],)).fetchone())
    assert (row["severity"], row["sha256"], row["pid"], row["size"], row["event_type"]) == \
        ("info", None, None, 0, "file.modify"), row


def test_body_size_limit() -> None:
    tok = _token(host="PC-BIG")
    big = [_ev(host="PC-BIG", detail="x" * 5000, path="C:\\" + "a" * 5000) for _ in range(250)]
    r = _send(tok, big, host="PC-BIG")
    assert r.status_code == 413, (r.status_code, r.text[:200])


def test_rate_limit_per_token() -> None:
    tok = _token(host="PC-RATE")
    os.environ["ACTIVITY_INGEST_RPM"] = "3"
    try:
        codes = [_send(tok, [_ev(host="PC-RATE")], host="PC-RATE").status_code for _ in range(4)]
        assert codes == [200, 200, 200, 429], codes
        r = _send(tok, [_ev(host="PC-RATE")], host="PC-RATE")
        assert r.status_code == 429 and int(r.headers["Retry-After"]) >= 1
        other = _token(host="PC-RATE2")  # another token has its own budget
        assert _send(other, [_ev(host="PC-RATE2")], host="PC-RATE2").status_code == 200
    finally:
        os.environ.pop("ACTIVITY_INGEST_RPM", None)
    os.environ["ACTIVITY_INGEST_EVENTS_PM"] = "5"
    try:
        tok2 = _token(host="PC-RATE3")
        evs = [_ev(host="PC-RATE3") for _ in range(6)]
        assert _send(tok2, evs, host="PC-RATE3").status_code == 429
        assert _count(host="PC-RATE3") == 0
    finally:
        os.environ.pop("ACTIVITY_INGEST_EVENTS_PM", None)


# ── PII ───────────────────────────────────────────────────────────────────
def test_pii_is_masked_and_extra_whitelisted() -> None:
    tok = _token(host="PC-PII")
    e = _ev("file.create", host="PC-PII", path="C:\\Users\\budi\\KTP 3201234567890123.pdf",
            destination="kirim ke budi.santoso@contoh.go.id", source="watch",
            raw={"mtime_ns": 1, "origin": "watchdog", "secret_blob": "isi rahasia",
                 "title": "Surat untuk 081234567890"})
    c = _ev("clipboard.change", host="PC-PII", source="clipboard",
            detail="password=Rahasia123 nomor 3201234567890123", raw={"text": "isi clipboard",
                                                                      "text_chars": 12})
    c2 = _ev("clipboard.change", host="PC-PII", source="clipboard",
             detail="formats=CF_UNICODETEXT files=0 image=False", sha256="a" * 64)
    r = _send(tok, [e, c, c2], host="PC-PII").json()
    assert r["accepted"] == 3, r
    with events.db() as db:
        rows = {x["event_id"]: dict(x) for x in db.execute(
            "SELECT * FROM endpoint_activity WHERE host='PC-PII'")}
    fe = rows[e["event_id"]]
    assert "3201234567890123" not in fe["path"] and "32************23" in fe["path"], fe["path"]
    assert "budi.santoso@" not in fe["destination"] and "b***@contoh.go.id" in fe["destination"]
    assert "secret_blob" not in fe["extra_json"] and "081234567890" not in fe["extra_json"]
    assert '"origin":"watchdog"' in fe["extra_json"]
    ce = rows[c["event_id"]]
    assert ce["detail"] is None and "isi clipboard" not in (ce["extra_json"] or "")
    assert '"text_chars":12' in ce["extra_json"]
    assert rows[c2["event_id"]]["detail"] == "formats=CF_UNICODETEXT files=0 image=False"
    # CAKRA-71: no hash of the clipboard text (a short NIK/PIN is recoverable from it)
    assert not rows[c2["event_id"]]["sha256"], rows[c2["event_id"]]


# ── retention ─────────────────────────────────────────────────────────────
def test_retention_setting_and_purge() -> None:
    s = client.get("/api/dlp/activity/settings", headers=_head("auditor")).json()
    assert s["retention_days"] == 90
    assert client.put("/api/dlp/activity/settings", json={"retention_days": 30},
                      headers=_head("operator")).status_code == 403
    assert client.put("/api/dlp/activity/settings", json={"retention_days": 3},
                      headers=_head("admin")).status_code == 400
    r = client.put("/api/dlp/activity/settings", json={"retention_days": 30},
                   headers=_head("admin", "acme"))
    assert r.status_code == 200 and r.json()["retention_days"] == 30
    assert "acme 90 -> 30" in _audit("ENDPOINT_ACTIVITY_RETENTION")["detail"]
    assert act.retention_days("default") == 90  # per tenant
    now = time.time()
    tok_acme, tok_def = _token("PC-RET", "acme"), _token("PC-RET", "default")
    old40 = [_ev(host="PC-RET", ts=now - 40 * 86400) for _ in range(3)]
    old100 = _ev(host="PC-RET", ts=now - 100 * 86400)
    fresh = _ev(host="PC-RET")
    assert _send(tok_acme, old40 + [fresh], host="PC-RET").json()["accepted"] == 4
    assert _send(tok_def, [old100, _ev(host="PC-RET", ts=now - 40 * 86400)],
                 host="PC-RET").json()["accepted"] == 2
    old_batch = act.PURGE_BATCH
    act.PURGE_BATCH = 2  # batches: deletes run in several small transactions
    try:
        assert act.purge(now=now, force=True) == 4
    finally:
        act.PURGE_BATCH = old_batch
    assert _count("acme", host="PC-RET") == 1  # 30 days: the 40-day-old ones are gone
    assert _count("default", host="PC-RET") == 1  # 90 days: only the 100-day-old one
    assert act.purge(now=now) == 0  # throttled: once an hour
    assert _audit("ENDPOINT_ACTIVITY_PURGE")


# ── panel ─────────────────────────────────────────────────────────────────
def _seed_panel() -> float:
    now = time.time()
    a, b = _token("PC-F1"), _token("PC-F2")
    _send(a, [_ev("process.start", now - 100, host="PC-F1", user="F\\ani", process_name="chrome.exe"),
              _ev("file.modify", now - 200, host="PC-F1", user="F\\ani", path="D:\\Laporan\\q4_100%.xlsx",
                  process_name=""),
              _ev("usb.connect", now - 3 * 86400, host="PC-F1", user="F\\ani", path="E:",
                  process_name="", detail="FLASH")], host="PC-F1")
    _send(b, [_ev("file.delete", now - 300, host="PC-F2", user="F\\bob", path="C:\\tmp\\x.txt",
                  process_name=""),
              _ev("user.idle", now - 400, host="PC-F2", user="F\\bob", process_name="")], host="PC-F2")
    beta = _token("PC-F1", "beta")
    _send(beta, [_ev("file.modify", now - 50, host="PC-F1", user="F\\ani", process_name="")],
          host="PC-F1")
    return now


def test_filters_paging_and_tenants() -> None:
    now = _seed_panel()
    h = _head("auditor")

    def q(**params):
        r = client.get("/api/dlp/activity", params=params, headers=h)
        assert r.status_code == 200, r.text
        return r.json()
    assert {e["event_type"] for e in q(host="PC-F1")["events"]} == \
        {"process.start", "file.modify", "usb.connect"}
    assert {e["host"] for e in q(user="F\\bob")["events"]} == {"PC-F2"}
    assert [e["event_type"] for e in q(type="usb.connect", host="pc-f1")["events"]] == ["usb.connect"]
    assert {e["event_type"] for e in q(type="file.*", host="PC-F2")["events"]} == {"file.delete"}
    assert {e["event_type"] for e in q(type="file", host="PC-F1")["events"]} == {"file.modify"}
    assert len(q(host="PC-F1", since=str(now - 86400))["events"]) == 2
    assert len(q(host="PC-F1", until=str(now - 86400))["events"]) == 1
    assert [e["process_name"] for e in q(q="chrome")["events"]] == ["chrome.exe"]
    assert len(q(q="q4_100%")["events"]) == 1 and len(q(q="100%x")["events"]) == 0
    assert client.get("/api/dlp/activity", params={"since": "kemarin"}, headers=h).status_code == 400
    p1 = q(host="PC-F1", limit=2)
    assert len(p1["events"]) == 2 and p1["has_more"] is True
    p2 = q(host="PC-F1", limit=2, offset=2)
    assert len(p2["events"]) == 1 and p2["has_more"] is False
    assert p1["events"][0]["ts"] >= p1["events"][1]["ts"] >= p2["events"][0]["ts"]
    # tenant separation: beta sees only its own event; default does not see beta's
    beta = client.get("/api/dlp/activity", params={"host": "PC-F1"}, headers=_head("auditor", "beta"))
    assert [e["tenant_id"] for e in beta.json()["events"]] == ["beta"]
    assert all(e["tenant_id"] == "default" for e in q(host="PC-F1")["events"])
    assert client.get("/api/dlp/activity", params={"tenant": "beta"}, headers=h).status_code == 403
    assert client.get("/api/dlp/activity", headers=_head("user")).status_code == 403
    f = client.get("/api/dlp/activity/facets", headers=h).json()
    assert {"PC-F1", "PC-F2"} <= set(f["hosts"]) and "F\\bob" in f["users"]
    assert "usb.connect" in f["types"] and f["last_24h"].get("file", 0) >= 2


def test_csv_export_is_audited_and_safe() -> None:
    tok = _token("PC-CSV")
    _send(tok, [_ev("file.create", host="PC-CSV", path="=HYPERLINK(\"http://x\")", process_name="")],
          host="PC-CSV")
    assert client.get("/api/dlp/activity/export", headers=_head("auditor")).status_code == 403
    r = client.get("/api/dlp/activity/export", params={"host": "PC-CSV"}, headers=_head("investigator"))
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    rows = list(csv.reader(io.StringIO(r.text.lstrip("\ufeff"))))
    assert rows[0] == list(act.CSV_COLUMNS) and len(rows) == 2
    assert rows[1][rows[0].index("path")].startswith("'=")
    a = _audit("ENDPOINT_ACTIVITY_EXPORT")
    assert a["actor"] == "investigator-c64-default" and "1 baris" in a["detail"] \
        and "host=PC-CSV" in a["detail"], a


# ── page ──────────────────────────────────────────────────────────────────
def test_page_menu_and_csp() -> None:
    for url in ("/aktivitas", "/aktivitas.html"):
        r = client.get(url, headers=_head("auditor"), follow_redirects=False)
        assert r.status_code == 200 and "Aktivitas Endpoint" in r.text, url
        assert "script-src 'self'" in r.headers["content-security-policy"]
    r = client.get("/aktivitas", headers=_head("user"), follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/my"
    src = page_source("aktivitas")
    assert "/api/dlp/activity/export" in src and "CakraAct.allow(" in src
    garuda = (ROOT / "server" / "web" / "ui" / "assets" / "js" / "garuda.js").read_text()
    assert "href: 'aktivitas.html', label: 'Aktivitas Endpoint'" in garuda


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
