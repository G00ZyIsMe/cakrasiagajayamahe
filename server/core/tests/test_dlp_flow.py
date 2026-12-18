"""Data flow of DLP events: direction, origin, destination, file timeline (CAKRA-32).

Run from the project root:
    python3 -m server.core.tests.test_dlp_flow
"""
from __future__ import annotations

import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-dlp-flow-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import auth, dlp, dlp_flow, events, siem, soar  # noqa: E402

client = TestClient(webapp.app)  # no "with": startup workers are not needed
DOMAINS = "contoh.id,cabang.contoh.id"
HASH = "ab" * 32
_N = iter(range(10**6))


def _boot() -> None:
    for mod in (events, siem, soar, auth, dlp):
        mod.init_db()
    auth.ensure_superadmin()
    dlp.set_setting("internal_domains", DOMAINS)


def _tenant() -> str:
    return "t%d" % next(_N)


def _usb(**over) -> dict:
    """What agent 1.0.8 sends: no direction, origin or file hash."""
    return {"channel": "endpoint", "ts": time.time(), "host": "PC-01", "user": "budi",
            "policy": "USB", "action": "report", "severity": "high", "data_class": "PII",
            "destination": "E:", "destination_type": "removable", "path": "E:\\data\\gaji.xlsx",
            "bytes": 10, "confidence": 0.98, "validators": ["nik"], "match_count": 2,
            "evidence": "NIK ****01", "agent": "cakra-dlp/1.0.8", "agent_role": "user", **over}


def _mail(sender: str, recipient, **over) -> dict:
    return {"sender": sender, "recipient": recipient, "policy": "PII", "action": "report",
            "severity": "medium", "message_id": "m%d" % next(_N), **over}


def _one(channel: str, ev: dict, tenant: str = "") -> dict:
    """Store one event and read it back."""
    tenant = tenant or _tenant()
    out = dlp.ingest(channel, [ev], actor="test", tenant=tenant)
    assert out["accepted"] == 1, out
    return max(dlp_flow.search(tenant)["events"], key=lambda e: e["id"])


def test_old_agent_event_is_accepted_with_unknown_origin() -> None:
    e = _one("endpoint", _usb())
    assert (e["direction"], e["details"]["direction_source"]) == ("out", "server")
    assert (e["origin"], e["origin_type"], e["origin_derived"]) == (None, "unknown", False)
    assert (e["dest_type"], e["dest"], e["file_name"]) == ("removable", "E:", "gaji.xlsx")
    assert e["sha256"] is None


def test_endpoint_direction_per_destination() -> None:
    want = {"removable": "out", "cloud": "out", "network": "out", "print": "out",
            "clipboard": "internal", "local": "internal", "": "unknown", "aneh": "unknown"}
    for dest, direction in want.items():
        e = _one("endpoint", _usb(destination_type=dest))
        assert e["direction"] == direction, (dest, e["direction"])


def test_agent_direction_wins_and_nonsense_does_not() -> None:
    assert _one("endpoint", _usb(direction="inbound", destination_type="local"))["direction"] == "in"
    for bad in ("unknown", "sideways", {"a": 1}, ["out"], 5, True):
        assert _one("endpoint", _usb(direction=bad))["direction"] == "out", bad


def test_email_direction() -> None:
    cases = [
        ("budi@contoh.id", "x@gmail.com", "out"),
        ("budi@contoh.id", "ani@cabang.contoh.id", "internal"),
        ("Budi <BUDI@Contoh.ID>", "Ani <ani@contoh.id>", "internal"),
        ("x@gmail.com", "budi@contoh.id", "in"),
        ("x@gmail.com", "y@yahoo.com", "unknown"),
        ("budi", "x@gmail.com", "unknown"),
        ("budi@contoh.id", "", "unknown"),
        ("budi@contoh.id.jahat.com", "budi@contoh.id", "in"),
    ]
    for sender, to, want in cases:
        got = _one("email", _mail(sender, to))
        assert got["direction"] == want, (sender, to, got["direction"])
    inbound = _one("email", _mail("x@gmail.com", "budi@contoh.id"))
    assert (inbound["origin_type"], inbound["origin"]) == ("email", "x@gmail.com")


def test_one_outside_recipient_makes_it_outgoing() -> None:
    inside = ["u%d@contoh.id" % i for i in range(12)]
    for ev in (_mail("budi@contoh.id", ["x@gmail.com", "ani@contoh.id"]),
               _mail("budi@contoh.id", [*inside, "x@gmail.com"]),  # beyond the stored ten
               _mail("budi@contoh.id", "ani@contoh.id", cc="x@gmail.com")):
        assert _one("email", ev)["direction"] == "out", ev
        assert dlp._normalize("email", ev, time.time())["meta"]["external"] is True
    assert _one("email", _mail("budi@contoh.id", inside))["direction"] == "internal"


def test_email_direction_stays_unknown_without_domains() -> None:
    dlp.set_setting("internal_domains", "")
    try:
        assert _one("email", _mail("budi@contoh.id", "x@gmail.com"))["direction"] == "unknown"
    finally:
        dlp.set_setting("internal_domains", DOMAINS)


def test_web_direction() -> None:
    def web(**kw) -> dict:
        return _one("web", {"user": "budi", "host": "PC-01", "policy": "Web", "action": "report",
                            "url": "https://files.example.net/a", **kw})
    up = web(activity="Upload")
    assert (up["direction"], up["dest_type"], up["dest"]) == ("out", "web", "files.example.net")
    assert web(method="post")["direction"] == "out"
    down = web(activity="File Download")
    assert (down["direction"], down["origin"], down["origin_type"], down["dest"]) == (
        "in", "files.example.net", "web", "PC-01")
    assert web()["direction"] == "unknown"
    assert web(method="GET")["direction"] == "unknown"
    assert web(url="https://contoh.id/a", activity="upload")["direction"] == "internal"


def test_origin_and_destination_details_are_stored_and_searchable() -> None:
    t = _tenant()
    e = _one("endpoint", _usb(
        origin_type="network", origin_path="\\\\nas\\keuangan\\2026\\gaji.xlsx",
        origin_app="EXCEL.EXE", origin_url="https://nas.contoh.id/gaji",
        dest_device_serial="SN-123", dest_device_name="Kingston DT", sha256=HASH.upper()), t)
    assert (e["origin_type"], e["origin"]) == ("network", "\\\\nas\\keuangan\\2026")
    assert e["dest"] == "Kingston DT (SN SN-123)" and e["sha256"] == HASH
    assert e["details"]["origin_app"] == "EXCEL.EXE" and not e["origin_derived"]
    for kw in ({"origin": "KEUANGAN"}, {"dest": "sn-123"}, {"person": "pc-01"},
               {"person": "budi"}, {"direction": "out"}, {"origin_type": "network"},
               {"dest_type": "removable"}):
        assert dlp_flow.search(t, **kw)["total"] == 1, kw
    for kw in ({"origin": "lain"}, {"dest": "%"}, {"direction": "in"}, {"origin_type": "unknown"}):
        assert dlp_flow.search(t, **kw)["total"] == 0, kw
    for q in ("SN-123", "\\\\nas\\keuangan", "EXCEL.EXE"):  # SIEM search
        assert len(siem.search_events(q=q, tenant=t)) == 1, q
    cloud = _one("endpoint", _usb(destination_type="cloud", destination="C:\\Drive",
                                  dest_provider="Google Drive", dest_account="budi@gmail.com"))
    assert cloud["dest"] == "Google Drive (budi@gmail.com)"
    share = _one("endpoint", _usb(destination_type="network", dest_share="\\\\srv\\umum"))
    assert share["dest"] == "\\\\srv\\umum"


def test_lengths_and_types_are_limited() -> None:
    wild = {k: "x" * 50_000 for k in dlp_flow.TEXT_FIELDS}
    e = _one("endpoint", _usb(**wild, origin_type="x" * 5000, sha256="g" * 64))
    for key, limit in dlp_flow.TEXT_FIELDS.items():
        assert len(e["details"][key]) <= limit, key
    assert len(e["origin"]) <= 1024 and len(e["dest"]) <= 1024
    assert e["origin_type"] == "unknown" and e["sha256"] is None
    e = _one("endpoint", _usb(origin_path={"a": 1}, origin_app=["x"], origin_url=None,
                              dest_device_name=True, origin_type=7, sha256=12))
    assert e["origin"] is None and e["dest"] == "E:"
    e = _one("endpoint", _usb(origin_path="C:\\a\x00\nb\\gaji\u202excod.exe"))
    assert not set("\x00\n\u202e") & set(e["details"]["origin_path"])


def test_likely_origin_from_the_same_hash() -> None:
    t, now = _tenant(), time.time()
    local = _usb(ts=now - 600, destination_type="local", destination="D:\\Arsip",
                 path="D:\\Arsip\\gaji.xlsx", sha256=HASH)
    first = _one("endpoint", local, t)
    assert not first["origin_derived"] and first["origin"] is None
    e = _one("endpoint", _usb(ts=now, sha256=HASH), t)
    assert e["origin_derived"] and (e["origin_type"], e["origin"]) == ("local", "D:\\Arsip")
    assert e["details"]["likely_origin_path"] == "D:\\Arsip\\gaji.xlsx"
    assert "origin_path" not in e["details"], "a derived origin must not look reported"
    assert abs(e["details"]["likely_origin_ts"] - (now - 600)) < 2
    top = dlp_flow.search(t)["origins"]
    assert top[0]["name"] == "D:\\Arsip" and top[0]["derived"] == 1


def test_no_likely_origin_without_proof() -> None:
    t, now = _tenant(), time.time()
    seen = _usb(ts=now - 600, destination_type="local", path="D:\\Arsip\\gaji.xlsx")
    _one("endpoint", {**seen, "sha256": HASH}, t)
    others = {
        "no hash": _usb(), "other hash": _usb(sha256="cd" * 32, policy="USB-2"),
        "other host": _usb(sha256=HASH, host="PC-02"),
        "same place": _usb(sha256=HASH, path="D:\\ARSIP\\gaji.xlsx", policy="USB-3"),
        "earlier event": _usb(sha256=HASH, ts=now - 900, path="F:\\gaji.xlsx"),
    }
    for name, ev in others.items():
        assert not _one("endpoint", ev, t)["origin_derived"], name
    assert not _one("endpoint", _usb(sha256=HASH))["origin_derived"], "other tenant"
    e = _one("endpoint", _usb(sha256=HASH, origin_path="C:\\Asli\\gaji.xlsx", path="G:\\gaji.xlsx"), t)
    assert not e["origin_derived"] and e["origin"] == "C:\\Asli"


def test_likely_origin_inside_one_batch() -> None:
    t, now = _tenant(), time.time()
    out = dlp.ingest("endpoint", [
        _usb(ts=now, sha256=HASH),
        _usb(ts=now - 60, sha256=HASH, destination_type="local", path="D:\\Arsip\\gaji.xlsx"),
    ], tenant=t)
    assert out["accepted"] == 2
    usb, local = dlp_flow.search(t)["events"]
    assert usb["origin"] == "D:\\Arsip" and usb["origin_derived"]
    assert not local["origin_derived"]


def test_timeline() -> None:
    t, now = _tenant(), time.time()
    _one("endpoint", _usb(ts=now - 60, sha256=HASH, destination_type="local", path="D:\\a.xlsx"), t)
    e = _one("endpoint", _usb(ts=now, sha256=HASH, host="PC-02", path="E:\\b.xlsx"), t)
    tl = dlp_flow.timeline(e["id"], t)
    assert tl["basis"] == "sha256" and [x["host"] for x in tl["events"]] == ["PC-01", "PC-02"]
    t = _tenant()  # agent without hash: same name on the same computer
    _one("endpoint", _usb(ts=now - 60, path="E:\\x\\Gaji.xlsx"), t)
    _one("endpoint", _usb(ts=now - 50, host="PC-02"), t)
    e = _one("endpoint", _usb(ts=now, destination="F:", path="F:\\gaji.xlsx"), t)
    tl = dlp_flow.timeline(e["id"], t)
    assert tl["basis"] == "name" and len(tl["events"]) == 2
    e = _one("email", _mail("budi@contoh.id", "x@gmail.com"), t)
    assert dlp_flow.timeline(e["id"], t)["basis"] == "event"
    with events.db() as c:
        for col, val in (("sha256=?", HASH), ("file_name=? COLLATE NOCASE", "x")):
            plan = " ".join(r["detail"] for r in c.execute(
                "EXPLAIN QUERY PLAN SELECT * FROM siem_events WHERE tenant_id=? AND %s AND %s"
                % (col, dlp_flow._TYPES_SQL), (t, val)))
            assert "idx_siem_events_dlp_" in plan, plan


def _headers(role: str, tenant: str) -> dict:
    name = "%s_%d" % (role, next(_N))
    auth.create_user(name, "Tes#2026-kuat", role, "x", actor="admin")
    with events.db() as c:
        c.execute("UPDATE users SET tenant_id=? WHERE username=?", (tenant, name))
    token = auth.create_session(auth.get_user_by_username(name))["token"]
    return {"Authorization": "Bearer " + token}


def test_api_and_tenant_isolation() -> None:
    a, b = _tenant(), _tenant()
    tok = dlp.create_ingest_token("endpoint", "pc", tenant=a)["token"]
    r = client.post("/api/dlp/ingest", headers={"X-DLP-Token": tok}, json={
        "channel": "endpoint", "source": "cakra-dlp", "events": [_usb(sha256=HASH)]})
    assert r.status_code == 200 and r.json()["accepted"] == 1, r.text
    ha, hb = _headers("auditor", a), _headers("auditor", b)
    mine = client.get("/api/dlp/flow", headers=ha).json()
    assert mine["total"] == 1 and mine["people"][0]["name"] == "budi"
    other = client.get("/api/dlp/flow", headers=hb).json()
    assert other["total"] == 0 and not other["events"] and not other["destinations"]
    url = "/api/dlp/flow/%d/timeline" % mine["events"][0]["id"]
    assert client.get(url, headers=ha).status_code == 200
    assert client.get(url, headers=hb).status_code == 404
    assert client.get("/api/dlp/flow?tenant=" + a, headers=hb).status_code == 403
    assert client.get("/api/dlp/flow").status_code == 401
    assert client.get(url).status_code == 401
    _one("endpoint", _usb(sha256=HASH, host="PC-09"), b)
    assert len(client.get(url, headers=ha).json()["events"]) == 1


def test_events_page_with_offset() -> None:
    """CAKRA-77: the event list pages; the summary covers every match."""
    t = _tenant()
    out = dlp.ingest("endpoint", [_usb(ts=time.time() - i, host="PC-%02d" % i) for i in range(7)],
                     actor="test", tenant=t)
    assert out["accepted"] == 7, out
    pages = [dlp_flow.search(t, limit=3, offset=o) for o in (0, 3, 6, 9)]
    assert [len(p["events"]) for p in pages] == [3, 3, 1, 0]
    assert all(p["total"] == 7 and p["directions"]["out"] == 7 for p in pages)
    hosts = [e["host"] for p in pages for e in p["events"]]
    assert hosts == ["PC-%02d" % i for i in range(7)], hosts
    h = _headers("auditor", t)
    r = client.get("/api/dlp/flow?limit=3&offset=3", headers=h).json()
    assert r["offset"] == 3 and [e["host"] for e in r["events"]] == ["PC-03", "PC-04", "PC-05"]
    assert client.get("/api/dlp/flow?offset=-1", headers=h).status_code == 422


def test_risk_follows_direction_modestly() -> None:
    def risk(channel: str, ev: dict) -> int:
        return dlp._normalize(channel, ev, time.time())["event"]["risk_score"]
    me = "budi@contoh.id"
    inside, partner, private, inbound = (
        risk("email", _mail(me, "ani@contoh.id")), risk("email", _mail(me, "x@mitra.co.id")),
        risk("email", _mail(me, "x@gmail.com")), risk("email", _mail("x@gmail.com", me)))
    assert (inside, inbound, partner, private) == (45, 55, 65, 70)
    low = {"severity": "low", "confidence": 0}
    assert risk("endpoint", _usb(**low)) == 75, "events of agent 1.0.8 keep their score"
    assert risk("endpoint", _usb(**low, origin_type="network")) == 80


def test_internal_domain_editor_api() -> None:
    url, admin = "/api/dlp/settings", _headers("admin", "default")
    try:
        r = client.put(url, headers=admin, json={"internal_domains": ["@Contoh.ID", "contoh.id", " x.go.id "]})
        assert r.status_code == 200 and dlp.settings()["internal_domains"] == ["contoh.id", "x.go.id"]
        for bad in ("budi@contoh.id", "https://contoh.id", "contoh", "a..id", "<b>.id", "a" * 300 + ".id"):
            r = client.put(url, headers=admin, json={"internal_domains": ["ok.id", bad], "ingest_rpm": 900})
            assert r.status_code == 400, bad
        assert client.put(url, headers=admin, json={
            "internal_domains": ["d%d.id" % i for i in range(65)]}).status_code == 400
        assert dlp.settings()["internal_domains"] == ["contoh.id", "x.go.id"]
        for role, tenant in (("operator", "default"), ("admin", "lain")):
            assert client.put(url, headers=_headers(role, tenant), json={
                "internal_domains": []}).status_code == 403, role
        assert dlp.settings()["internal_domains_example"] == []
        dlp.set_setting("internal_domains", "corp.local,contoh.id")
        assert dlp.settings()["internal_domains_example"] == ["corp.local"]
    finally:
        dlp.set_setting("internal_domains", DOMAINS)


def test_events_from_before_the_upgrade_are_filled_once() -> None:
    t = _tenant()
    _one("endpoint", _usb(), t)
    _one("email", _mail("budi@contoh.id", "x@gmail.com"), t)
    cols = ("direction", "origin_type", "origin", "origin_derived", "dest_type", "dest_name", "file_name")
    with events.db() as c:
        c.execute("DELETE FROM dlp_settings WHERE key='flow_backfill'")
        c.execute("DROP INDEX idx_siem_events_dlp_file")
        for col in cols:
            c.execute("ALTER TABLE siem_events DROP COLUMN %s" % col)
    siem.init_db()
    dlp.init_db()
    got = {e["channel"]: (e["direction"], e["dest"], e["origin"])
           for e in dlp_flow.search(t)["events"]}
    assert got == {"endpoint": ("out", "E:", None), "email": ("out", "x@gmail.com", None)}, got
    dlp.init_db()  # idempotent


def main() -> int:
    _boot()
    failed = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print("PASS", name)
        except AssertionError as exc:
            failed += 1
            print("FAIL", name, "->", exc)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print("ERROR", name, "->", type(exc).__name__, exc)
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
