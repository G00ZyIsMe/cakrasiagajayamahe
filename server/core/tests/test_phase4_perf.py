"""Phase 4 (CAKRA-12): ingest cost, detection window, search, limits, stats, retention.

Run from the project root:
    python3 -m server.core.tests.test_phase4_perf

`scenario()` is also run against the pre-fix code; EXPECTED below is what that
code produced, so the fixes are proven not to change detections.
"""
from __future__ import annotations

import json
import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time

os.environ.setdefault("DATA_DIR", tmpdir(prefix="garuda-phase4-test-"))
os.environ.setdefault("GARUDA_ADMIN_PASSWORD", "TestAdmin#2026")

from server.core import (dlp, dspm, events, hunts, misp, otparse, siem,  # noqa: E402
                         sigma, ueba, deception, edr)


def _boot() -> None:
    for mod in (events, siem, edr, sigma, misp, hunts, ueba, deception, dlp, dspm):
        mod.init_db()


def _rows(sql: str, *args) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def _key(res) -> list:
    return sorted((d["rule_id"], d["entity"], d["severity"], d.get("tenant", "")) for d in res)


def scenario() -> list:
    """Fixed event set through the public ingest functions. Returns every
    detection as (rule_id, entity, severity, tenant)."""
    now = time.time()
    out: list = []
    ev = lambda **k: {"ts": now - 5, **k}  # noqa: E731
    # brute force in two tenants, plus an allowlisted IP that must stay quiet
    brute = lambda ip: [ev(type="auth", action="failed", src_ip=ip, user="root", service="ssh")
                        for _ in range(10)]
    out += siem.ingest("default/s1", brute("203.0.113.50"))["detections"]
    out += siem.ingest("acme/s1", brute("203.0.113.50"), tenant="acme")["detections"]
    siem.add_allow("ip", "203.0.113.99")
    out += siem.ingest("default/s1", brute("203.0.113.99"))["detections"]
    # web, scan, fim, malware hash, dns tunnel (sigma + builtin)
    out += siem.ingest("default/s1", [
        ev(type="http", method="GET", path="/a", query="id=1' UNION SELECT 1,2,3--", src_ip="203.0.113.7", status=200),
        ev(type="fim", path="/etc/passwd", change="modify", old_sha256="a", new_sha256="b", host="srv1"),
        ev(type="file", path="/tmp/x", sha256="275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"),
        ev(type="dns", src_ip="10.9.9.9", qname="a" * 50 + ".evil.example", qtype="TXT"),
    ] + [ev(type="network", src_ip="203.0.113.60", dst_ip="10.0.0.1", dst_port=1000 + i)
         for i in range(20)])["detections"]
    # IOC added after earlier ingests: the cached feed must pick it up
    misp.add_ioc("ip", "198.51.100.77")
    out += siem.ingest("default/s1", [ev(type="network", src_ip="10.1.1.1", dst_ip="198.51.100.77",
                                         dst_port=443)])["detections"]
    # DLP: block, tuning change, suppression
    out += dlp.ingest("email", [{"policy": "PII", "action": "block", "severity": "high",
                                 "sender": "ana@corp.id", "recipient": "x@gmail.com",
                                 "message_id": "m-1", "subject": "gaji", "label": "confidential"}])["detections"]
    out += dlp.ingest("endpoint", [{"policy": "NIK", "action": "block", "host": "pc1", "user": "budi",
                                    "destination_type": "removable", "destination": "E:\\",
                                    "validators": ["nik"], "confidence": 0.99}])["detections"]
    dlp.add_suppression("user", "carl@corp.id")
    r = dlp.ingest("email", [{"policy": "PII", "action": "block", "severity": "high",
                              "sender": "carl@corp.id", "recipient": "x@gmail.com",
                              "message_id": "m-2", "label": "confidential"}])
    assert r["suppressed"] == 1, r
    out += r["detections"]
    return _key(out)


EXPECTED = [
    ('AUTH-BRUTE-001', '203.0.113.50', 'medium', 'acme'),
    ('AUTH-BRUTE-001', '203.0.113.50', 'medium', 'default'),
    ('DLP-EMAIL-001', 'm-1', 'high', 'default'),
    ('DLP-ENDPOINT-001', 'pc1', 'high', 'default'),
    ('FIM-SENS-001', '/etc/passwd', 'high', 'default'),
    ('IOC-MATCH-001', '198.51.100.77', 'high', 'default'),
    ('MALWARE-HASH-001', '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', 'critical', 'default'),
    ('NET-DNS-C2-001', '10.9.9.9', 'high', 'default'),
    ('NET-SCAN-001', '203.0.113.60', 'medium', 'default'),
    ('SIGMA-dns-long-label-yml', '10.9.9.9', 'high', 'default'),
    ('SIGMA-web-union-select-yml', '203.0.113.7', 'medium', 'default'),
    ('WEB-SQLI-001', 'GET /a', 'high', 'default'),
]  # recorded on the pre-fix code (8dbe343)


# ── tests ─────────────────────────────────────────────────────────────────
def test_00_detections_unchanged():
    got = scenario()
    assert got == [tuple(x) for x in EXPECTED], "\nGOT:      %s\nEXPECTED: %s" % (got, EXPECTED)


def test_allow_cache_invalidates():
    base = siem.allow_config()
    assert siem.allow_config() == base
    siem.allow_config()["ips"].append("9.9.9.9")  # callers may mutate their copy
    assert "9.9.9.9" not in siem.allow_config()["ips"]
    aid = siem.add_allow("user", "svc-x")["id"]
    assert "svc-x" in siem.allow_config()["users"]
    siem.del_allow(aid)
    assert "svc-x" not in siem.allow_config()["users"]
    misp.add_ioc("domain", "bad-cache.example")
    assert "bad-cache.example" in siem.allow_config()["bad_domains"]
    with events.db() as c:  # written behind the module's back (another worker)
        c.execute("DELETE FROM iocs WHERE value='bad-cache.example'")
    assert "bad-cache.example" not in siem.allow_config()["bad_domains"]


def test_ingest_query_count():
    siem.allow_config()
    sigma._load_enabled()
    n = {"q": 0}
    real = events._con

    def counting():
        c = real()
        c.set_trace_callback(lambda s: n.__setitem__("q", n["q"] + 1))
        return c
    events._con = counting
    try:
        siem.ingest("default/s1", [{"type": "auth", "action": "success", "src_ip": "198.51.100.9", "user": "a"}])
    finally:
        events._con = real
    assert n["q"] <= 25, n  # was 56 on the pre-fix code, with a nearly empty DB


def test_dlp_batch_connections():
    n = {"con": 0}
    real = events._con

    def counting():
        n["con"] += 1
        return real()
    evs = [{"policy": "PII", "action": "allow", "severity": "low", "sender": "s%d@corp.id" % i,
            "recipient": "x@corp.id", "message_id": "q%d" % i} for i in range(300)]
    events._con = counting
    try:
        r = dlp.ingest("email", evs)
        again = dlp.ingest("email", evs)
    finally:
        events._con = real
    assert r["accepted"] + r["duplicates"] == 300
    assert again["accepted"] == 0 and again["duplicates"] == 300, again
    assert n["con"] < 60, n  # per-event settings/suppression/dedup used >1000


def test_dlp_settings_one_query():
    dlp.set_setting("mode", "prevent")
    assert dlp.settings()["mode"] == "prevent"
    dlp.set_setting("mode", "detect")
    assert dlp.settings()["mode"] == "detect" and dlp.mode() == "detect"


def test_recent_window_uses_ts_index():
    with events.db() as c:
        plan = " ".join(str(r[3]) for r in c.execute(
            "EXPLAIN QUERY PLAN SELECT * FROM siem_events INDEXED BY idx_siem_events_tenant_ts "
            "WHERE ts>=? AND tenant_id=? ORDER BY id DESC LIMIT 5000", (0, "default")))
        assert "idx_siem_events_tenant_ts" in plan and "ts>" in plan, plan
    now = time.time()
    siem._store_events([siem._norm("s", {"ts": now - 100, "type": "auth"}, now),
                        siem._norm("s", {"ts": now - 5000, "type": "auth"}, now)], tenant="tw")
    assert len(siem._recent(now, tenant="tw")) == 1
    assert len(siem._recent(now, tenant="other-tenant")) == 0
    assert len(siem._recent(now, tenant=None)) >= 1


def test_indexes_idempotent():
    siem.init_db()
    siem.init_db()
    names = {r["name"] for r in _rows("SELECT name FROM sqlite_master WHERE type='index'")}
    assert {"idx_siem_events_tenant_ts", "idx_siem_det_rule_entity"} <= names


def test_limits_clamped():
    now = time.time()
    siem._store_events([siem._norm("s", {"ts": now, "type": "auth", "user": "u%d" % i}, now)
                        for i in range(1100)], tenant="lim")
    assert len(siem.search_events(limit=-1, tenant="lim")) == 1
    assert len(siem.search_events(limit=10**9, tenant="lim")) == 1000
    assert len(siem.list_detections(limit=-1)) <= 1
    assert len(siem.list_incidents(limit=-1)) <= 1
    assert len(edr.list_artifacts(-1)) <= 1 and len(edr.list_fim(-1)) <= 1
    assert len(edr.list_actions(-5)) <= 1 and len(edr.list_vulns(-1)) <= 1
    assert len(otparse.devices(-1)) <= 1 and len(ueba.users(-1)) <= 1
    assert siem.clamp_limit("abc", 7) == 7 and siem.clamp_limit(0) == 1


def test_search_time_bound():
    now = time.time()
    siem._store_events([siem._norm("s", {"ts": now - 90 * 86400, "type": "auth",
                                         "detail": "needle-old"}, now),
                        siem._norm("s", {"ts": now - 60, "type": "auth",
                                         "detail": "needle-new"}, now)], tenant="srch")
    hit = siem.search_events(q="needle", tenant="srch")
    assert [e["detail"] for e in hit] == ["needle-new"], hit
    wide = siem.search_events(q="needle", tenant="srch", since=1)
    assert len(wide) == 2
    os.environ["GARUDA_SEARCH_WINDOW_DAYS"] = "0"
    try:
        assert len(siem.search_events(q="needle", tenant="srch")) == 2
    finally:
        del os.environ["GARUDA_SEARCH_WINDOW_DAYS"]
    assert len(siem.search_events(source="s", tenant="srch")) == 2  # no q: unbounded


def test_stats_exact_and_invalidated():
    s1 = siem.stats()
    now = time.time()
    siem._store_events([siem._norm("s", {"ts": now, "type": "auth"}, now) for _ in range(3)])
    assert siem.stats()["events"] == s1["events"] + 3  # exact inside the cache TTL
    siem.store_detection({"ts": now, "rule_id": "HUNT-ALERT-001", "category": "x", "severity": "low",
                          "entity": "stats-test", "title": "t", "description": "d"}, "internal")
    assert siem.stats()["detections"] == s1["detections"] + 1
    assert siem.stats()["detections_open"] == s1["detections_open"] + 1
    real = _rows("SELECT COUNT(*) n FROM siem_events")[0]["n"]
    assert siem.stats()["events"] == real


def test_dlp_endpoint_vectors_same_as_python():
    now = time.time()
    rows = []
    for i, dest in enumerate(["removable", "Cloud ", "weird", None, "network", "removable"]):
        sig = {} if dest is None else {"destination_type": dest}
        rows.append(siem._norm("s", {"ts": now - 10, "type": "dlp_endpoint", "signals": sig}, now))
    rows.append(siem._norm("s", {"ts": now - 10, "type": "dlp_endpoint"}, now))
    siem._store_events(rows, tenant="vec")
    with events.db() as c:
        c.execute("INSERT INTO siem_events(ts,type,signals_json,tenant_id) VALUES(?,?,?,?)",
                  (now - 10, "dlp_endpoint", "{not json", "vec"))
    got = dlp._endpoint_vectors("vec")
    expect = {name: 0 for name in dlp.ENDPOINT_DESTINATIONS}
    expect.update(removable=2, cloud=1, network=1, local=3)  # weird, None, no signals/corrupt -> local
    # 'local' = weird + None(empty {} signals) + missing signals + corrupt = 4
    expect["local"] = 4
    assert got == expect, got


def test_sigma_cache():
    rules = sigma._load_enabled()
    assert rules and sigma._load_enabled() is rules  # cached object reused
    name = rules[0]["_name"]
    sigma.set_enabled(name, False)
    assert all(r["_name"] != name for r in sigma._load_enabled())
    sigma.set_enabled(name, True)
    assert any(r["_name"] == name for r in sigma._load_enabled())
    sigma.reload_rules()
    assert sigma._load_enabled()


def test_retention_off_by_default_and_never_touches_audit():
    for k in ("GARUDA_RETENTION_EVENTS_DAYS", "GARUDA_RETENTION_DETECTIONS_DAYS",
              "GARUDA_RETENTION_COOLDOWN_DAYS"):
        os.environ.pop(k, None)
    before = _rows("SELECT COUNT(*) n FROM siem_events")[0]["n"]
    assert siem.apply_retention(time.time() + 10 * 365 * 86400) == {"events": 0, "detections": 0, "cooldown": 0}
    assert _rows("SELECT COUNT(*) n FROM siem_events")[0]["n"] == before


def test_retention_when_enabled():
    now = time.time()
    siem._store_events([siem._norm("s", {"ts": now - 100 * 86400, "type": "old"}, now) for _ in range(7)],
                       tenant="ret")
    siem._store_events([siem._norm("s", {"ts": now - 1, "type": "new"}, now)], tenant="ret")
    with events.db() as c:
        c.execute("INSERT INTO siem_detections(ts,rule_id,entity,status,incident_id,tenant_id) "
                  "VALUES(?,?,?,?,?,?)", (now - 100 * 86400, "R", "closed-free", "closed", None, "ret"))
        c.execute("INSERT INTO siem_detections(ts,rule_id,entity,status,incident_id,tenant_id) "
                  "VALUES(?,?,?,?,?,?)", (now - 100 * 86400, "R", "closed-linked", "closed", 5, "ret"))
        c.execute("INSERT INTO siem_detections(ts,rule_id,entity,status,incident_id,tenant_id) "
                  "VALUES(?,?,?,?,?,?)", (now - 100 * 86400, "R", "still-open", "open", None, "ret"))
    audit_rows = _rows("SELECT COUNT(*) n FROM audit")[0]["n"]
    os.environ["GARUDA_RETENTION_EVENTS_DAYS"] = "30"
    os.environ["GARUDA_RETENTION_DETECTIONS_DAYS"] = "30"
    try:
        out = siem.apply_retention(now)
    finally:
        del os.environ["GARUDA_RETENTION_EVENTS_DAYS"], os.environ["GARUDA_RETENTION_DETECTIONS_DAYS"]
    assert out["events"] >= 7 and out["detections"] == 1, out
    assert _rows("SELECT COUNT(*) n FROM siem_events WHERE tenant_id='ret'")[0]["n"] == 1
    left = {r["entity"] for r in _rows("SELECT entity FROM siem_detections WHERE tenant_id='ret'")}
    assert left == {"closed-linked", "still-open"}, left
    assert _rows("SELECT COUNT(*) n FROM audit")[0]["n"] >= audit_rows  # only grows (SIEM_RETENTION line)


def test_maintenance_runs():
    siem._MAINT.update(checkpoint=0.0, retention=0.0, optimize=0.0)
    done = siem.maintenance()
    assert done.get("checkpoint") and done.get("optimize") and "retention" in done, done
    assert siem.maintenance() == {}  # not due again yet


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
    import sys
    if "--record" in sys.argv:
        _boot()
        print(json.dumps(scenario()))
        raise SystemExit(0)
    raise SystemExit(main())
