"""CAKRA-23: audit chain with a key, statistics per tenant, UEBA, indexes, small fixes.

Run from the project root:
    python3 -m server.core.tests.test_low_logs
"""
from __future__ import annotations

import json
import os
import sqlite3
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-low-logs-")
os.environ.setdefault("GARUDA_ADMIN_PASSWORD", "TestAdmin#2026")

from server.core import (auth, deception, detect, edr, events, hyper, metrics,  # noqa: E402
                         runtime, secure_audit, siem, soar, ueba)

for _mod in (events, secure_audit, auth, siem, edr, soar, ueba, deception, runtime):
    _mod.init_db()


def _q(sql: str, *args) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def _x(sql: str, *args) -> None:
    con = sqlite3.connect(events.DB_PATH, timeout=10)
    with con:
        con.execute(sql, args)
    con.close()


def _ev(ts: float, user: str = "", ip: str = "", **kw) -> dict:
    return {"ts": ts, "source": "uji", "type": "auth", "host": "h", "user": user, "src_ip": ip, "message": "x", **kw}


# ── L21 ──────────────────────────────────────────────────────────────────────
def _forget() -> None:
    secure_audit._checkpoint = None  # what a restart does


def test_l21_every_column_is_signed():
    secure_audit.append("ani", "LOGIN", {"a": 1}, target="server-1", ip="1.2.3.4", user_agent="ff")
    secure_audit.append("ani", "SESUDAH")
    assert secure_audit.verify_chain(full=True)["ok"]
    rid = _q("SELECT id FROM audit_log WHERE action='LOGIN'")[0]["id"]
    for col, val in (("ip", "9.9.9.9"), ("target", "x"), ("user_agent", "x"), ("actor_id", 5),
                     ("correlation_id", "x")):
        old = _q("SELECT %s AS v FROM audit_log WHERE id=?" % col, rid)[0]["v"]
        _x("UPDATE audit_log SET %s=? WHERE id=?" % col, val, rid)
        assert secure_audit.verify_chain(full=True).get("broken_id") == rid, col
        _x("UPDATE audit_log SET %s=? WHERE id=?" % col, old, rid)
    assert secure_audit.verify_chain(full=True)["ok"]


def test_l21_old_rows_stay_valid_but_cannot_replace_signed_ones():
    with events.db(write=True) as c:
        c.execute("DELETE FROM audit_log")
        prev = secure_audit._GENESIS
        for i in range(3):
            h = secure_audit._hash(prev, 100.0 + i, "lama", "V1", "{}")
            c.execute("INSERT INTO audit_log(ts,actor,action,detail_json,prev_hash,hash) "
                      "VALUES(?,?,?,?,?,?)", (100.0 + i, "lama", "V1", "{}", prev, h))
            prev = h
    _forget()
    os.unlink(secure_audit._anchor_path())
    assert secure_audit.verify_chain()["ok"]
    secure_audit.append("baru", "V2")
    assert secure_audit.verify_chain(full=True)["ok"]
    row = _q("SELECT * FROM audit_log ORDER BY id DESC LIMIT 1")[0]
    assert row["hash"].startswith("2:")
    # The plain hash needs no key, so it must not be accepted for this row any more.
    _x("UPDATE audit_log SET hash=? WHERE id=?",
       secure_audit._hash(row["prev_hash"], row["ts"], row["actor"], row["action"],
                          row["detail_json"]), row["id"])
    _forget()
    assert not secure_audit.verify_chain()["ok"]
    _x("UPDATE audit_log SET hash=? WHERE id=?", row["hash"], row["id"])
    assert secure_audit.verify_chain()["ok"]


def test_l21_cut_tail_is_found_after_a_restart():
    secure_audit.append("a", "EKOR")
    assert secure_audit.verify_chain()["ok"]
    last = _q("SELECT MAX(id) AS n FROM audit_log")[0]["n"]
    row = _q("SELECT * FROM audit_log WHERE id=?", last)[0]
    _x("DELETE FROM audit_log WHERE id=?", last)
    _forget()
    assert secure_audit.verify_chain()["broken_id"] == last
    _x("INSERT INTO audit_log(%s) VALUES(%s)" % (",".join(row), ",".join("?" * len(row))), *row.values())
    assert secure_audit.verify_chain()["ok"]


# ── L20, L22, L23, L31, L32 ──────────────────────────────────────────────────
def test_l20_parent_domains():
    allow = detect.Allow()
    allow.bad_domains = {"jahat.example"}
    for name, bad in (("jahat.example", True), ("a.b.jahat.example", True),
                      ("takjahat.example", False), ("example", False), ("", False)):
        assert allow.is_bad_domain(name) is bad, name


def test_l22_newest_messages_in_order():
    sid = events.create_chat_session("admin", "uji") if hasattr(events, "create_chat_session") else 991
    with events.db() as c:
        for i in range(10):
            c.execute("INSERT INTO chat_message(session_id,role,content,ts) VALUES(?,?,?,?)",
                      (sid, "user", "p%d" % i, float(i)))
    assert [m["content"] for m in events.chat_history(sid, 3)] == ["p7", "p8", "p9"]


def test_l23_l32_indexes_are_used():
    def plan(sql: str) -> str:
        return " ".join(r["detail"] for r in _q("EXPLAIN QUERY PLAN " + sql))
    assert "idx_audit_log_actor" in plan("SELECT * FROM audit_log WHERE LOWER(actor)='x'")
    assert "idx_siem_events_source" in plan("SELECT * FROM siem_events WHERE source='x' AND ts>5")
    siem.optimize(everything=True)
    assert _q("SELECT COUNT(*) AS n FROM sqlite_stat1")[0]["n"] > 0
    secure_audit.append("Budi", "HURUF")
    assert secure_audit.list_log(actor="budi")[0]["action"] == "HURUF"


def test_l31_json_is_never_cut():
    for value in ({"a": "x" * 50000, "n": 5}, {"l": ["y" * 900] * 900}, ["é" * 9000],
                  {str(i): "z" * 400 for i in range(900)}):
        out = events.fit_json(value, 4096)
        assert len(out) <= 4096 and json.loads(out) is not None
    assert json.loads(events.fit_json({"a": "x" * 50000, "n": 5}, 4096))["n"] == 5
    assert events.fit_json({"a": 1}, 50) == '{"a": 1}'


# ── E13 ──────────────────────────────────────────────────────────────────────
def test_e13_mode_is_remembered():
    first = runtime.mode()
    other = next(m for m in runtime.MODES if m != first)
    runtime.set_mode(other, "uji")
    assert runtime.mode() == other
    calls = []
    real, events.db = events.db, lambda *a, **k: calls.append(1) or real(*a, **k)
    try:
        runtime.mode()
    finally:
        events.db = real
    assert not calls
    runtime.set_mode(first, "uji")


# ── UEBA, deception, statistics per tenant ───────────────────────────────────
def test_ueba_new_ip_counts():
    now = time.time()
    siem._store_events([_ev(now - 86400 * 3 - i * 3600, "rina", "10.0.0.1") for i in range(40)]
                       + [_ev(now - 60, "rina", "203.0.113.7")], tenant="ip-a")
    ueba.recompute("uji", tenant="ip-a")
    row = _q("SELECT * FROM ueba_scores WHERE user='rina' AND tenant_id='ip-a'")[0]
    assert "203.0.113.7" in row["reasons"] and row["score"] > 0, row


def test_ueba_same_name_in_two_tenants():
    now = time.time()
    for t, n in (("u1", 25), ("u2", 30)):
        siem._store_events([_ev(now - 60 - i, "sama", "10.0.0.1") for i in range(n)], tenant=t)
    ueba.recompute("uji")
    rows = {r["tenant_id"]: r["samples"] for r in _q("SELECT * FROM ueba_scores WHERE user='sama'")}
    assert rows == {"u1": 25, "u2": 30}, rows


def test_ueba_old_table_is_replaced():
    with events.db() as c:
        c.execute("DROP TABLE ueba_scores")
        c.execute("CREATE TABLE ueba_scores(user TEXT PRIMARY KEY, score REAL, reasons TEXT, "
                  "baseline_json TEXT, samples INTEGER, updated REAL)")
    ueba.init_db()
    ueba.init_db()
    ueba.recompute("uji")
    assert _q("SELECT COUNT(*) AS n FROM ueba_scores WHERE user='sama'")[0]["n"] == 2


def test_deception_hit_stays_in_its_tenant():
    deception.add_token("honeytoken_user", "umpan")
    siem.ingest("d/x", [{"type": "auth", "user": "umpan", "src_ip": "10.1.1.1"}], tenant="dec")
    rows = _q("SELECT tenant_id FROM siem_detections WHERE rule_id='DECEPTION-002'")
    assert [r["tenant_id"] for r in rows] == ["dec"], rows


def test_statistics_per_tenant():
    now = time.time()
    siem._store_events([_ev(now - 5) for _ in range(4)], tenant="s1")
    siem._store_events([_ev(now - 5) for _ in range(2)], tenant="s2")
    assert (siem.stats("s1")["events"], siem.stats("s2")["events"]) == (4, 2)
    siem._store_events([_ev(now - 5)], tenant="s2")  # inside the cache time
    assert (siem.stats("s1")["events"], siem.stats("s2")["events"]) == (4, 3)
    assert siem.stats()["events"] == _q("SELECT COUNT(*) AS n FROM siem_events")[0]["n"]
    assert siem.state("s1")["stats"]["events"] == 4
    with events.db() as c:
        for t, n in (("s1", 2), ("s2", 5)):
            for _ in range(n):
                c.execute("INSERT INTO soar_runs(ts,status,tenant_id) VALUES(?,?,?)", (now, "done", t))
        c.execute("INSERT INTO edr_actions(ts,endpoint_id,kind,target) VALUES(?,1,'x','y')", (now,))
    assert metrics.summary("s1")["automation"]["runs"] == 2
    assert hyper.assess("s2")["run_total"] == 5
    assert hyper.assess("s2")["hitl_queued"] == 0 and hyper.assess()["hitl_queued"] == 1
    assert metrics.summary()["automation"]["hitl_queued"] == 1


def main() -> int:
    failed = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("PASS", name)
            except Exception as exc:
                failed += 1
                print("FAIL", name, type(exc).__name__, exc)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
