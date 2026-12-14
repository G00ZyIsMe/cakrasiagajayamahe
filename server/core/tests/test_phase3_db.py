"""Phase 3 fixes (CAKRA-11): database locking and connections, audit chain, terminal.

Run from the project root:
    python3 -m server.core.tests.test_phase3_db
"""
from __future__ import annotations

import ast
import asyncio
import gc
import json
import os
import re
import shutil
import socket
import sqlite3
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import threading
import time
from pathlib import Path
from unittest import mock

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-phase3-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

import paramiko  # noqa: E402
from fastapi import WebSocketDisconnect  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import auth, events, fleet, secure_audit, terminal  # noqa: E402

CORE = Path(events.__file__).parent


def _boot() -> None:
    for mod in (events, secure_audit, auth):
        mod.init_db()
    auth.ensure_superadmin()
    with events.db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS t3(id INTEGER PRIMARY KEY, n INTEGER)")


def _one(sql: str, *args):
    with events.db() as c:
        return c.execute(sql, args).fetchone()[0]


def _threads(fns, timeout: float = 60) -> list:
    errors: list = []

    def guard(fn):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            errors.append(repr(exc))
    ts = [threading.Thread(target=guard, args=(f,), daemon=True) for f in fns]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout)
        assert not t.is_alive(), "thread macet"
    return errors


def _raises(exc, fn) -> str:
    try:
        fn()
    except exc as e:
        return str(e)
    raise AssertionError("%s tidak muncul" % exc.__name__)


# ── L1: readers and writers ──────────────────────────────────────────────────
def test_readers_do_not_wait_for_a_long_write():
    writing, release = threading.Event(), threading.Event()

    def writer():
        with events.db() as c:
            c.execute("INSERT INTO t3(id,n) VALUES(1000,1)")
            writing.set()
            assert release.wait(20)

    w = threading.Thread(target=writer, daemon=True)
    w.start()
    assert writing.wait(5)
    inside, peak, lock = [0], [0], threading.Lock()
    barrier = threading.Barrier(8, timeout=5)

    def reader():
        with events.db() as c:
            assert c.execute("SELECT COUNT(*) FROM t3 WHERE id=1000").fetchone()[0] == 0
            with lock:
                inside[0] += 1
                peak[0] = max(peak[0], inside[0])
            barrier.wait()  # only passes when all 8 read blocks are open together
            with lock:
                inside[0] -= 1
    try:
        started = time.time()
        errors = _threads([reader] * 8, timeout=10)
        assert not errors, errors
        assert peak[0] == 8 and time.time() - started < 3
    finally:
        release.set()
        w.join(10)
    assert _one("SELECT COUNT(*) FROM t3 WHERE id=1000") == 1


def test_many_writers_lose_nothing():
    with events.db() as c:
        c.execute("INSERT OR REPLACE INTO t3(id,n) VALUES(1,0)")
    before = _one("SELECT COUNT(*) FROM audit_log")
    legacy = _one("SELECT COUNT(*) FROM audit")
    stop = threading.Event()

    def bump():
        for _ in range(40):
            with events.db(write=True) as c:  # read-modify-write on purpose
                n = c.execute("SELECT n FROM t3 WHERE id=1").fetchone()[0]
                c.execute("UPDATE t3 SET n=? WHERE id=1", (n + 1,))

    def chain():
        for i in range(25):
            secure_audit.append("load", "CHAIN", {"i": i})

    def read():
        while not stop.is_set():
            secure_audit.list_log(20)
            _one("SELECT COUNT(*) FROM audit_log")

    readers = [threading.Thread(target=read, daemon=True) for _ in range(4)]
    for r in readers:
        r.start()
    errors = _threads([bump] * 6 + [chain] * 8)
    stop.set()
    for r in readers:
        r.join(10)
    assert not errors, errors
    assert _one("SELECT n FROM t3 WHERE id=1") == 240
    assert _one("SELECT COUNT(*) FROM audit_log") == before + 200
    assert _one("SELECT COUNT(*) FROM audit") == legacy + 200
    res = secure_audit.verify_chain(full=True)
    assert res["ok"] and res["checked"] == before + 200, res


def test_write_after_read_gets_a_fresh_snapshot():
    """A block that read before somebody else committed must still be able to write."""
    def other():
        with events.db() as c:
            c.execute("INSERT INTO t3(n) VALUES(7)")
    with events.db() as c:
        c.execute("SELECT COUNT(*) FROM t3").fetchone()
        assert not _threads([other], 10)
        c.execute("INSERT INTO t3(n) VALUES(8)")
    assert _one("SELECT COUNT(*) FROM t3 WHERE n IN (7,8)") == 2


def test_rollback_and_nesting():
    def outer_fails():
        with events.db() as c:
            c.execute("INSERT INTO t3(id,n) VALUES(50,1)")
            events.audit("unit", "NESTED_KEEP", "x")
            secure_audit.append("unit", "NESTED_CHAIN", {"x": 1})
            raise ValueError("batal")
    _raises(ValueError, outer_fails)
    assert _one("SELECT COUNT(*) FROM t3 WHERE id=50") == 0
    # The audit rows were written inside the rolled back transaction: still there, once.
    assert _one("SELECT COUNT(*) FROM audit WHERE action='NESTED_KEEP'") == 1
    assert _one("SELECT COUNT(*) FROM audit_log WHERE action='NESTED_CHAIN'") == 1
    lines = Path(events.AUDIT_PATH).read_text().splitlines()
    assert sum('"NESTED_KEEP"' in x for x in lines) == 1

    with events.db() as c:
        c.execute("INSERT INTO t3(id,n) VALUES(51,1)")
        try:
            with events.db() as inner:
                inner.execute("INSERT INTO t3(id,n) VALUES(52,1)")
                events.audit("unit", "INNER_KEEP", "x")
                raise KeyError("dalam")
        except KeyError:
            pass
        with events.db() as inner:
            inner.execute("INSERT INTO t3(id,n) VALUES(53,1)")
    with events.db() as c:
        assert [r[0] for r in c.execute("SELECT id FROM t3 WHERE id BETWEEN 50 AND 59")] == [51, 53]
    assert _one("SELECT COUNT(*) FROM audit WHERE action='INNER_KEEP'") == 1
    assert secure_audit.verify_chain(full=True)["ok"]


def test_lock_is_free_after_errors():
    for bad in ("INSERT INTO nope VALUES(1)", "SELECT * FROM nope"):
        def run(sql=bad):
            with events.db() as c:
                c.execute(sql)
        _raises(sqlite3.OperationalError, run)
    assert not _threads([lambda: events.audit("unit", "FREE", "x")], 5)
    with events.db() as c:
        c.execute("SELECT 1").fetchone()
    _raises(sqlite3.ProgrammingError, lambda: c.execute("DELETE FROM t3"))


# ── L19: connections ─────────────────────────────────────────────────────────
def test_connection_is_reused_per_thread_and_closed():
    with events.db() as a:
        mode = a.execute("PRAGMA synchronous").fetchone()[0]
        assert a.execute("PRAGMA journal_mode").fetchone()[0] == "wal" and mode == 1
    with events.db() as b:
        pass
    assert a is b
    seen = []

    def other():
        with events.db() as c:
            c.execute("SELECT 1").fetchone()
            seen.append(c)
    assert not _threads([other], 5)
    gc.collect()
    assert seen[0] is not a
    _raises(sqlite3.ProgrammingError, lambda: seen[0].raw("SELECT 1"))  # closed with its thread


def test_live_cursor_is_not_handed_to_the_next_block():
    with events.db() as c:
        c.executemany("INSERT INTO t3(n) VALUES(?)", [(99,)] * 5)
    with events.db() as first:
        cur = first.execute("SELECT n FROM t3 WHERE n=99")
        cur.fetchone()
    with events.db() as second:
        second.execute("INSERT INTO t3(n) VALUES(98)")
    assert second is not first and len(cur.fetchall()) == 4


def test_database_switch_and_replacement():
    old = events.DATA_DIR, events.DB_PATH, events.AUDIT_PATH
    new = tmpdir(prefix="garuda-phase3-b-")
    total = _one("SELECT COUNT(*) FROM audit_log")
    secure_audit.verify_chain()
    try:
        events.DATA_DIR = new
        events.DB_PATH = os.path.join(new, "garuda.db")
        events.AUDIT_PATH = os.path.join(new, "audit.jsonl")
        events.init_db()
        secure_audit.init_db()
        assert _one("SELECT COUNT(*) FROM audit_log") == 0
        assert secure_audit.verify_chain()["ok"]
        secure_audit.append("unit", "OTHER_DB")
        # A restored backup replaces the file under the same name.
        with events.db() as c:
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        copy = os.path.join(new, "copy.db")
        shutil.copy(events.DB_PATH, copy)
        secure_audit.append("unit", "LATER")
        for ext in ("-wal", "-shm"):
            if os.path.exists(events.DB_PATH + ext):
                os.unlink(events.DB_PATH + ext)
        os.replace(copy, events.DB_PATH)
        assert _one("SELECT COUNT(*) FROM audit_log") == 1
    finally:
        events.DATA_DIR, events.DB_PATH, events.AUDIT_PATH = old
    assert _one("SELECT COUNT(*) FROM audit_log") == total


# ── read-then-write blocks must hold the write lock from the start ───────────
_WRITE = re.compile(r"^\s*(INSERT|UPDATE|DELETE|REPLACE)\b", re.I)
_READ = re.compile(r"^\s*(SELECT|WITH)\b", re.I)
_STARTUP = {"init_db", "ensure_superadmin", "_migrate_source_tokens"}  # one thread


def _sql_ops(body, functions: dict, seen: frozenset) -> list[str]:
    calls = sorted((n for stmt in body for n in ast.walk(stmt) if isinstance(n, ast.Call)),
                   key=lambda n: (n.lineno, n.col_offset))
    out = []
    for call in calls:
        name = ast.unparse(call.func)
        if name.split(".")[-1] in ("execute", "executemany"):
            sql = next((n.value for a in call.args[:1] for n in ast.walk(a)
                        if isinstance(n, ast.Constant) and isinstance(n.value, str)), "")
            if sql.upper().startswith("BEGIN IMMEDIATE"):
                return ["w"]
            out += ["w"] if _WRITE.match(sql) else ["r"] if _READ.match(sql) else []
        elif name in functions and name not in seen and any(
                isinstance(a, ast.Name) and a.id == "c" for a in call.args):
            out += _sql_ops(functions[name].body, functions, seen | {name})
    return out


def test_read_then_write_blocks_declare_write():
    missing = []
    for path in sorted(CORE.parent.rglob("*.py")):
        if "tests" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        functions = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        for fn in functions.values():
            if fn.name in _STARTUP:
                continue
            for node in ast.walk(fn):
                if not isinstance(node, ast.With) or "events.db()" not in [
                        ast.unparse(i.context_expr) for i in node.items]:
                    continue
                ops = _sql_ops(node.body, functions, frozenset())
                if "r" in ops and "w" in ops[ops.index("r"):] and ops[0] == "r":
                    missing.append("%s:%d %s" % (path.name, node.lineno, fn.name))
    assert not missing, "pakai events.db(write=True): " + ", ".join(missing)


# ── L6: chain verification ───────────────────────────────────────────────────
def _tamper(sql: str, *args) -> None:
    con = sqlite3.connect(events.DB_PATH, timeout=10)
    with con:
        con.execute(sql, args)
    con.close()


def test_verify_is_incremental_and_still_finds_old_tampering():
    for i in range(30):
        secure_audit.append("unit", "VERIFY", {"i": i})
    first = secure_audit.verify_chain(full=True)
    assert first["ok"]
    walked = []
    real = secure_audit._walk
    with mock.patch.object(secure_audit, "_walk",
                           side_effect=lambda *a, **k: walked.append(a[0]) or real(*a, **k)):
        secure_audit.append("unit", "VERIFY", {"i": 31})
        second = secure_audit.verify_chain()
    assert second["ok"] and second["checked"] == first["checked"] + 1 and walked[0] > 0, walked

    old = _one("SELECT id FROM audit_log WHERE action='VERIFY' ORDER BY id LIMIT 1")
    good = _one("SELECT detail_json FROM audit_log WHERE id=?", old)
    _tamper("UPDATE audit_log SET detail_json='{}' WHERE id=?", old)
    bad = secure_audit.verify_chain(full=True)
    assert not bad["ok"] and bad["broken_id"] == old, bad
    assert not secure_audit.verify_chain()["ok"], "hasil buruk harus tetap tampil"
    _tamper("UPDATE audit_log SET detail_json=? WHERE id=?", good, old)
    assert secure_audit.verify_chain()["ok"]

    # Same edit, found by the scheduled pass that a normal page view starts.
    _tamper("UPDATE audit_log SET detail_json='{}' WHERE id=?", old)
    assert secure_audit.verify_chain()["ok"]  # incremental view cannot see it
    with mock.patch.object(secure_audit, "CHAIN_FULL_SECONDS", 0):
        secure_audit.verify_chain()
        end = time.time() + 10
        while secure_audit._full_running and time.time() < end:
            time.sleep(0.01)
    assert secure_audit.verify_chain()["broken_id"] == old
    _tamper("UPDATE audit_log SET detail_json=? WHERE id=?", good, old)
    assert secure_audit.verify_chain()["ok"]


def test_cut_off_tail_is_detected():
    secure_audit.append("unit", "TAIL")
    assert secure_audit.verify_chain()["ok"]
    last = _one("SELECT MAX(id) FROM audit_log")
    with events.db() as c:
        row = tuple(c.execute("SELECT * FROM audit_log WHERE id=?", (last,)).fetchone())
    _tamper("DELETE FROM audit_log WHERE id=?", last)
    res = secure_audit.verify_chain()
    assert not res["ok"] and res["broken_id"] == last, res
    _tamper("INSERT INTO audit_log VALUES(%s)" % ",".join("?" * len(row)), *row)
    assert secure_audit.verify_chain()["ok"]


def test_long_names_do_not_break_the_chain():
    secure_audit.append("a" * 300, "B" * 300, {"x": "é"})
    assert secure_audit.verify_chain(full=True)["ok"]


# ── L7 / E3: request audit ───────────────────────────────────────────────────
def test_sensitive_requests_are_written_once():
    client = TestClient(webapp.app)
    token = auth.create_session(auth.get_user_by_username(auth.list_users()[0]["username"]))["token"]
    h = {"Authorization": "Bearer " + token}

    def counts():
        return (_one("SELECT COUNT(*) FROM audit_log WHERE action='sensitive_access'"),
                _one("SELECT COUNT(*) FROM audit WHERE action='sensitive_access'"))
    log0, legacy0 = counts()
    for _ in range(5):
        client.get("/admin/phase3-read", headers=h)
    assert counts() == (log0 + 1, legacy0), "GET berulang harus satu baris"
    for _ in range(3):
        client.post("/admin/phase3-write", headers=h)
    assert counts() == (log0 + 4, legacy0), "setiap perubahan tetap dicatat"
    client.get("/admin/phase3-read?x=1", headers=h)
    assert counts()[0] == log0 + 5
    secure_audit.flush_access()
    assert counts()[0] == log0 + 6
    with events.db() as c:
        row = c.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    detail = json.loads(row["detail_json"])
    assert detail["repeat"] == 4 and row["target"] == "/admin/phase3-read", detail
    assert row["actor_id"] and secure_audit.verify_chain(full=True)["ok"]


def test_request_audit_runs_off_the_event_loop():
    names = []
    with mock.patch.object(webapp, "_sensitive_audit_write",
                           side_effect=lambda *a: names.append(threading.current_thread().name)):
        client = TestClient(webapp.app)
        client.get("/admin/x", headers={"Authorization": "Bearer x"})
        client.get("/api/dlp/remote/x", headers={"Authorization": "Bearer x"})
    assert len(names) == 2 and not any("MainThread" in n or "portal" in n for n in names), names
    assert names[1].startswith("ra"), names


# ── E1 / E9: SSH terminal ────────────────────────────────────────────────────
class _ShellServer(paramiko.ServerInterface):
    def check_auth_none(self, username):
        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username):
        return "none"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_pty_request(self, *a):
        return True

    def check_channel_shell_request(self, channel):
        return True


_HOST_KEY = paramiko.ECDSAKey.generate()


class _Ssh:
    """Real Paramiko client and server over a socket pair; the shell echoes."""

    def __init__(self, delay: float = 0.0):
        time.sleep(delay)
        a, b = socket.socketpair()
        self.server = paramiko.Transport(b)
        self.server.add_server_key(_HOST_KEY)
        self.server.start_server(event=threading.Event(), server=_ShellServer())
        self.client = paramiko.Transport(a)
        self.client.connect(username="u")
        self.client.auth_none("u")
        self.closed = threading.Event()

    def invoke_shell(self, **_kw):
        chan = self.client.open_session()
        chan.get_pty()
        chan.invoke_shell()
        remote = self.server.accept(5)

        def shell():
            while True:
                data = remote.recv(1024)
                if not data:
                    return
                if data == b"exit\n":
                    remote.send_exit_status(0)
                    remote.close()
                    return
                remote.sendall(b"echo:" + data)
        threading.Thread(target=shell, daemon=True).start()
        return chan

    def close(self):
        self.client.close()
        self.server.close()
        self.closed.set()


class _Ws:
    headers = {"host": "t", "origin": "http://t"}
    cookies = {"garuda_token": "x"}

    def __init__(self):
        self.inbox: asyncio.Queue = asyncio.Queue()
        self.sent: list[bytes] = []
        self.closed = None

    async def accept(self):
        pass

    async def receive_bytes(self):
        data = await self.inbox.get()
        if data is None:
            raise WebSocketDisconnect(1001)
        return data

    async def send_bytes(self, data):
        self.sent.append(data)

    async def close(self, code=1000, reason=""):
        self.closed = code


async def _until(cond, timeout: float = 5) -> None:
    end = time.monotonic() + timeout
    while not cond():
        assert time.monotonic() < end, "timeout"
        await asyncio.sleep(0.005)


def _terminal(scenario, delay: float = 0.0):
    made: list[_Ssh] = []

    def client(*_a, **_k):
        made.append(_Ssh(delay))
        return made[-1]

    async def run():
        ws = _Ws()
        task = asyncio.create_task(terminal.terminal_ws(ws, 1))
        out = await scenario(ws, task, made)
        await asyncio.wait_for(task, 5)
        await _until(made[0].closed.is_set)
        assert ws.closed == 1000
        return out
    server = {"name": "n", "host": "h", "ssh_port": 22, "user": "u"}
    with mock.patch.object(terminal, "_lookup", return_value=("admin", server)), \
            mock.patch.object(fleet, "_client", side_effect=client):
        return asyncio.run(run())


def test_terminal_connect_does_not_block_the_loop():
    async def scenario(ws, _task, _made):
        worst, last = 0.0, time.monotonic()
        end = last + 0.8
        while last < end:
            await asyncio.sleep(0.005)
            now = time.monotonic()
            worst, last = max(worst, now - last), now
        await ws.inbox.put(b"hi\n")
        await _until(lambda: b"echo:hi\n" in b"".join(ws.sent))
        await ws.inbox.put(None)
        return worst
    worst = _terminal(scenario, delay=0.6)
    assert worst < 0.3, "event loop beku %.2fs" % worst


def test_terminal_closes_when_the_browser_leaves():
    async def scenario(ws, task, made):
        await ws.inbox.put(b"a\n")
        await _until(lambda: b"echo:a\n" in b"".join(ws.sent))
        assert not task.done() and not made[0].closed.is_set()
        await ws.inbox.put(None)  # tab closed while the remote shell stays open
    _terminal(scenario)
    end = time.time() + 5
    while time.time() < end and not _one("SELECT COUNT(*) FROM audit WHERE action='TERM_CLOSE' "
                                         "AND detail LIKE '%by=browser'"):
        time.sleep(0.02)
    assert _one("SELECT COUNT(*) FROM audit WHERE action='TERM_CLOSE' AND detail LIKE '%by=browser'")


def test_terminal_closes_when_the_shell_exits():
    async def scenario(ws, _task, _made):
        await ws.inbox.put(b"exit\n")  # browser keeps its WebSocket open
    _terminal(scenario)


def test_terminal_idle_timeout():
    async def scenario(_ws, _task, _made):
        pass
    with mock.patch.object(terminal, "IDLE_SECONDS", 0.2), \
            mock.patch.object(terminal, "_CHECK_SECONDS", 0.05):
        _terminal(scenario)


def test_idle_terminal_does_not_poll():
    calls = []
    real = paramiko.Channel.recv_ready

    async def scenario(ws, _task, _made):
        await ws.inbox.put(b"a\n")
        await _until(lambda: b"echo:a\n" in b"".join(ws.sent))
        calls.clear()
        await asyncio.sleep(1.2)
        n = len(calls)
        await ws.inbox.put(None)
        return n
    with mock.patch.object(paramiko.Channel, "recv_ready",
                           lambda self: calls.append(1) or real(self)):
        assert _terminal(scenario) <= 3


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
