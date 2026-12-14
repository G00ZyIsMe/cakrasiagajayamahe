"""CAKRA-40: server side of the security review (M5, M6, M9, N1-N4, N7).

Run from the project root:
    python3 -m server.core.tests.test_cakra40_server
"""
from __future__ import annotations

import hashlib
import json
import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-c40-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi import HTTPException  # noqa: E402

from server.core import (dlp, dlp_policy, events, fleet, iam, pam_access,  # noqa: E402
                         remote_recording as rec, secure_audit, tenancy)


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    dlp.init_db()
    for mod in (iam, pam_access):
        if hasattr(mod, "init_db"):
            mod.init_db()
    rec.init_db() if hasattr(rec, "init_db") else None
    tenancy.create_tenant("acme")


def _stats(now: float, start_back: float = 3600, counts=None) -> dict:
    return {"window_start": now - start_back, "window_end": now - start_back + 600,
            "counts": counts or {"NO_MATCH": 3}}


# ── M5 ──────────────────────────────────────────────────────────────────────
def test_stats_total_is_clamped() -> None:
    now = time.time()
    try:
        dlp.parse_decision_stats({**_stats(now), "counts": {"A": 10_000_000, "B": 10_000_000,
                                                            "C": 10_000_000}}, now)
    except ValueError:
        return
    raise AssertionError("a window with 30M events must be refused")


def test_stats_rows_per_host_and_hosts_per_tenant() -> None:
    now = time.time()
    old_rows, old_hosts = dlp.STATS_MAX_ROWS_HOST, dlp.STATS_MAX_HOSTS
    dlp.STATS_MAX_ROWS_HOST, dlp.STATS_MAX_HOSTS = 3, 2
    try:
        with events.db() as c:
            for i in range(6):
                st = {"window_start": now - 9000 + i * 10, "window_end": now - 8000 + i * 10,
                      "counts": {"NO_MATCH": 1}, "samples": []}
                dlp._store_stats(c, "acme", "pc-a", st, now)
            n = c.execute("SELECT COUNT(*) FROM dlp_decision_stats WHERE tenant_id='acme' "
                          "AND host='pc-a'").fetchone()[0]
            assert n == 3, n
            kept = [r[0] for r in c.execute("SELECT window_start FROM dlp_decision_stats WHERE "
                                            "host='pc-a' ORDER BY window_start")]
            assert kept[-1] == now - 9000 + 50, "the newest windows stay"
            dlp._store_stats(c, "acme", "pc-b", st, now)
            try:
                dlp._store_stats(c, "acme", "pc-c", st, now)
            except ValueError:
                pass
            else:
                raise AssertionError("third host must be refused")
            # a repeat of an existing window is still a quiet duplicate
            assert dlp._store_stats(c, "acme", "pc-b", st, now) is False
            # another tenant has its own room
            assert dlp._store_stats(c, "default", "pc-c", st, now) is True
    finally:
        dlp.STATS_MAX_ROWS_HOST, dlp.STATS_MAX_HOSTS = old_rows, old_hosts


def test_policy_version_above_issued_is_ignored() -> None:
    dlp_policy.save({"watch_paths": ["C:\\Data"]}, "adm", "acme")
    cur = dlp_policy.fleet("acme")  # works with no PCs
    assert cur is not None
    dlp_policy.record("acme", "pc-evil", "2.6.0", "1000000000", "applied")
    dlp_policy.record("acme", "pc-ok", "2.6.0", "1", "applied")
    with events.db() as c:
        rows = {r["host"]: r["policy_version"] for r in c.execute(
            "SELECT host, policy_version FROM dlp_agent_status WHERE tenant_id='acme'")}
    assert rows["pc-evil"] == 0 and rows["pc-ok"] == 1, rows
    nxt = dlp_policy.save({"watch_paths": ["C:\\Data", "D:\\X"]}, "adm", "acme")
    assert nxt["version"] == 2, nxt["version"]
    # a poisoned row that is already in the table does not lift the next version either
    with events.db() as c:
        c.execute("UPDATE dlp_agent_status SET policy_version=999999999 WHERE host='pc-evil'")
    nxt = dlp_policy.save({"watch_paths": ["C:\\Data"]}, "adm", "acme")
    assert nxt["version"] == 3, nxt["version"]


def test_status_rows_per_tenant() -> None:
    old = dlp_policy.STATUS_MAX_ROWS_TENANT
    dlp_policy.STATUS_MAX_ROWS_TENANT = 5
    try:
        dlp_policy.record("default", "quiet-pc", "2.6.0", "0")
        for i in range(12):
            dlp_policy.record("acme", "fake-%d" % i, "2.6.0", "0")
        with events.db() as c:
            n = c.execute("SELECT COUNT(*) FROM dlp_agent_status WHERE tenant_id='acme'"
                          ).fetchone()[0]
            other = c.execute("SELECT COUNT(*) FROM dlp_agent_status WHERE host='quiet-pc'"
                              ).fetchone()[0]
        assert n == 5 and other == 1, (n, other)
    finally:
        dlp_policy.STATUS_MAX_ROWS_TENANT = old


# ── M6 ──────────────────────────────────────────────────────────────────────
def _png_header(w: int, h: int, size: int) -> bytes:
    import struct
    head = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", w, h)
    return head + b"\x08\x02\x00\x00\x00" + b"\x00" * max(0, size - len(head) - 5)


def test_image_size_is_sanity_checked() -> None:
    assert rec._image_size(rec.KIND_PNG, _png_header(1920, 1080, 200_000)) == (1920, 1080)
    assert rec._image_size(rec.KIND_PNG, _png_header(4_000_000_000, 4_000_000_000, 500)) == (0, 0)
    assert rec._image_size(rec.KIND_PNG, _png_header(8192, 8192, 100_000)) == (0, 0)
    assert rec._image_size(rec.KIND_PNG, _png_header(4096, 4096, 300)) == (0, 0)  # px per byte
    assert rec._image_size(rec.KIND_PNG, _png_header(0, 100, 500)) == (0, 0)


def test_tenant_quota() -> None:
    old = os.environ.get("REMOTE_RECORDING_QUOTA_MB")
    os.environ["REMOTE_RECORDING_QUOTA_MB"] = "100"
    os.environ["REMOTE_RECORDING_TENANT_QUOTA_PERCENT"] = "50"
    os.environ["REMOTE_RECORDING_MIN_FREE_MB"] = "0"
    try:
        rec._tenant_cache["at"] = 0.0
        with events.db() as c:
            c.execute("DELETE FROM remote_recordings")
            for rid, tenant, n in (("r1", "acme", 60 * 1024 * 1024),
                                   ("r2", "default", 1024)):
                c.execute("INSERT INTO remote_recordings(id,session_id,tenant_id,started_at,"
                          "status,frames_bytes) VALUES(?,?,?,?,?,?)",
                          (rid, "s-" + rid, tenant, time.time(), "ready", n))
        rec._tenant_cache["at"] = 0.0
        assert "tenant" in rec._over_quota(1024, "acme"), "acme is above its half"
        assert rec._over_quota(1024, "default") == ""
        # a single tenant on the box may use the whole quota
        with events.db() as c:
            c.execute("DELETE FROM remote_recordings WHERE id='r2'")
        rec._tenant_cache["at"] = 0.0
        assert rec._over_quota(1024, "acme") == ""
    finally:
        with events.db() as c:
            c.execute("DELETE FROM remote_recordings")
        os.environ.pop("REMOTE_RECORDING_TENANT_QUOTA_PERCENT", None)
        if old is None:
            os.environ.pop("REMOTE_RECORDING_QUOTA_MB", None)
        else:
            os.environ["REMOTE_RECORDING_QUOTA_MB"] = old
        rec._tenant_cache["at"] = 0.0


def test_player_html_escapes() -> None:
    assert "html_mod.escape" in open(rec.__file__).read()
    import html
    meta = {"host": "<img src=x onerror=alert(1)>", "started": "t"}
    title = html.escape("%s %s" % (meta["host"], meta["started"]))
    assert "<img" not in title and "&lt;img" in title


# ── M9 ──────────────────────────────────────────────────────────────────────
def test_server_redacts_unmasked_evidence() -> None:
    assert dlp.safe_evidence("nik:3201****0001,kartu_kredit:41****11") == \
        "nik:3201****0001,kartu_kredit:41****11"
    assert dlp.safe_evidence("3201234567890001") == "redacted"
    assert dlp.safe_evidence("password:hunter2,nik:3201****0001") == "redacted,nik:3201****0001"
    assert dlp.safe_evidence("password:****") == "password:****"
    assert dlp.safe_evidence("private_key:header") == "private_key:header"
    assert dlp.safe_evidence("") == ""


def test_web_evidence_keeps_masks_only() -> None:
    ok = "nik x1: 3201******0001; password x1: password=********"
    assert dlp.safe_web_evidence(ok) == ok
    assert dlp.safe_web_evidence("kartu_kredit x1: 4111 **** **** 1111") != "redacted"
    assert dlp.safe_web_evidence("nik x1: 3201234567890001") == "redacted"
    assert dlp.safe_web_evidence("hello 4111111111111111") == "redacted"
    assert dlp.safe_web_evidence("nik x1: 3201******0001; 4111111111111111") == \
        "nik x1: 3201******0001; redacted"


# ── N1 ──────────────────────────────────────────────────────────────────────
class _Key:
    def __init__(self, blob: bytes):
        self.blob = blob

    def asbytes(self) -> bytes:
        return self.blob


def test_host_key_pin_full_and_legacy() -> None:
    key = _Key(b"host-key-bytes")
    full = hashlib.sha256(key.blob).hexdigest()

    class Cli:
        pass

    c = Cli()
    fleet._PinnedHostKeyPolicy(None).missing_host_key(c, "h", key)
    assert c._garuda_new_fp == full and len(full) == 64
    fleet._PinnedHostKeyPolicy(full).missing_host_key(Cli(), "h", key)
    fleet._PinnedHostKeyPolicy(full[:16]).missing_host_key(Cli(), "h", key)  # saved before
    for bad in ("0" * 64, "0" * 16, full[:15] + ("0" if full[15] != "0" else "1")):
        try:
            fleet._PinnedHostKeyPolicy(bad).missing_host_key(Cli(), "h", key)
        except Exception:
            continue
        raise AssertionError("wrong pin accepted: %s" % bad)


# ── N2 / N3 ─────────────────────────────────────────────────────────────────
def test_odd_input_is_400_not_500() -> None:
    try:
        pam_access._target_fields("default", {"unit_id": "abc"}, {"protocol": "ssh"})
    except HTTPException as e:
        assert e.status_code == 400
    else:
        raise AssertionError("unit_id abc")
    who = {"id": 1, "username": "x"}
    for kw in ({"start_at": "nan"}, {"hours": "nan"}, {"hours": "inf"}, {"end_at": "x"}):
        try:
            pam_access.create_request("default", who, 1, "alasan cukup", **kw)
        except HTTPException as e:
            assert e.status_code in (400, 403, 404), (kw, e.status_code)
        except Exception as e:  # noqa: BLE001
            raise AssertionError("%s -> %r" % (kw, e))


def test_bad_secret_leaves_no_target() -> None:
    body = {"name": "half-made", "host": "10.0.0.5", "protocol": "ssh", "login_user": "root",
            "auth_kind": "key", "secret": "not a key"}
    try:
        pam_access.create_target("default", body, "adm")
    except HTTPException as e:
        assert e.status_code == 400
    else:
        raise AssertionError("bad key accepted")
    with events.db() as c:
        n = c.execute("SELECT COUNT(*) FROM pam_targets WHERE name='half-made'").fetchone()[0]
    assert n == 0, "target must not be stored"


def main() -> int:
    _boot()
    failed = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print("PASS", name)
        except AssertionError as e:
            failed += 1
            print("FAIL", name, "->", e)
        except Exception as e:  # noqa: BLE001
            failed += 1
            print("ERROR", name, "->", type(e).__name__, e)
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
