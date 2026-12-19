"""CAKRA-84: server/panel fixes from security review CAKRA-82.

- N8  an upload is not read before login and role are checked (PoC
      poc_b2_unauth_multipart.py: 40 of 40 MB were read before the 401)

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra84_security.py
"""
from __future__ import annotations

import asyncio
import os
import sys
try:
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import traceback
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra84-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ.setdefault("GARUDA_DEMO_MODE", "1")

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "agent" / "python"))

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import (auth, casemgmt, dlp, dlp_playbooks, events, secure_audit,  # noqa: E402
                         siem, tenancy)

PW = "Rahasia#2026x"
client = TestClient(webapp.app)


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    siem.init_db()
    casemgmt.init_db()
    dlp.init_db()
    dlp_playbooks.init_db()
    tenancy.create_tenant("acme")


def _token(role: str, tenant: str = "default") -> str:
    name = "c84-%s-%s" % (role, tenant)
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant=tenant)
    return auth.create_session(auth.get_user_by_username(name))["token"]


def _head(role: str, tenant: str = "default") -> dict:
    return {"Authorization": "Bearer " + _token(role, tenant)}


# ── N8 ───────────────────────────────────────────────────────────────────────
def _raw_upload(path: str, bearer: str = "", total_mb: int = 20) -> tuple[int, int]:
    """(status, body bytes the app pulled before it answered). Same shape as the PoC."""
    sent = {"n": 0}
    b = b"----x"
    head = (b"--" + b + b'\r\nContent-Disposition: form-data; name="file"; filename="a.bin"\r\n'
            b"Content-Type: application/octet-stream\r\n\r\n")
    chunks = [head] + [b"A" * (1024 * 1024)] * total_mb + [b"\r\n--" + b + b"--\r\n"]
    it = iter(chunks)

    async def receive():
        try:
            c = next(it)
            sent["n"] += len(c)
            return {"type": "http.request", "body": c, "more_body": True}
        except StopIteration:
            return {"type": "http.request", "body": b"", "more_body": False}
    status: dict = {}

    async def send(msg):
        if msg["type"] == "http.response.start" and "s" not in status:
            status["s"], status["at"] = msg["status"], sent["n"]
    headers = [(b"content-type", b"multipart/form-data; boundary=" + b),
               (b"content-length", str(sum(len(c) for c in chunks)).encode()), (b"host", b"t")]
    if bearer:
        headers.append((b"authorization", b"Bearer " + bearer.encode()))
    scope = {"type": "http", "method": "POST", "path": path, "raw_path": path.encode(),
             "query_string": b"", "headers": headers, "client": ("1.2.3.4", 1),
             "server": ("t", 80), "scheme": "http", "http_version": "1.1", "root_path": "",
             "app": webapp.app}
    asyncio.run(webapp.app(scope, receive, send))
    return status.get("s"), status.get("at", 0)


def test_n8_upload_refused_before_the_body_is_read() -> None:
    paths = ("/api/dlp/encrypt/decrypt", "/api/dlp/protected-docs",
             "/api/dlp/playbooks/fingerprint", "/api/siem/evidence/upload/1")
    for p in paths:
        st, read = _raw_upload(p)
        assert st == 401 and read == 0, (p, st, read)
    # logged in, wrong role: 403 before the body too
    user = _token("user")
    for p in paths:
        st, read = _raw_upload(p, user)
        assert st == 403 and read == 0, (p, st, read)
    # decrypt is for admins: an operator may upload a protected doc but not decrypt
    op = _token("operator")
    st, read = _raw_upload("/api/dlp/encrypt/decrypt", op)
    assert st == 403 and read == 0, (st, read)
    # any other multipart POST under /api/ needs a session
    st, read = _raw_upload("/api/whatever/upload")
    assert st == 401 and read == 0, (st, read)


def test_n8_allowed_uploads_still_work() -> None:
    r = client.post("/api/dlp/protected-docs", headers=_head("admin"),
                    files={"file": ("rahasia.txt", b"isi dokumen rahasia c84", "text/plain")})
    assert r.status_code == 200, r.text
    r = client.post("/api/dlp/playbooks/fingerprint", headers=_head("operator"),
                    files={"file": ("contoh.txt", b"contoh", "text/plain")})
    assert r.status_code == 200 and r.json()["size"] == 6, r.text
    r = client.post("/api/dlp/encrypt/decrypt", headers=_head("admin"),
                    files={"file": ("x.cakra", b"bukan file cakra", "application/octet-stream")})
    assert r.status_code == 400, r.text      # reached the handler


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
