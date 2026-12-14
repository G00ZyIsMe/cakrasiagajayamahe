"""CAKRA-43: the APIs of the removed modules are off unless CAKRA_LEGACY_MODULES=1.

Off: every legacy route answers 404 to every role (superadmin too) and to
anonymous callers, legacy WebSockets close, /openapi.json leaves them out and
their background jobs do not start. On: they behave as before. The DLP, PAM,
IAM, Remote Assist and account routes work the same either way.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra43_legacy_off.py
"""
from __future__ import annotations

import os
import re
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import traceback
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra43-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ["ENABLE_REMOTE_ASSIST"] = "true"
os.environ.pop("CAKRA_LEGACY_MODULES", None)  # the default: off

from fastapi.testclient import TestClient  # noqa: E402
from starlette.routing import Route, WebSocketRoute  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import (auth, dlp, dlp_playbooks, edr, events, legacy, lifecycle,  # noqa: E402
                         remote_assist, siem, soar)

ROOT = Path(__file__).resolve().parents[3]
PW = "Rahasia#2026x"
ROLES = ("superadmin", "admin", "operator", "supervisor", "investigator", "auditor", "user")
client = TestClient(webapp.app)  # no "with": startup is tested on its own below


def _boot() -> None:
    for mod in (events, auth, siem, edr, soar, dlp, dlp_playbooks, remote_assist):
        mod.init_db()
    for mod in (webapp.c2, webapp.casemgmt, webapp.dspm, webapp.ueba, webapp.hunts, webapp.runtime,
                webapp.identity, webapp.sigma, webapp.misp, webapp.vulnmgmt, webapp.deception,
                webapp.dlp_connectors, webapp.secure_audit, webapp.pam_access):
        if hasattr(mod, "init_db"):
            mod.init_db()
    auth.ensure_superadmin()
    soar.ensure_dlp_playbooks()


_HEADS: dict[str, dict] = {}


def _head(role: str) -> dict:
    if role not in _HEADS:
        name = "%s-c43" % role
        if not auth.get_user_by_username(name):
            auth.create_user(name, PW, role, actor="admin")
        _HEADS[role] = {"Authorization": "Bearer " +
                        auth.create_session(auth.get_user_by_username(name))["token"]}
    return _HEADS[role]


@contextmanager
def _legacy(on: bool):
    old = os.environ.get(legacy.ENV)
    os.environ[legacy.ENV] = "1" if on else "0"
    try:
        yield
    finally:
        if old is None:
            os.environ.pop(legacy.ENV, None)
        else:
            os.environ[legacy.ENV] = old


def _url(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "1", path)


def _legacy_routes():
    for r in webapp.app.routes:
        if isinstance(r, Route):
            for m in sorted(r.methods - {"HEAD"}):
                if legacy.is_legacy(m, r.path):
                    yield m, r.path
        elif isinstance(r, WebSocketRoute) and legacy.is_legacy("GET", r.path):
            yield "WS", r.path


# ── the switch itself ─────────────────────────────────────────────────────
def test_off_by_default():
    os.environ.pop(legacy.ENV, None)
    assert not legacy.enabled()
    for v in ("1", "true", "YES", " on "):
        with mock.patch.dict(os.environ, {legacy.ENV: v}):
            assert legacy.enabled(), v
    for v in ("0", "", "false", "off", "no"):
        with mock.patch.dict(os.environ, {legacy.ENV: v}):
            assert not legacy.enabled(), v


def test_map_covers_the_old_modules():
    routes = list(_legacy_routes())
    paths = {p for _, p in routes}
    for prefix in ("/api/c2/", "/api/fleet/", "/api/edr/", "/api/radar/", "/api/hunting/",
                   "/api/hunts", "/api/sandbox/", "/api/agents", "/api/agent/", "/api/sigma/",
                   "/api/identity/", "/api/misp/", "/api/vuln/", "/api/deception/", "/api/ot/",
                   "/api/siem/ingest", "/api/siem/sources", "/api/soar/runs", "/api/soar/generate"):
        assert any(p.startswith(prefix) for p in paths), prefix
    assert ("WS", "/ws/terminal/{server_id}") in routes
    assert ("POST", "/api/c2/implants") in routes and ("GET", "/api/c2/implants/{implant_id}/download") in routes
    assert ("DELETE", "/api/soar/playbooks/{playbook_id}") in routes
    assert ("POST", "/api/radar/chat") in routes and ("POST", "/api/radar/v2/agent") in routes
    # shared groups: what the DLP pages call stays
    for m, p in (("GET", "/api/siem/state"), ("POST", "/api/siem/incidents"),
                 ("GET", "/api/siem/incidents/{incident_id}"), ("HEAD", "/api/siem/state"),
                 ("POST", "/api/siem/incidents/{incident_id}/note"),
                 ("POST", "/api/siem/detections/{det_id}/status"), ("GET", "/api/soar/state"),
                 ("PATCH", "/api/soar/playbooks/{playbook_id}"), ("POST", "/api/soar/hubs/{hub_id}/test"),
                 ("GET", "/report.html"), ("GET", "/api/reports"), ("GET", "/api/agentx"),
                 ("GET", "/ws/dlp/remote/agent"), ("GET", "/ws/pam/1")):
        assert not legacy.is_legacy(m, p), (m, p)


def test_nothing_current_calls_a_gated_route():
    """Pages, shared JS and the agents: a gated path here would break them."""
    files = [*(ROOT / "server/web/templates/ui").glob("*.html"),
             *(ROOT / "server/web/ui/assets/js/pages").glob("*.js"),
             ROOT / "server/web/ui/assets/js/garuda.js", ROOT / "server/web/static/cakra-auth.js",
             *(ROOT / "agent/python").glob("*.py"), *(ROOT / "agent/windows").glob("*.ps1"),
             *(ROOT / "agent/browser-extension/src").rglob("*.js"), ROOT / "deploy/fresh-install.sh"]
    found = 0
    for f in files:
        text = f.read_text(errors="replace")
        for m in re.finditer(r"""(/(?:api|ws)/[A-Za-z0-9_/.-]*)""", text):
            path = m.group(1).rstrip("/.") or "/"
            found += 1
            methods = ("GET",) if path.endswith(("/state", "/health")) else ("GET", "POST", "PUT")
            if path.startswith(("/api/soar/", "/api/siem/")):
                continue  # method-specific; checked one by one in test_map_covers_the_old_modules
            assert not any(legacy.is_legacy(x, path) for x in methods), (f.name, path)
    assert found > 100, found


# ── off ───────────────────────────────────────────────────────────────────
def test_off_every_legacy_route_is_404_for_everyone():
    heads = [{}] + [_head(r) for r in ROLES]
    checked = 0
    with _legacy(False):
        for method, path in _legacy_routes():
            if method == "WS":
                continue
            for h in heads:
                r = client.request(method, _url(path), headers=h, json={})
                assert r.status_code == 404 and r.json() == {"detail": "Not Found"}, \
                    (method, path, h and "role", r.status_code)
                checked += 1
    assert checked > 100 * len(heads), checked


def test_off_legacy_websocket_closes():
    with _legacy(False):
        try:
            with client.websocket_connect("/ws/terminal/1", headers=_head("superadmin")) as ws:
                ws.receive_text()
            raise AssertionError("terminal WebSocket stayed open")
        except WebSocketDisconnect as exc:
            assert exc.code == 1000, exc.code


def test_off_schema_leaves_legacy_out():
    with _legacy(False):
        paths = client.get("/openapi.json").json()["paths"]
    assert "/api/c2/state" not in paths and "/api/fleet/state" not in paths
    assert "/api/siem/sources" not in paths and "/api/siem/ingest" not in paths
    assert "delete" not in paths["/api/soar/playbooks/{playbook_id}"]
    assert "patch" in paths["/api/soar/playbooks/{playbook_id}"]
    for p in ("/api/dlp/state", "/api/siem/state", "/api/pam/targets", "/api/dlp/ingest"):
        assert p in paths, p
    with _legacy(True):
        assert "/api/c2/state" in client.get("/openapi.json").json()["paths"]


# ── on ────────────────────────────────────────────────────────────────────
def test_on_legacy_routes_behave_as_before():
    with _legacy(True):
        su = _head("superadmin")
        for url in ("/api/c2/state", "/api/fleet/state", "/api/edr/state", "/api/hunts",
                    "/api/siem/search?q=x", "/api/siem/sources/health", "/api/sigma/state",
                    "/api/metrics/summary", "/api/xdr/graph", "/api/vuln/state", "/api/deception/state"):
            r = client.get(url, headers=su)
            assert r.status_code == 200, (url, r.status_code, r.text[:200])
        assert client.get("/api/c2/state").status_code == 401
        assert client.get("/api/c2/state", headers=_head("user")).status_code == 403
        assert client.get("/api/edr/state", headers=_head("user")).status_code == 403
        assert client.post("/api/siem/ingest", json={"events": []}).status_code in (401, 403)
        r = client.post("/api/c2/listeners", headers=_head("operator"),
                        json={"name": "t", "proto": "https", "host": "127.0.0.1", "port": 18443})
        assert r.status_code == 200, r.text[:200]
        assert client.get("/api/c2/state", headers=su).json()["listeners"]
        assert client.get("/api/report", headers=su).status_code == 404  # handler: no report yet
        try:
            with client.websocket_connect("/ws/terminal/1") as ws:
                ws.receive_text()
        except WebSocketDisconnect as exc:
            assert exc.code != 1000, exc.code  # the handler's own refusal, not the gate


# ── DLP, PAM, Remote Assist and accounts: the same either way ─────────────
_KEPT_GET = ("/api/dlp/state", "/api/dlp/flow", "/api/dlp/reasons", "/api/dlp/tokens",
             "/api/dlp/playbooks", "/api/dlp/remote/state", "/api/dlp/remote/agents",
             "/api/dlp/remote/recordings", "/api/dlp/remote/consent-modes", "/api/dlp/agent/policy",
             "/api/dlp/connectors", "/api/dlp/suppressions", "/api/dspm/state", "/api/ueba/users",
             "/api/siem/state", "/api/soar/state", "/api/summary", "/api/settings/overview",
             "/api/state", "/api/tenants", "/api/users", "/api/pam/targets", "/api/pam/requests",
             "/api/pam/settings", "/api/iam/me", "/api/iam/units", "/admin/overview",
             "/admin/alerts", "/api/me", "/api/mode")
_PAGES = ("/", "/index.html", "/dlp.html", "/report.html", "/playbooks.html", "/remote.html",
          "/admin.html", "/users.html", "/akses", "/pengaturan", "/panduan", "/my.html")


def _kept_round(on: bool) -> None:
    with _legacy(on):
        su = _head("superadmin")
        for url in _KEPT_GET:
            r = client.get(url, headers=su)
            assert r.status_code == 200, (on, url, r.status_code, r.text[:200])
        assert client.get("/api/health").status_code == 200
        user = _head("user")
        for url in ("/my/status", "/my/alerts", "/api/me", "/auth/me", "/api/iam/me"):
            assert client.get(url, headers=user).status_code == 200, (on, url)
        assert client.get("/api/dlp/state", headers=user).status_code == 403
        for page in _PAGES:
            r = client.get(page, headers=su, follow_redirects=False)
            assert r.status_code == 200, (on, page, r.status_code)
        # DLP ingest with an agent token, then the case work the DLP page does
        r = client.post("/api/dlp/tokens", json={"channel": "endpoint", "expires_days": 7}, headers=su)
        assert r.status_code == 200, r.text[:200]
        body = {"channel": "endpoint", "events": [{"path": "C:\\data\\nik.txt", "evidence": "NIK 3171234567890123"}]}
        r = client.post("/api/dlp/ingest", json=body, headers={"X-DLP-Token": r.json()["token"]})
        assert r.status_code == 200, r.text[:200]
        inc = client.post("/api/siem/incidents", json={"title": "c43", "severity": "high"}, headers=su)
        assert inc.status_code == 200, inc.text[:200]
        iid = inc.json()["incident"]["id"] if "incident" in inc.json() else inc.json()["id"]
        assert client.get("/api/siem/incidents/%s" % iid, headers=su).status_code == 200
        assert client.post("/api/siem/incidents/%s/note" % iid, json={"note": "n"}, headers=su).status_code == 200
        pid = client.get("/api/soar/state", headers=su).json()["playbooks"][0]["id"]
        r = client.patch("/api/soar/playbooks/%s" % pid, json={"enabled": True}, headers=su)
        assert r.status_code == 200, r.text[:200]
        # the remote agent socket is not the gate's: it refuses for its own reason
        try:
            with client.websocket_connect("/ws/dlp/remote/agent") as ws:
                ws.receive_text()
        except WebSocketDisconnect as exc:
            assert exc.code != 1000, exc.code


def test_kept_routes_with_legacy_off():
    _kept_round(False)


def test_kept_routes_with_legacy_on():
    _kept_round(True)


# ── background jobs ───────────────────────────────────────────────────────
def _started_jobs(on: bool) -> tuple[set, set]:
    loops: dict[str, object] = {}
    jobs: set[str] = set()
    with _legacy(on), \
            mock.patch.object(lifecycle, "start_loop", lambda name, _i, tick: loops.__setitem__(name, tick)), \
            mock.patch.object(lifecycle, "job", lambda name, *_a, **_k: jobs.add(name)), \
            mock.patch.object(lifecycle, "claim", lambda: None), \
            mock.patch.object(remote_assist, "start_sweeper", lambda: None):
        webapp._startup()
        loops["ops-scheduler"]()
    return set(loops), jobs


def test_background_jobs_follow_the_switch():
    loops, jobs = _started_jobs(False)
    assert "patrol" not in loops and "ops-scheduler" in loops, loops
    assert not jobs & {"hunts", "source-health"}, jobs
    assert {"siem-maintenance", "dlp-spool", "dlp-connectors", "dspm", "pam-expiry"} <= jobs, jobs
    loops, jobs = _started_jobs(True)
    assert {"patrol", "ops-scheduler"} <= loops, loops
    assert {"hunts", "source-health", "dlp-spool", "pam-expiry"} <= jobs, jobs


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
