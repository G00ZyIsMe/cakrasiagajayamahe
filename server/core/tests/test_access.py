"""CAKRA-16: roles per route, tenant binding, hub targets, EDR keys, MFA replay,
session cache and DLP rate limit (T16 T15 P8 M15 T22 T13 T8 T12 T14).

Run from the project root:
    python3 -m server.core.tests.test_access
"""
from __future__ import annotations

import os
import re
import socket
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._pagesrc import page_source, page_script, with_scripts  # noqa: E402
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-access-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ["CAKRA_LEGACY_MODULES"] = "1"  # CAKRA-43: this test calls legacy module APIs
os.environ["ENABLE_REMOTE_ASSIST"] = "true"
os.environ.pop("GARUDA_HUB_ALLOW", None)

from concurrent.futures import CancelledError  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import (auth, dlp, dlp_playbooks, edr, events, fleet, netguard,  # noqa: E402
                         remote_assist, siem, soar, tenancy)

PW = "Rahasia#2026x"
ROLES = ("superadmin", "admin", "operator", "supervisor", "investigator", "auditor", "user")
client = TestClient(webapp.app)  # no "with": startup workers are not needed

# Any logged-in user: own account and own pages.
OWN = {"/api/me", "/api/mfa/status", "/api/mfa/enroll", "/api/mfa/confirm", "/api/mfa/disable",
       "/auth/me", "/auth/mfa/setup", "/auth/mfa/verify", "/auth/sessions",
       "/my/alerts", "/my/status", "/my/notifications", "/my/privacy", "/my/privacy-ack"}
# No session needed, or the handler checks another credential itself.
OTHER = {"/api/login", "/auth/login", "/auth/session", "/auth/logout", "/auth/refresh", "/api/health",
         "/api/stream",                       # cookie session, access.check in the handler
         "/api/report",                       # page guard + access.check
         "/pam/break-glass",                  # role check in the handler
         "/api/c2/register", "/api/c2/poll", "/api/c2/result",            # X-Implant-Key
         "/api/edr/register", "/api/edr/telemetry", "/api/edr/action-result",  # X-Agent-Key
         "/api/siem/ingest", "/api/siem/ingest/net",                      # X-Source-Token or operator
         "/api/dlp/agent/config", "/api/dlp/ingest", "/api/dlp/browser/config",  # X-DLP-Token or operator
         "/api/dlp/activity/ingest",          # CAKRA-64: X-DLP-Token (endpoint) only
         "/api/dlp/agent/uninstall", "/api/dlp/agent/uninstall/report",  # CAKRA-66: X-DLP-Token (endpoint)
         "/api/dlp/agent/update/package/{name}",                          # CAKRA-90: X-DLP-Token (endpoint)
         "/api/dlp/agent/enroll",             # CAKRA-91: enrollment code in the body, rate limited
         "/api/dlp/remote/pending", "/api/dlp/remote/sessions/{sid}/consent",  # X-Remote-Token
         "/api/dlp/connectors/{cid}/webhook",                             # HMAC signature
         "/api/v1/policies", "/api/v1/policies/{policy_id}",              # CAKRA-63: X-Cakra-Api-Key
         "/api/v1/policies/{policy_id}/enable", "/api/v1/policies/{policy_id}/disable"}
MIXED = {("POST", "/api/edr/artifacts")}  # X-Agent-Key; GET on the same path is a normal route
WEBSOCKETS = {"/ws/terminal/{server_id}", "/ws/dlp/remote/agent", "/ws/dlp/remote/{sid}",
              "/ws/pam/{request_id}"}  # CAKRA-29: approved request + window, checked in the handler
# Same answer for every tenant: public feeds, rule catalogue, global DLP settings, name list.
TENANT_FREE = re.compile(
    r"^/api/(radar/.*|hunting/.*|agent/intel|siem/mitre|tenants|dlp/mode|"
    r"dlp/playbooks/(fingerprint|agent-key))$")
# Tenant is checked against the row inside the handler.
TENANT_INSIDE = re.compile(r"^(/api/dlp/remote/sessions/\{sid\}.*|/api/dlp/remote/recordings/\{rid\}.*|/api/users.*|/admin/users.*|"
                           r"/auth/register|/pam/revoke-all/\{user_id\}|/api/tenants.*)$")


def _boot() -> None:
    for mod in (events, auth, siem, edr, soar, dlp, dlp_playbooks, remote_assist):
        mod.init_db()
    for mod in (webapp.c2, webapp.casemgmt, webapp.dspm, webapp.ueba, webapp.hunts, webapp.runtime,
                webapp.identity, webapp.sigma, webapp.misp, webapp.vulnmgmt, webapp.deception,
                webapp.dlp_connectors, webapp.secure_audit):
        mod.init_db()
    auth.ensure_superadmin()
    for name in ("acme", "beta"):
        tenancy.create_tenant(name)


def _head(role: str, tenant: str = "") -> dict:
    name = "%s-%s" % (role, tenant or "default")
    if not auth.get_user_by_username(name):
        auth.create_user(name, PW, role, actor="admin", tenant=tenant)
    return {"Authorization": "Bearer " + auth.create_session(auth.get_user_by_username(name))["token"]}


def _routes():
    for r in webapp.app.routes:
        if getattr(r, "dependant", None) and getattr(r, "methods", None):
            for m in r.methods:
                yield m, r


def _calls(dep):
    for d in dep.dependencies:
        yield d.call
        yield from _calls(d)


def _access(route) -> list[dict]:
    return [c.cakra_access for c in _calls(route.dependant) if hasattr(c, "cakra_access")]


def _raises(kind, fn, *args):
    try:
        fn(*args)
    except kind as exc:
        return exc
    raise AssertionError("tidak ada %s" % kind.__name__)


def _audit(action: str) -> dict:
    with events.db() as c:
        return dict(c.execute("SELECT * FROM audit WHERE action=? ORDER BY id DESC LIMIT 1",
                              (action,)).fetchone())


# ── T16 ───────────────────────────────────────────────────────────────────
def test_every_api_route_has_a_role_check():
    missing = [(m, r.path) for m, r in _routes()
               if r.path.startswith(("/api/", "/auth/", "/admin/", "/my/", "/pam/"))
               and not _access(r) and r.path not in OWN | OTHER and (m, r.path) not in MIXED]
    assert not missing, "route tanpa cek role: %s" % missing
    sockets = {r.path for r in webapp.app.routes if type(r).__name__ == "APIWebSocketRoute"}
    assert sockets == WEBSOCKETS, sockets ^ WEBSOCKETS


def test_every_route_open_to_tenants_names_its_tenant():
    missing = []
    for m, r in _routes():
        found = _access(r)
        if not found or any(a["platform"] for a in found) or found[0]["roles"] == ("superadmin",):
            continue
        if any(getattr(c, "cakra_tenant", False) for c in _calls(r.dependant)):
            continue
        if not TENANT_FREE.match(r.path) and not TENANT_INSIDE.match(r.path):
            missing.append((m, r.path))
    assert not missing, "route tanpa tenant: %s" % missing


def test_roles_are_refused_everywhere_they_do_not_belong():
    heads = {role: _head(role) for role in ROLES}
    n = 0
    for method, route in _routes():
        allowed = [set(a["roles"]) for a in _access(route)]
        if not allowed:
            continue
        url = re.sub(r"\{[^}]+\}", "1", route.path)
        assert client.request(method, url).status_code == 401, (method, url)
        for role in ROLES:
            if not all(role in a for a in allowed):
                r = client.request(method, url, headers=heads[role], json={})
                assert r.status_code == 403, (role, method, url, r.status_code)
                n += 1
        assert all("superadmin" in a for a in allowed), route.path
    assert n > 300, n


def test_expected_roles():
    def roles(method, path):
        return set.intersection(*[set(a["roles"]) for m, r in _routes()
                                  if m == method and r.path == path for a in _access(r)])
    ops = {"superadmin", "admin", "operator"}
    for method, path in (("GET", "/api/c2/state"), ("POST", "/api/c2/sessions/{sid}/task"),
                         ("POST", "/api/fleet/patch/{patch_id}/apply"), ("POST", "/api/fleet/enroll"),
                         ("POST", "/api/edr/actions/{action_id}/approve"), ("POST", "/api/approve/{action_id}"),
                         ("GET", "/api/edr/agents/{build_id}/download"), ("PUT", "/api/dlp/mode"),
                         ("POST", "/api/agent/run"), ("POST", "/api/identity/disable")):
        assert roles(method, path) == ops, (path, roles(method, path))
    assert roles("GET", "/api/siem/state") == set(ROLES) - {"user"}
    assert roles("POST", "/api/siem/incidents") == set(ROLES) - {"user", "auditor"}
    assert roles("POST", "/api/soar/hubs") == ops | {"supervisor"}
    assert roles("DELETE", "/api/tenants/{name}") == {"superadmin"}


def test_reads_still_work_for_staff():
    for role in ROLES[:-1]:
        head = _head(role)
        for url in ("/api/state", "/api/siem/state", "/api/edr/state", "/api/soar/state", "/api/dlp/state",
                    "/api/dspm/state", "/api/fleet/state", "/api/ueba/users", "/api/siem/sources/health",
                    "/api/dlp/playbooks", "/api/dlp/remote/state", "/api/tenants", "/api/hunts",
                    "/api/metrics/summary", "/api/xdr/graph", "/api/siem/search?q=x"):
            r = client.get(url, headers=head)
            assert r.status_code == 200, (role, url, r.status_code, r.text[:200])
    head = _head("user")
    for url in ("/api/me", "/my/alerts", "/my/status", "/my/notifications", "/auth/me"):
        assert client.get(url, headers=head).status_code == 200, url


def test_pages_per_role():
    def get(role, url):
        return client.get(url, headers=_head(role), follow_redirects=False)
    for url in ("/", "/siem", "/edr.html", "/terminal", "/admin", "/report", "/dlp"):
        r = get("user", url)
        assert r.status_code == 303 and r.headers["location"] == "/my", (url, r.status_code)
    assert get("user", "/my").status_code == 200
    for url in ("/users", "/users.html", "/admin", "/admin.html"):
        assert get("auditor", url).status_code == 403, url
        assert get("superadmin", url).status_code == 200, url
    assert get("auditor", "/dlp").status_code == 200
    assert client.get("/", follow_redirects=False).status_code == 200  # login overlay


def test_pages_kept_and_removed():
    """CAKRA-26: the DLP pages are left, the old addresses lead to the DLP page."""
    def get(role, url):
        return client.get(url, headers=_head(role) if role else {}, follow_redirects=False)
    kept = ("dlp", "report", "index", "my", "admin", "users", "remote",  # playbooks: CAKRA-80
            "akses",  # akses: CAKRA-29
            "pengaturan",  # CAKRA-35, admins only
            "panduan",  # CAKRA-42, every role
            "aktivitas")  # CAKRA-64
    templates = webapp.UI_TPL_PATH
    assert {p.stem for p in templates.glob("*.html")} == set(kept)
    for name in kept:
        page = get("superadmin", f"/{name}.html")
        assert page.status_code == 200 and page.text == (templates / f"{name}.html").read_text(), name
        if name != "report":  # /report is the generated report, not a page
            assert get("superadmin", f"/{name}").text == page.text, name
    for url in ("/", "/dashboard", "/dashboard.html"):
        assert get("superadmin", url).text == (templates / "index.html").read_text(), url

    for name in webapp._REMOVED_PAGES:
        for url in (f"/{name}", f"/{name}.html"):
            for role in ("superadmin", "operator", "auditor"):
                r = get(role, url)
                assert (r.status_code, r.headers.get("location")) == (302, "/dlp.html"), (role, url)
            r = get("", url)
            assert r.status_code == 303 and r.headers["location"] == "/?next=" + url, url
    for url in ("/api/edr/state", "/api/fleet/state", "/api/c2/state", "/api/sandbox/health"):
        assert get("superadmin", url).status_code == 200, url  # the modules stay


def test_no_link_to_a_removed_page():
    web = webapp.TPL_PATH.parent
    dead = re.compile(r"""["'`(=]/?(%s)(\.html)?(?=[#?"'`)])""" % "|".join(webapp._REMOVED_PAGES))
    files = [*webapp.TPL_PATH.rglob("*.html"), web / "ui" / "assets" / "js" / "garuda.js"]
    assert {p.parent.name for p in webapp.TPL_PATH.rglob("*.html")} == {"ui"}  # one template folder
    for path in files:
        text = path.read_text()
        assert 'class="sidebar"' not in text, path
        for no, line in enumerate(text.splitlines(), 1):
            for hit in dead.finditer(line):
                word = hit.group(0)
                assert not ("/" in word or ".html" in word), (path.name, no, line.strip()[:160])


def test_pages_dlp_wording_and_one_logo():
    """CAKRA-27: no lab wording on the pages; CAKRA-47: the logo paths live in BRAND."""
    web = webapp.TPL_PATH.parent
    shell = web / "ui" / "assets" / "js" / "garuda.js"
    lab = re.compile(r"lab merah|scope-locked|lingkup|rules of engagement|jalankan pipeline", re.I)
    for path in [*webapp.UI_TPL_PATH.glob("*.html"), shell]:
        hit = lab.search(path.read_text())
        assert not hit, (path.name, hit.group(0))
    assert (web / "ui" / "assets" / "logo-mark.png").is_file()
    # CAKRA-28: unit and position are shown on the users page through the IAM members API
    assert "/api/iam/members" in page_source(webapp.UI_TPL_PATH / "users.html")
    assert "logo: A + 'logo-mark.png'" in shell.read_text()
    head = _head("superadmin")
    assert client.get("/static/ui/assets/logo-mark.png", headers=head).status_code == 200


def test_panel_ingest_needs_an_operator():
    body = {"channel": "email", "events": [{"subject": "x"}]}
    assert client.post("/api/dlp/ingest", json=body, headers=_head("auditor")).status_code == 403
    assert client.post("/api/dlp/ingest", json=body, headers=_head("operator")).status_code == 200
    made = dlp.create_ingest_token("email", "t", allow_legacy=True)
    assert client.post("/api/dlp/ingest", json=body, headers={"X-DLP-Token": made["token"]}).status_code == 200
    net = {"text": "x", "format": "auto"}
    assert client.post("/api/siem/ingest/net", json=net, headers=_head("user")).status_code == 403
    src = siem.create_source("fw-acc")
    assert client.post("/api/siem/ingest", json={"events": []},
                       headers={"X-Source-Token": src["token"]}).status_code == 200


def test_terminal_role_and_actor():
    def connect(role):
        token = _head(role)["Authorization"].split()[1]
        try:
            with client.websocket_connect("/ws/terminal/7", headers={
                    "cookie": "garuda_token=" + token, "origin": "http://testserver"}) as ws:
                ws.receive_bytes()
                ws.receive_bytes()
        except WebSocketDisconnect as exc:
            return exc.code
        except CancelledError:  # the test client sometimes cancels a handler that is closing
            return None
    server = {"name": "srv", "host": "172.28.100.9", "ssh_port": 22, "user": "root"}
    with mock.patch.object(fleet, "_server", return_value=server), \
            mock.patch.object(fleet, "_client", side_effect=OSError("mati")):
        for role in ("user", "auditor", "supervisor", "investigator"):
            assert connect(role) == 4403, role
        connect("operator")
    assert _audit("TERM_OPEN")["actor"] == "operator-default"
    assert _audit("TERM_ERR")["actor"] == "operator-default"


# ── T15 / P8 ──────────────────────────────────────────────────────────────
def _tenant_rows(name: str) -> dict:
    now = time.time()
    siem.ingest(name + "/fw", [{"ts": now, "type": "log", "detail": "rahasia-" + name}], tenant=name)
    det = siem.store_detection({"ts": now, "rule_id": "X", "category": "c", "description": "", "title": "t",
                                "entity": "ent-" + name, "severity": "high"}, name + "/fw", name)["id"]
    inc = siem.create_incident("inc-" + name, "high", [det], "", "tes")["id"]
    obs = webapp.casemgmt.add_observable(inc, "ip", "203.0.113.9")["id"]
    evi = webapp.casemgmt.add_evidence(inc, "e.txt", content="isi")["id"]
    pb = dlp_playbooks.create_playbook({"name": "pb-" + name, "rules": [
        {"rule_type": "keyword", "name": "k", "config": {"keywords": ["NIK"]}}]}, "tes", name)
    pb = pb.get("id") or pb["playbook"]["id"]
    return {"det": det, "inc": inc, "obs": obs, "evi": evi, "pb": pb,
            "src": siem.create_source("s-" + name, tenant=name)["id"]}


def test_users_stay_in_their_tenant():
    acme, beta = _tenant_rows("acme"), _tenant_rows("beta")
    with events.db() as c:
        assert c.execute("SELECT tenant_id FROM siem_incidents WHERE id=?", (acme["inc"],)).fetchone()[0] == "acme"
    head = _head("admin", "acme")
    for url in ("/api/siem/state", "/api/siem/search", "/api/state", "/api/dlp/tokens", "/api/xdr/graph",
                "/api/dlp/playbooks", "/admin/alerts", "/api/metrics/summary", "/api/siem/sources/health"):
        r = client.get(url, headers=head)
        assert r.status_code == 200, (url, r.text)
        assert "beta" not in r.text, url
        assert client.get(url, headers={**head, "X-Garuda-Tenant": "acme"}).status_code == 200
        assert client.get(url, params={"tenant": "acme"}, headers=head).status_code == 200
        for foreign in ("beta", "default", "%%%"):
            assert client.get(url, headers={**head, "X-Garuda-Tenant": foreign}).status_code == 403, url
            assert client.get(url, params={"tenant": foreign}, headers=head).status_code == 403, url
    assert "rahasia-acme" in client.get("/api/siem/search", headers=head).text
    assert client.get("/api/tenants", headers=head).json()["tenants"] == ["acme"]
    by_id = (("GET", "/api/siem/incidents/%(inc)d", None), ("GET", "/api/siem/incidents/%(inc)d/timeline", None),
             ("GET", "/api/siem/incidents/%(inc)d/evidence", None),
             ("GET", "/api/siem/incidents/%(inc)d/observables", None),
             ("POST", "/api/siem/incidents/%(inc)d/note", {"note": "n"}),
             ("POST", "/api/siem/incidents/%(inc)d/status", {"status": "closed"}),
             ("POST", "/api/siem/incidents/%(inc)d/assign", {"assignee": "x"}),
             ("POST", "/api/siem/detections/%(det)d/status", {"status": "ack"}),
             ("GET", "/api/siem/evidence/%(evi)d/download", None),
             ("GET", "/admin/alerts/%(det)d", None), ("POST", "/admin/alerts/%(det)d/ack", None),
             ("GET", "/api/dlp/playbooks/%(pb)d", None), ("GET", "/api/dlp/playbooks/%(pb)d/history", None),
             ("POST", "/api/dlp/playbooks/%(pb)d/test", {"text": "x"}),
             ("POST", "/api/siem/sources/%(src)d/enabled", {"enabled": True}),
             ("DELETE", "/api/siem/observables/%(obs)d", None),
             ("DELETE", "/api/siem/sources/%(src)d", None))
    for method, url, body in by_id:
        r = client.request(method, url % beta, json=body, headers=head)
        assert r.status_code == 404, (method, url, r.status_code, r.text[:200])
        assert client.request(method, url % acme, json=body, headers=head).status_code == 200, (method, url)
    assert client.get("/api/dlp/playbooks/%d/diff?a=1&b=1" % beta["pb"], headers=head).status_code == 400
    r = client.post("/api/siem/incidents", json={"title": "x", "detection_ids": [beta["det"]]}, headers=head)
    assert r.status_code == 404
    # data of the installation itself is not for another tenant
    for url in ("/api/fleet/state", "/api/c2/state", "/api/edr/state", "/api/soar/state", "/admin/audit"):
        assert client.get(url, headers=head).status_code == 403, url
    # an admin of the default tenant is bound too; a superadmin is not
    home = client.get("/api/state", headers=_head("admin")).text
    assert "ent-acme" not in home and "ent-beta" not in home
    boss = client.get("/api/state", headers=_head("superadmin")).text
    assert "ent-acme" in boss and "ent-beta" in boss
    assert client.get("/api/siem/state?tenant=beta", headers=_head("superadmin")).json()["tenant"] == "beta"


def test_admin_manages_only_own_tenant():
    head, boss = _head("admin", "acme"), _head("superadmin")
    _head("operator", "beta")
    victim = auth.get_user_by_username("operator-beta")
    for method, url, body in (("PUT", "/api/users/%d", {"password": "Baru#12345"}), ("DELETE", "/api/users/%d", None),
                              ("POST", "/api/users/%d/mfa-reset", None), ("POST", "/admin/users/%d/mfa-reset", None),
                              ("PATCH", "/admin/users/%d/role", {"role": "admin"}),
                              ("PATCH", "/admin/users/%d/disable", {"is_active": False}),
                              ("POST", "/pam/revoke-all/%d", None)):
        assert client.request(method, url % victim["id"], json=body, headers=head).status_code == 404, url
    for url in ("/api/users", "/admin/users"):
        assert {u["tenant_id"] for u in client.get(url, headers=head).json()["users"]} == {"acme"}
        assert {"acme", "beta", "default"} <= {u["tenant_id"] for u in client.get(url, headers=boss).json()["users"]}
    new = {"username": "baru-acme", "password": PW, "role": "operator"}
    assert client.post("/api/users", json={**new, "tenant": "beta"}, headers=head).status_code == 403
    made = client.post("/api/users", json=new, headers=head).json()["user"]
    assert made["tenant_id"] == "acme"
    url = "/api/users/%d" % made["id"]
    assert client.put(url, json={"tenant": "beta"}, headers=head).status_code == 403
    for bad in ("", "tidak-ada", "ac me"):
        assert client.put(url, json={"tenant": bad}, headers=boss).status_code == 400, bad
    old = auth.create_session(auth.get_user_by_username("baru-acme"))["token"]
    assert auth.validate_token(old)
    assert client.put(url, json={"tenant": "beta"}, headers=boss).json()["user"]["tenant_id"] == "beta"
    assert not auth.validate_token(old), "sesi lama masih di tenant lama"
    assert "masih punya" in str(_raises(ValueError, tenancy.delete_tenant, "beta", True))


def test_remote_sessions_stay_in_their_tenant():
    remote_assist.provision_agent("pc-beta", "PC", "tes", "beta")
    head = _head("admin", "acme")
    assert client.post("/api/dlp/remote/sessions", json={"agent_id": "pc-beta"}, headers=head).status_code == 400
    assert client.delete("/api/dlp/remote/agents/pc-beta", headers=head).status_code == 404
    sid = remote_assist.create_session("admin-beta", "pc-beta", "x", "beta")["id"]
    assert client.get("/api/dlp/remote/sessions/" + sid, headers=head).status_code == 403
    assert client.post("/api/dlp/remote/sessions/%s/terminate" % sid, headers=head).status_code == 403
    assert client.get("/api/dlp/remote/sessions/" + sid, headers=_head("superadmin")).status_code == 200


def test_existing_users_move_to_default():
    _head("operator")
    with events.db() as c:
        before = c.execute("SELECT id, username, role, password_hash FROM users ORDER BY id").fetchall()
        saved = c.execute("SELECT id, tenant_id FROM users").fetchall()
        c.execute("ALTER TABLE users DROP COLUMN tenant_id")
    auth.init_db()
    auth.init_db()
    with events.db() as c:
        after = c.execute("SELECT id, username, role, password_hash FROM users ORDER BY id").fetchall()
        assert [tuple(r) for r in before] == [tuple(r) for r in after]
        assert {r[0] for r in c.execute("SELECT DISTINCT tenant_id FROM users")} == {"default"}
        c.executemany("UPDATE users SET tenant_id=? WHERE id=?", [(r["tenant_id"], r["id"]) for r in saved])
    auth._bump_revocations()


# ── M15 ───────────────────────────────────────────────────────────────────
def _resolver(*ips):
    def fake(host, port, *_a, type=socket.SOCK_STREAM, **_k):
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, type, 0, "", (ip, port)) for ip in ips]
    return mock.patch.object(netguard.socket, "getaddrinfo", fake)


def test_internal_hub_targets_are_refused():
    n = len(soar.list_hubs())
    for url in ("http://127.0.0.1:8080/x", "http://localhost/x", "http://169.254.169.254/latest", "http://[::1]/",
                "http://10.1.2.3/", "http://192.168.1.1", "http://172.16.0.1", "http://100.64.0.1", "http://0.0.0.0",
                "http://[::ffff:127.0.0.1]/", "http://2130706433/", "http://[fd00::1]/", "http://[64:ff9b::7f00:1]/",
                "https://user@127.0.0.1/", "http://:80/", "http://1.1.1.1:99999/"):
        for kind in ("webhook", "slack"):
            _raises(ValueError, soar.create_hub, "x", kind, {"url": url})
    for host in ("127.0.0.1", "10.0.0.5", "localhost"):
        _raises(netguard.Blocked, soar.create_hub, "x", "syslog", {"host": host})
    assert len(soar.list_hubs()) == n
    assert soar.create_hub("ok", "webhook", {"url": "https://1.1.1.1/hook"})["ok"]
    assert soar.create_hub("mail", "imap", {"host": "10.0.0.5", "user": "u", "password": "p"})["ok"]


def test_hub_address_is_checked_again_when_sending():
    with _resolver("93.184.216.34"):
        hook = soar.create_hub("wh", "webhook", {"url": "http://hook.example/x"})["id"]
        log = soar.create_hub("sl", "syslog", {"host": "log.example"})["id"]
    for ips in (("127.0.0.1",), ("93.184.216.34", "10.0.0.1")):
        with _resolver(*ips):
            for hid in (hook, log):
                out = soar.test_hub(hid)
                assert out == {"ok": False, "status": "error", "detail": "alamat tujuan tidak diizinkan"}, out
            _raises(netguard.Blocked, soar._notify_webhook, {"url": "http://hook.example/x"}, {}, {})
            _raises(netguard.Blocked, soar._send_syslog, {"host": "log.example"}, {}, {})


class _Hook(BaseHTTPRequestHandler):
    seen: list = []

    def do_POST(self):  # noqa: N802
        _Hook.seen.append(self.path)
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(302 if self.path == "/pindah" else 200)
        self.send_header("Location", "/tujuan")
        self.end_headers()

    do_GET = do_POST  # noqa: N815

    def log_message(self, *_a):
        pass


def test_allowlist_redirect_and_generic_errors():
    srv = HTTPServer(("127.0.0.1", 0), _Hook)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % srv.server_port
    try:
        with mock.patch.dict(os.environ, GARUDA_HUB_ALLOW="syslog.lan, 127.0.0.0/8"), \
                mock.patch.object(soar.mail_quarantine, "RETRY_DELAYS", ()):
            ok = soar.create_hub("a", "webhook", {"url": base + "/ok"})["id"]
            assert soar.test_hub(ok)["detail"] == "webhook 200"
            moved = soar.create_hub("b", "webhook", {"url": base + "/pindah"})["id"]
            assert soar.test_hub(moved)["detail"] == "webhook HTTP 302"
            assert "/tujuan" not in _Hook.seen
            closed = soar.create_hub("c", "webhook", {"url": "http://127.0.0.1:1/"})["id"]
            out = soar.test_hub(closed)
            assert not out["ok"] and "refused" not in out["detail"].lower() and "Errno" not in out["detail"], out
            with _resolver("10.9.9.9"):
                assert netguard.resolve("SYSLOG.lan", 514)
                _raises(netguard.Blocked, netguard.resolve, "lain.lan", 514)
        assert soar.test_hub(ok)["ok"] is False, "allowlist dihapus"
    finally:
        srv.shutdown()
        srv.server_close()


# ── T22 / T8 ──────────────────────────────────────────────────────────────
def test_mfa_reset_has_one_set_of_rules():
    boss = auth.get_user_by_username("superadmin")
    with events.db() as c:
        c.execute("UPDATE users SET mfa_secret='JBSWY3DPEHPK3PXP', mfa_enabled=1 WHERE id=?", (boss["id"],))
    for url in ("/api/users/%d/mfa-reset", "/admin/users/%d/mfa-reset"):
        assert client.post(url % boss["id"], headers=_head("admin")).status_code == 403, url
    assert auth.get_user_by_id(boss["id"])["mfa_enabled"] == 1
    sup = auth.create_user("sup-mfa", PW, "supervisor", actor="admin")
    r = client.post("/api/users/%d/mfa-reset" % sup["id"], headers=_head("admin")).json()
    assert r["secret"] and r["mfa_enabled"] is False
    assert auth.login("sup-mfa", PW, mfa_code=auth.totp_code(r["secret"]))["ok"], "akun terkunci"
    with events.db() as c:
        assert c.execute("SELECT 1 FROM audit_log WHERE action='mfa_reset' AND target='sup-mfa'").fetchone()
        c.execute("UPDATE users SET mfa_secret=NULL, mfa_enabled=0 WHERE id=?", (boss["id"],))


def test_mfa_code_works_once():
    user = auth.create_user("inv-mfa", PW, "investigator", actor="admin")
    code = auth.totp_code(user["mfa_secret"])
    row = auth.get_user_by_username("inv-mfa")
    step = auth.verify_totp(user["mfa_secret"], code)
    barrier = threading.Barrier(8)

    def use(_i):
        barrier.wait()
        return auth._use_totp_step(row, step)  # every caller read the user before any wrote
    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(use, range(8))) == 1
    auth._login_lim.hits.clear()
    exc = _raises(auth.HTTPException, auth.login, "inv-mfa", PW, "c", code)
    assert exc.status_code == 401 and "sudah dipakai" in exc.detail
    assert _raises(auth.HTTPException, auth.mfa_disable, "inv-mfa", code).status_code == 401


def test_login_refresh_logout_for_every_role():
    for role in ROLES:
        name = "alur-" + role
        made = auth.create_user(name, PW, role, actor="admin")
        c = TestClient(webapp.app)
        body = {"username": name, "password": PW}
        if role in auth.MFA_ROLES:
            assert c.post("/api/login", json=body).status_code == 403
            body["mfa_code"] = auth.totp_code(made["mfa_secret"])
        out = c.post("/api/login", json=body)
        assert out.status_code == 200, (role, out.text)
        head = {"Authorization": "Bearer " + out.json()["token"]}
        assert c.get("/api/me", headers=head).json()["role"] == role
        c.cookies.clear()  # with cookies a request without our header is refused (CSRF)
        r = c.post("/auth/refresh", json={"refresh_token": out.json()["refresh_token"]})
        assert r.status_code == 200, (role, r.text)
        new = r.json()
        fresh = {"Authorization": "Bearer " + new["token"]}
        c.cookies.clear()
        assert c.get("/api/me", headers=head).status_code == 401, "token lama masih berlaku"
        assert c.get("/api/me", headers=fresh).status_code == 200
        assert c.post("/auth/logout", headers=fresh).status_code == 200
        c.cookies.clear()
        assert c.get("/api/me", headers=fresh).status_code == 401


# ── T12 ───────────────────────────────────────────────────────────────────
def test_session_check_is_cached_but_revocation_is_immediate():
    auth.create_user("cepat", PW, "operator", actor="admin")
    uid = auth.get_user_by_username("cepat")["id"]
    boss = auth.create_user("boss2", PW, "superadmin", actor="admin")["username"]
    for change in ({"role": "auditor"}, {"password": PW + "1"}, {"tenant": "acme"}, {"is_active": False}):
        token = auth.create_session(auth.get_user_by_username("cepat"))["token"]
        assert auth.token_identity(token)
        with mock.patch.object(events, "db", side_effect=AssertionError("query")):
            assert auth.token_identity(token)["username"] == "cepat"
        auth.update_user(uid, actor=boss, **change)
        assert auth.token_identity(token) is None, change
    auth.update_user(uid, is_active=True, actor=boss)
    token = auth.create_session(auth.get_user_by_username("cepat"))["token"]
    assert auth.token_identity(token)
    auth.revoke_session(token)
    assert auth.token_identity(token) is None
    short = auth.create_session(auth.get_user_by_username("cepat"), ttl=1)["token"]
    assert auth.token_identity(short)
    time.sleep(1.1)
    assert auth.token_identity(short) is None, "cache lebih lama dari sesi"


def test_revocation_during_the_check_wins():
    token = auth.create_session(auth.get_user_by_username("admin"))["token"]
    real = auth._identity_of

    def slow(row):  # the row was read, then somebody logs the session out
        auth.revoke_session(token)
        return real(row)
    with mock.patch.object(auth, "_identity_of", slow):
        auth.token_identity(token)
    assert auth.token_identity(token) is None


def test_remote_agent_poll_rarely_writes():
    token = remote_assist.provision_agent("pc-poll", "PC", "tes", "default")["token"]
    assert remote_assist.verify_agent_token(token)
    real = events.db
    with mock.patch.object(events, "db", side_effect=lambda **k: real() if not k else 1 / 0):
        assert remote_assist.verify_agent_token(token)
    remote_assist.revoke_agent("pc-poll", "tes")
    assert remote_assist.verify_agent_token(token) is None


def test_dlp_token_check_rarely_writes():
    made = dlp.create_ingest_token("endpoint", "hemat")
    assert dlp.verify_ingest_token(made["token"])

    def last():
        return next(t["last_used"] for t in dlp.list_ingest_tokens() if t["id"] == made["id"])
    first = last()
    assert first
    for _ in range(5):
        assert dlp.verify_ingest_token(made["token"])
    assert last() == first
    with events.db() as c:
        c.execute("UPDATE dlp_ingest_tokens SET last_used=last_used-61 WHERE id=?", (made["id"],))
    assert dlp.verify_ingest_token(made["token"]) and last() >= first


# ── T14 ───────────────────────────────────────────────────────────────────
def test_rate_limit_has_no_double_burst():
    dlp.set_setting("ingest_rpm", "60")
    dlp.set_setting("ingest_events_pm", "1000")
    clock = [1000.0]

    def send(n, events_count=0):
        ok = 0
        for _ in range(n):
            try:
                dlp.check_ingest_rate(99, events_count)
                ok += 1
            except dlp.RateLimitError as exc:
                assert 1 <= exc.retry_after <= 61, exc.retry_after
        return ok
    with mock.patch.object(dlp.time, "monotonic", lambda: clock[0]):
        dlp._RL_CONF.clear()
        assert send(1) == 1
        clock[0] += 59
        assert send(100) == 59
        clock[0] += 2  # over the minute mark: the old window allowed 60 more here
        assert send(100) <= 2
        clock[0] += 30
        assert 25 <= send(100) <= 35
        clock[0] += 300
        assert send(100) == 60
        clock[0] += 300
        assert send(5, 400) == 2
    dlp.set_setting("ingest_rpm", "900")
    assert dlp._rate_limits()[0] == 900, "setelan baru tidak langsung berlaku"
    dlp._RL_CONF.clear()


def test_token_lifetime_is_an_option():
    r = client.post("/api/dlp/tokens", json={"channel": "endpoint", "expires_days": 7}, headers=_head("operator"))
    assert 6 < (r.json()["expires_at"] - time.time()) / 86400 < 8


# ── T13 ───────────────────────────────────────────────────────────────────
def _key(bid: int) -> str:
    with open(edr.build_path(bid), encoding="utf-8") as f:
        return re.search(r'^AGENT_KEY = "(\w+)"$', f.read(), re.M).group(1)


def test_edr_keys_hash_rotate_revoke():
    build = edr.create_build("kunci", server_url="https://cakra.example")
    old = _key(build["id"])
    info = {"host_id": "h1", "hostname": "h1"}
    assert old not in str(edr._build(build["id"])) and "agent_key" not in build
    assert os.stat(edr.build_path(build["id"])).st_mode & 0o077 == 0
    # agent installed before the upgrade: the database still has the plain key
    with events.db() as c:
        c.execute("UPDATE edr_builds SET agent_key=? WHERE id=?", (old, build["id"]))
        for col in ("revoked_at", "prev_key", "prev_key_until"):
            c.execute("ALTER TABLE edr_builds DROP COLUMN " + col)
    edr.init_db()
    edr.init_db()
    assert old not in str(edr._build(build["id"]))
    head = {"X-Agent-Key": old}
    assert client.post("/api/edr/register", json={"info": info}, headers=head).status_code == 200
    assert client.post("/api/edr/telemetry", json=info, headers=head).status_code == 200
    assert edr.build_by_key(edr._build(build["id"])["agent_key"]) is None, "hash dipakai sebagai kunci"

    url = "/api/edr/agents/%d/" % build["id"]
    assert client.post(url + "rotate", json={}, headers=_head("auditor")).status_code == 403
    assert client.post(url + "rotate", json={}, headers=_head("operator")).status_code == 200
    new = _key(build["id"])
    assert new != old and edr.build_by_key(old) and edr.build_by_key(new), "kunci lama punya masa transisi"
    compile(open(edr.build_path(build["id"]), encoding="utf-8").read(), "agent", "exec")
    assert client.post(url + "rotate", json={"grace_hours": 0}, headers=_head("operator")).status_code == 200
    assert edr.build_by_key(old) is None and edr.build_by_key(new) is None
    last = _key(build["id"])
    assert client.post(url + "revoke", headers=_head("operator")).json()["revoked"] is True
    assert edr.build_by_key(last) is None
    assert client.post("/api/edr/telemetry", json=info, headers={"X-Agent-Key": last}).status_code == 403
    assert client.get(url + "download", headers=_head("operator")).status_code == 404
    assert client.post(url + "rotate", json={}, headers=_head("operator")).status_code == 400


def test_login_says_when_a_code_is_needed():
    auth.create_user("kode", PW, role="supervisor")
    body = {"username": "kode", "password": PW}
    r = client.post("/api/login", json=body)
    assert r.status_code == 403 and r.headers["X-Cakra-MFA"] == "required"
    r = client.post("/api/login", json={**body, "password": "salah"})
    assert r.status_code == 401 and "X-Cakra-MFA" not in r.headers
    auth._login_lim.hits.clear()  # a wrong password blocks for 10 s
    code = auth.totp_code(auth.get_user_by_username("kode")["mfa_secret"])
    assert client.post("/api/login", json={**body, "mfa_code": code}).status_code == 200
    client.cookies.clear()
    r = client.put("/api/users/%d" % auth.get_user_by_username("kode")["id"], json={"full_name": "K"},
                   headers=_head("superadmin"))
    assert r.status_code == 200 and not {"password_hash", "mfa_secret"} & set(r.json()["user"]), r.text


def test_hunts_stay_in_their_tenant():
    boss = _head("superadmin")
    acme = client.post("/api/hunts", json={"name": "acme-hunt", "query": "x"},
                       headers={**boss, "X-Garuda-Tenant": "acme"}).json()["id"]
    names = lambda head: [h["name"] for h in client.get("/api/hunts", headers=head).json()["hunts"]]
    assert "acme-hunt" in names(boss) and "acme-hunt" not in names(_head("operator"))
    for method, tail in (("POST", "/run"), ("POST", "/enabled"), ("DELETE", "")):
        r = client.request(method, "/api/hunts/%d%s" % (acme, tail), headers=_head("operator"),
                           json={"enabled": False})
        assert r.status_code == 404, (method, tail, r.status_code)
    assert client.post("/api/hunts/%d/run" % acme, headers=boss).status_code == 200


def test_edr_upload_limits():
    build = edr.create_build("batas", server_url="https://cakra.example")
    head = {"X-Agent-Key": _key(build["id"])}
    info = {"host_id": "h1", "hostname": "h1"}
    client.post("/api/edr/register", json={"info": info}, headers=head)
    art = {**info, "name": "a", "content": "x"}
    with mock.patch.object(edr, "ARTIFACTS_PER_BUILD", 2), mock.patch.object(edr, "TELEMETRY_PER_HOST", 3):
        assert [client.post("/api/edr/artifacts", json=art, headers=head).status_code for _ in range(3)] == [200, 200, 429]
        codes = [client.post("/api/edr/telemetry", json={"info": info}, headers=head).status_code
                 for _ in range(4)]  # the shape agents send
        assert codes == [200, 200, 200, 429], codes
        other = {"host_id": "h2", "hostname": "h2"}
        assert client.post("/api/edr/telemetry", json={"info": other}, headers=head).status_code == 200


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
