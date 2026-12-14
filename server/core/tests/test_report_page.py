"""/report serves the latest generated report (it used to fail with a NameError).

Run from the project root:
    python3 -m server.core.tests.test_report_page
"""
from __future__ import annotations

import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-report-test-")
os.environ["REPORTS_DIR"] = tmpdir(prefix="garuda-report-out-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"
os.environ["CAKRA_LEGACY_MODULES"] = "1"  # CAKRA-43: this test calls legacy module APIs

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import auth, events  # noqa: E402


def main() -> None:
    events.init_db()
    auth.init_db()
    auth.ensure_superadmin()
    token = auth.create_session(auth.get_user_by_username("admin") or auth.list_users()[0])["token"]
    client = TestClient(webapp.app)
    hdr = {"Authorization": "Bearer " + token}

    r = client.get("/api/report", headers=hdr)
    assert r.status_code == 404, r.status_code  # nothing generated yet
    with open(os.path.join(os.environ["REPORTS_DIR"], "latest.html"), "w") as fh:
        fh.write("<html>laporan uji</html>")
    for path in ("/api/report", "/report"):
        r = client.get(path, headers=hdr, follow_redirects=False)
        assert r.status_code == 200 and "laporan uji" in r.text, (path, r.status_code)
    r = client.get("/report", follow_redirects=False)
    assert r.status_code in (303, 401), r.status_code
    print("PASS test_report_page")


if __name__ == "__main__":
    main()
