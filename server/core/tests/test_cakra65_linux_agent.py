"""CAKRA-65: Python agent on Ubuntu/Linux, panel side and packaging.

- the agent's OS (X-Cakra-OS) is stored per PC, cleaned, kept when an older
  agent pulls without it, and shown in the three PC lists;
- dlp_agent_status gets the column on an existing database;
- the Linux installer passes bash -n (and shellcheck when installed), keeps the
  Windows installer's rules (https, token, pins, panel check first, uninstall code);
- the bundle builder makes a reproducible Linux tarball next to the zip;
- the Panduan has the Linux install section.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra65_linux_agent.py
"""
from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import tarfile
import traceback
try:  # CAKRA-57: temp dirs removed on exit
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra65-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import (auth, dlp, dlp_device_policy, dlp_playbooks,  # noqa: E402
                         dlp_policy, events, secure_audit, siem, soar)

ROOT = Path(__file__).resolve().parents[3]
AGENT = ROOT / "agent" / "python"
UI = ROOT / "server" / "web" / "templates" / "ui"
JS = ROOT / "server" / "web" / "ui" / "assets" / "js" / "pages"
INSTALLER = AGENT / "install-linux.sh"
client = TestClient(webapp.app)


def _boot() -> None:
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    for mod in (siem, soar, dlp, dlp_playbooks, dlp_policy, dlp_device_policy):
        mod.init_db()
    auth.ensure_superadmin()


def _os_of(host: str) -> str:
    return {h["host"]: h.get("agent_os") for h in dlp_policy.fleet("default")["hosts"]}.get(host)


# ── panel ───────────────────────────────────────────────────────────────────
def test_config_pull_records_os() -> None:
    made = dlp.create_ingest_token("endpoint", "ubuntu", host="UBU-01")
    h = {"X-DLP-Token": made["token"], "X-Cakra-Host": "UBU-01",
         "X-Cakra-Agent-Version": "2.11.0", "X-Cakra-Policy-Version": "0",
         "X-Cakra-OS": "Ubuntu 24.04.1 LTS"}
    r = client.get("/api/dlp/agent/config", headers=h)
    assert r.status_code == 200, r.text
    assert _os_of("UBU-01") == "Ubuntu 24.04.1 LTS"
    usb = {x["host"]: x for x in dlp_device_policy.hosts("default")}
    assert usb["UBU-01"]["agent_os"] == "Ubuntu 24.04.1 LTS", usb
    # an older agent on the same PC (no header) keeps the known OS
    del h["X-Cakra-OS"]
    h["X-Cakra-Agent-Version"] = "2.10.0"
    assert client.get("/api/dlp/agent/config", headers=h).status_code == 200
    assert _os_of("UBU-01") == "Ubuntu 24.04.1 LTS"


def test_os_is_cleaned() -> None:
    dlp_policy.record("default", "WIN-01", "2.11.0", "0", "local", agent_os="Windows 10")
    assert _os_of("WIN-01") == "Windows 10"
    dlp_policy.record("default", "EVIL-01", "2.11.0", "0", "local",
                      agent_os='<img src=x onerror=alert(1)>"\r\nX: ' + "y" * 100)
    got = _os_of("EVIL-01")
    assert "<" not in got and '"' not in got and "\n" not in got and len(got) <= 64, got
    assert dlp_policy.clean_os("  Ubuntu   22.04  ") == "Ubuntu 22.04"


def test_column_added_to_existing_table() -> None:
    with events.db() as c:
        c.execute("ALTER TABLE dlp_agent_status DROP COLUMN agent_os")
    dlp_policy.init_db()
    with events.db() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(dlp_agent_status)")}
    assert "agent_os" in cols
    dlp_policy.init_db()   # idempotent


def test_pc_lists_show_os() -> None:
    for name in ("index.js", "pengaturan.js", "pengaturan-usb.js"):
        assert "h.agent_os" in (JS / name).read_text(encoding="utf-8"), name
    assert "pages/index.js?v=4" in (UI / "index.html").read_text(encoding="utf-8")
    page = (UI / "pengaturan.html").read_text(encoding="utf-8")
    assert "pages/pengaturan.js?v=4" in page and "pages/pengaturan-usb.js?v=2" in page


def test_guide_has_linux_section() -> None:
    html = (UI / "panduan.html").read_text(encoding="utf-8")
    start = html.index('id="agen-linux"')
    sec = html[start:html.index("Masa uji coba", start)]
    for needle in ("install-linux.sh", "CAKRA_DLP_TOKEN", "--policy-key-pin", "--uninstall",
                   "clamav", "Ubuntu 22.04", "systemctl status cakra-dlp",
                   "Belum tersedia di Linux"):
        assert needle in sec, needle
    assert 'href="#agen-linux"' in html


# ── agent package ───────────────────────────────────────────────────────────
def test_installer_syntax_and_lint() -> None:
    r = subprocess.run(["bash", "-n", str(INSTALLER)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert os.access(INSTALLER, os.X_OK), "install-linux.sh must be executable in git"
    sc = shutil.which("shellcheck")
    if sc:
        r = subprocess.run([sc, str(INSTALLER)], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout


def test_installer_keeps_the_windows_rules() -> None:
    sh = INSTALLER.read_text(encoding="utf-8")
    assert "Panel harus https://" in sh and "--allow-insecure" in sh
    assert "CAKRA_DLP_TOKEN" in sh and "is_hex64" in sh
    # the panel check runs before anything on the PC changes
    assert sh.index("panel_check.py\" --panel-url") < sh.index('say "Memasang agent ke')
    # uninstall: code through env, refused = exit 3, nothing removed before the check
    un = sh[sh.index("# UNINSTALL"):sh.index("# Validasi parameter")]
    assert 'CAKRA_UNINSTALL_CODE="$UNINSTALL_CODE"' in un
    assert un.index("uninstall_guard") < un.index("rm -rf")
    assert "0o600" in sh and "chmod 0700" in sh
    r = subprocess.run(["bash", str(INSTALLER), "--uninstall", "--prefix",
                        tmpdir(prefix="c65-none-")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "tidak terpasang" in r.stdout, r.stdout + r.stderr
    r = subprocess.run(["bash", str(INSTALLER), "--panel-url", "http://x", "--token", "t",
                        "--prefix", tmpdir(prefix="c65-http-")], capture_output=True,
                       text=True, timeout=60)
    assert r.returncode == 1 and "https" in r.stderr, r.stderr


def test_windows_installer_ships_the_platform_layer() -> None:
    ps = (AGENT / "Install-PythonAgent.ps1").read_text(encoding="utf-8")
    req = ps.split("$required = @(", 1)[1].split(")", 1)[0]
    tracked = ps.split("$tracked = @(", 1)[1].split(")", 1)[0]
    assert '"cakra_platform.py"' in req and '"cakra_platform.py"' in tracked
    assert '"malware/clamav.py"' in tracked
    integ = (AGENT / "cakra_integrity.py").read_text(encoding="utf-8")
    assert '"cakra_platform.py"' in integ and '"malware/clamav.py"' in integ


def _builder():
    spec = importlib.util.spec_from_file_location(
        "bundle65", ROOT / "deploy" / "build-python-agent-bundle.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_bundle_builds_linux_tarball() -> None:
    b = _builder()
    assert {"cakra_platform.py", "malware/clamav.py"} <= set(b.FILES)
    assert "install-linux.sh" in b.LINUX_FILES and "install-linux.sh" not in b.FILES
    assert not [f for f in b.LINUX_FILES if f.endswith(".ps1")]
    assert "dlp_service_windows.py" not in b.LINUX_FILES
    outs = [tmpdir(prefix="c65-bundle-a-"), tmpdir(prefix="c65-bundle-b-")]
    for out in outs:
        b.main(["--out", out])
    ver = b.version()
    tgz = [Path(o) / ("cakra-dlp-linux-%s.tar.gz" % ver) for o in outs]
    assert tgz[0].read_bytes() == tgz[1].read_bytes(), "tarball not reproducible"
    digest = (Path(outs[0]) / (tgz[0].name + ".sha256")).read_text().split()[0]
    import hashlib
    assert digest == hashlib.sha256(tgz[0].read_bytes()).hexdigest()
    with tarfile.open(tgz[0]) as t:
        members = {m.name: m for m in t.getmembers()}
        prefix = "cakra-dlp-linux-%s/" % ver
        assert members[prefix + "install-linux.sh"].mode == 0o755
        assert members[prefix + "dlp_agent.py"].mode == 0o644
        assert prefix + "malware/clamav.py" in members and prefix + "cakra_platform.py" in members
        assert all(m.uid == 0 and m.name.startswith(prefix.rstrip("/")) for m in members.values())
        for name in b.LINUX_FILES:
            data = t.extractfile(members[prefix + name]).read()
            assert data == (AGENT / name).read_bytes(), name
    # the committed downloads are left alone (the release rebuilds them)
    assert (Path(outs[0]) / ("cakra-dlp-python-%s.zip" % ver)).is_file()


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
    sys.exit(main())
