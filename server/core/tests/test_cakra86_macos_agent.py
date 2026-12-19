"""CAKRA-86: Python agent on macOS 13+, panel side and packaging.

- the panel stores and cleans the macOS OS label (X-Cakra-OS with the CPU kind);
- install-macos.sh, macos/postinstall and macos/build-pkg.sh pass bash -n (and
  shellcheck when installed), keep the Linux/Windows installer rules (https,
  token, pins, panel check first, uninstall code) and never run a python that
  a user owns before checking it;
- a --prefix install (no root, no launchctl) writes a 0600 config, a valid
  LaunchDaemon plist and the newsyslog file;
- the bundle builder makes a reproducible macOS tarball next to the zip and the
  Linux tarball, without .pkg/.dmg on Linux;
- the Panduan has the Mac section with both install paths and Gatekeeper.

Run from the project root:
    PYTHONPATH=. python server/core/tests/test_cakra86_macos_agent.py
"""
from __future__ import annotations

import importlib.util
import json
import os
import plistlib
import shutil
import stat
import subprocess
import sys
import tarfile
import traceback
try:  # CAKRA-57: temp dirs removed on exit
    from _tmpdirs import tmpdir  # noqa: E402
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-cakra86-test-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from fastapi.testclient import TestClient  # noqa: E402

from server import app as webapp  # noqa: E402
from server.core import (auth, dlp, dlp_device_policy, dlp_playbooks,  # noqa: E402
                         dlp_policy, events, secure_audit, siem, soar)

ROOT = Path(__file__).resolve().parents[3]
AGENT = ROOT / "agent" / "python"
UI = ROOT / "server" / "web" / "templates" / "ui"
INSTALLER = AGENT / "install-macos.sh"
SCRIPTS = (INSTALLER, AGENT / "macos" / "postinstall", AGENT / "macos" / "build-pkg.sh")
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
def test_macos_label_is_kept() -> None:
    assert dlp_policy.clean_os("macOS 15.4.1 (Intel)") == "macOS 15.4.1 (Intel)"
    assert dlp_policy.clean_os("macOS 14.5 (Apple Silicon)") == "macOS 14.5 (Apple Silicon)"
    dlp_policy.record("default", "IMAC-01", agent_version="2.12.0",
                      agent_os="macOS 15.4.1 (Intel)")
    assert _os_of("IMAC-01") == "macOS 15.4.1 (Intel)"


def test_guide_has_mac_section() -> None:
    html = (UI / "panduan.html").read_text(encoding="utf-8")
    start = html.index('id="agen-mac"')
    sec = html[start:html.index("Masa uji coba", start)]
    for needle in ("install-macos.sh", "CAKRA_DLP_TOKEN", "--policy-key-pin", "--uninstall",
                   "shasum -a 256 -c", "Tetap Buka", "Akses Disk Penuh", "brew install clamav",
                   "com.cakra.dlp.agent", "Belum tersedia di Mac", "python.org"):
        assert needle in sec, needle
    assert 'href="#agen-mac"' in html
    # since 2.13.0 the macOS tarball and .dmg are released: linked, and the files exist
    downloads = ROOT / "server" / "web" / "static" / "downloads"
    ver = json.loads((AGENT / "dlp_config.json").read_text())["agent_version"]
    for ext in (".tar.gz", ".tar.gz.sha256", ".dmg", ".dmg.sha256"):
        name = "cakra-dlp-macos-%s%s" % (ver, ext)
        assert 'href="/static/downloads/%s"' % name in sec, name
        assert (downloads / name).is_file(), name


# ── agent package ───────────────────────────────────────────────────────────
def test_scripts_syntax_and_lint() -> None:
    sc = shutil.which("shellcheck")
    for script in SCRIPTS:
        r = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        assert r.returncode == 0, (script.name, r.stderr)
        assert os.access(script, os.X_OK), "%s must be executable in git" % script.name
        if sc:
            r = subprocess.run([sc, str(script)], capture_output=True, text=True)
            assert r.returncode == 0, (script.name, r.stdout)


def test_installer_keeps_the_rules() -> None:
    sh = INSTALLER.read_text(encoding="utf-8")
    assert "Panel harus https://" in sh and "--allow-insecure" in sh
    assert "CAKRA_DLP_TOKEN" in sh and "is_hex64" in sh
    assert sh.index("panel_check.py\" --panel-url") < sh.index('say "Memasang agent ke')
    un = sh[sh.index("# UNINSTALL"):sh.index("# Validasi parameter")]
    assert 'CAKRA_UNINSTALL_CODE="$UNINSTALL_CODE"' in un
    assert un.index("uninstall_guard") < un.index("rm -rf")
    assert un.index("uninstall_guard") < un.index("MacBackend")   # USB lifted only after the code
    assert "0o600" in sh and "chmod 0700" in sh
    # a python owned by a user is checked without being run, and refused by default
    fp = sh[sh.index("find_python() {"):sh.index("stop_daemon() {")]
    assert fp.index("python_is_root_owned") < fp.index('"$p" -I -c')
    assert "--allow-user-python" in sh and "readlink -f" in sh
    assert "launchctl bootstrap system" in sh and "KeepAlive" in sh and "plutil -lint" in sh
    assert "Full Disk Access" in sh
    r = subprocess.run(["bash", str(INSTALLER), "--uninstall", "--prefix",
                        tmpdir(prefix="c86-none-")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "tidak terpasang" in r.stdout, r.stdout + r.stderr
    r = subprocess.run(["bash", str(INSTALLER), "--panel-url", "http://x", "--token", "t",
                        "--prefix", tmpdir(prefix="c86-http-")], capture_output=True,
                       text=True, timeout=60)
    assert r.returncode == 1 and "https" in r.stderr, r.stderr


def test_prefix_install_writes_config_and_plist() -> None:
    p = Path(tmpdir(prefix="c86-prefix-"))
    (p / "Users" / "rangga" / "Documents").mkdir(parents=True)
    (p / "Users" / "Shared" / "Documents").mkdir(parents=True)
    env = dict(os.environ, CAKRA_DLP_TOKEN="cakra_dlp_" + "x" * 20)
    r = subprocess.run(["bash", str(INSTALLER), "--panel-url", "https://panel.example",
                        "--prefix", str(p), "--skip-panel-check", "--skip-deps"],
                       capture_output=True, text=True, timeout=300, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    app = p / "Library" / "Application Support" / "CakraDlp"
    cfg_path = p / "etc" / "cakra-dlp" / "dlp_config.json"
    assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600
    cfg = json.loads(cfg_path.read_text())
    assert cfg["dlp_token"] == env["CAKRA_DLP_TOKEN"] and cfg["mode"] == "detect"
    assert cfg["watch_paths"] == [str(p / "Users" / "rangga" / "Documents")]   # no Shared
    assert cfg["agent_state_dir"] == str(p / "var" / "db" / "cakra-dlp" / "state")
    assert "clipboard" not in cfg["daemon_vectors"] and "print" not in cfg["daemon_vectors"]
    with open(p / "Library" / "LaunchDaemons" / "com.cakra.dlp.agent.plist", "rb") as f:
        pl = plistlib.load(f)
    assert pl["Label"] == "com.cakra.dlp.agent" and pl["KeepAlive"] is True
    assert pl["UserName"] == "root" and pl["Umask"] == 0o077
    assert pl["ProgramArguments"][0] == str(app / "venv" / "bin" / "python3")
    assert pl["ProgramArguments"][5] == str(app / "dlp_agent.py")     # path with a space
    assert "--daemon" in pl["ProgramArguments"] and str(cfg_path) in pl["ProgramArguments"]
    assert (app / "integrity.json").is_file() and (app / "cakra_platform.py").is_file()
    assert not (app / "macos").exists() and not (app / "tests").exists()
    log_conf = (p / "etc" / "newsyslog.d" / "com.cakra.dlp.agent.conf").read_text()
    assert "agent.log\t640\t5\t5120" in log_conf
    # uninstall without the panel code changes nothing
    r = subprocess.run(["bash", str(INSTALLER), "--uninstall", "--prefix", str(p)],
                       capture_output=True, text=True, timeout=60,
                       env={k: v for k, v in os.environ.items() if k != "CAKRA_UNINSTALL_CODE"})
    assert r.returncode == 1 and "Kode uninstall" in r.stderr, r.stderr
    assert cfg_path.is_file() and app.is_dir()


def test_postinstall_reads_conf_without_sourcing() -> None:
    sh = (AGENT / "macos" / "postinstall").read_text(encoding="utf-8")
    assert "source " not in sh and "\n. " not in sh
    assert "PANEL_URL) " in sh and "TOKEN) " in sh and "POLICY_KEY_PIN) " in sh
    assert 'CAKRA_DLP_TOKEN="$TOKEN"' in sh          # token through env, not argv
    assert "'%Lp' \"$SYS_CONF\")\" != \"600\"" in sh  # system conf must be root 0600


def _builder():
    spec = importlib.util.spec_from_file_location(
        "bundle86", ROOT / "deploy" / "build-python-agent-bundle.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_bundle_builds_macos_tarball() -> None:
    b = _builder()
    assert "install-macos.sh" in b.MACOS_FILES and "install-linux.sh" not in b.MACOS_FILES
    assert "install-macos.sh" not in b.FILES and "install-macos.sh" not in b.LINUX_FILES
    assert {"macos/postinstall", "macos/build-pkg.sh", "macos/BACA-DULU.txt"} <= set(b.MACOS_FILES)
    assert not [f for f in b.MACOS_FILES if f.endswith(".ps1")]
    outs = [tmpdir(prefix="c86-bundle-a-"), tmpdir(prefix="c86-bundle-b-")]
    for out in outs:
        b.main(["--out", out, "--no-pkg"])
    ver = b.version()
    tgz = [Path(o) / ("cakra-dlp-macos-%s.tar.gz" % ver) for o in outs]
    assert tgz[0].read_bytes() == tgz[1].read_bytes(), "tarball not reproducible"
    import hashlib
    digest = (Path(outs[0]) / (tgz[0].name + ".sha256")).read_text().split()[0]
    assert digest == hashlib.sha256(tgz[0].read_bytes()).hexdigest()
    with tarfile.open(tgz[0]) as t:
        members = {m.name: m for m in t.getmembers()}
        prefix = "cakra-dlp-macos-%s/" % ver
        for exe in ("install-macos.sh", "macos/postinstall", "macos/build-pkg.sh"):
            assert members[prefix + exe].mode == 0o755, exe
        assert members[prefix + "dlp_agent.py"].mode == 0o644
        for name in b.MACOS_FILES:
            data = t.extractfile(members[prefix + name]).read()
            assert data == (AGENT / name).read_bytes(), name
    assert (Path(outs[0]) / ("cakra-dlp-linux-%s.tar.gz" % ver)).is_file()
    assert not list(Path(outs[0]).glob("*.dmg")) and not list(Path(outs[0]).glob("*.pkg"))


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
