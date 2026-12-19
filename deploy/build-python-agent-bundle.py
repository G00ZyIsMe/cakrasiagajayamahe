#!/usr/bin/env python3
"""Build the Python agent zip served under /static/downloads.

Run this after every change in agent/python (bump VERSION in remote_agent.py
and agent_version in dlp_config.json for a release). Also writes the Linux
package cakra-dlp-linux-<version>.tar.gz (CAKRA-65) and the macOS package
cakra-dlp-macos-<version>.tar.gz (CAKRA-86) next to the zip. On a Mac (pkgbuild +
hdiutil present) the macOS .pkg and .dmg are built too, from the tarball, by
macos/build-pkg.sh; elsewhere copy the tarball to a Mac and run that script there. Output is reproducible:
the same sources always give the same SHA-256. Only the files listed here go
in, so state, queues and databases never do; a config with a token stops the
build. server/core/tests/test_python_agent.py fails when the zip is out of date.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "agent" / "python"
OUT = ROOT / "server" / "web" / "static" / "downloads"
MTIME = 1767225600   # 2026-01-01 00:00:00 UTC, like the zip entries
FILES = ("dlp_agent.py", "cakra_shipper.py", "endpoint_vectors.py", "evidence_mask.py",
         "data_flow.py", "agent_policy.py", "scan_limits.py", "dlp_detect.py", "dlp_document.py",
         "dlp_service_windows.py",
         "remote_agent.py", "consent_ui.py", "panel_tls.py", "dlp_config.json",
         "requirements.txt", "Install-PythonAgent.ps1", "README.md",
         # 2.7.0 (CAKRA-60, Rangga's 2.5 wiring); new features are off in dlp_config.json
         "policy_engine.py", "browser_guard.py", "outlook_guard.py",
         "endpoint_visibility.py", "visibility_agent.py",
         "cakra_crypto.py", "cakra_integrity.py", "cakra_chain.py", "cakra_canary.py",
         "cakra_scoring.py", "dlp_fingerprint.py", "dlp_discovery.py",
         # CAKRA-63: USB policy set from the panel
         "usb_policy.py",
         # CAKRA-78: blocked USB -> DLP event (device connect + denied writes)
         "usb_block_events.py",
         # CAKRA-64: visibility events to /api/dlp/activity/ingest
         "activity_shipper.py",
         # CAKRA-75: connection check for the installer and --check-panel
         "panel_check.py",
         # CAKRA-81: encrypt from the panel policy + end-user popups
         "cakra_encrypt.py", "user_notice.py", "chat_guard.py",
         # CAKRA-68: on-screen watermark (user-session task)
         "cakra_watermark.py",
         # CAKRA-66: uninstall only with a code from the panel
         "uninstall_guard.py",
         # CAKRA-65: platform layer (Windows/Linux), imported by the agent on every OS
         "cakra_platform.py",
         # CAKRA-85: link-safe file operations + agent health events to the panel
         "safe_fs.py", "agent_health.py",
         # CAKRA-87: Linux desktop session (clipboard, chat apps, watermark, remote)
         "linux_desktop.py",
         # CAKRA-90: automatic agent update (signed entry, staged install, rollback)
         "cakra_updater.py",
         "native/__init__.py", "native/usb_devices.py", "native/fs_guard.py",
         "native/print_guard.py", "native/screen_guard.py",
         # CAKRA-79: malware detection phase 1
         "malware/__init__.py",
         "malware/contract.py",
         "malware/hash_detector.py",
         "malware/defender.py",
         "malware/clamav.py",
         "malware/script_detector.py",
         "malware/archive_detector.py",
         "malware/pe_static.py",
         "malware/aggregator.py",
         "malware/quarantine.py",
         "malware/hashlist.py",
         "malware/notify.py",
         "malware/scanner.py",
         # CAKRA-83: malware detection phase 2 (YARA, Office macros, AMSI, Downloads)
         "malware/yara_detector.py",
         "malware/yara_default.yar",
         "malware/macro_detector.py",
         "malware/amsi.py",
         "malware/folders.py",
         "extension/manifest.json", "extension/background.js", "extension/content.js",
         "extension/com.cakra.dlp.json", "outlook-addin/CakraOutlookAddin.cs",
         "Setup-CakraDlp.ps1", "VisibilityWatchdog.ps1", "Deploy-PythonVisibility.ps1",
         "Watch-CakraVisibility.ps1", "Get-DlpEndpointState.ps1",
         "Test-DlpPrecision.ps1", "Test-DlpEndpointVisibility.ps1",
         "Test-PythonDocumentPipeline.ps1", "Test-DlpVisibilityFull.ps1",
         "Test-DlpEncryptCopyPrint.ps1", "Test-DlpWatermark.ps1")
# CAKRA-65: Linux tarball = the same agent without the Windows-only scripts and
# helpers, plus the Linux installer. One version for both packages.
WINDOWS_ONLY = {"dlp_service_windows.py", "outlook-addin/CakraOutlookAddin.cs",
                "extension/com.cakra.dlp.json"}
LINUX_FILES = tuple(f for f in FILES if not f.endswith(".ps1") and f not in WINDOWS_ONLY) + (
    "install-linux.sh",)
# CAKRA-86: macOS tarball = the Linux file set with the macOS installer and the
# .pkg/.dmg build files instead of install-linux.sh.
MACOS_FILES = tuple(f for f in LINUX_FILES if f != "install-linux.sh") + (
    "install-macos.sh", "macos/postinstall", "macos/build-pkg.sh", "macos/BACA-DULU.txt")
EXECUTABLE = {"install-linux.sh", "install-macos.sh", "macos/postinstall", "macos/build-pkg.sh"}
# Not shipped: panel_api.py (reference panel for the 2.5 contract, not an agent part)
# and tests/ (run in the repo, see agent/python/README.md).
SECRET = re.compile(r"cakra_dlp_[A-Za-z0-9_-]{12,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.")


def version() -> str:
    code = re.search(r'^VERSION = "([\d.]+)"', (SRC / "remote_agent.py").read_text("utf-8"),
                     re.M).group(1)
    cfg = json.loads((SRC / "dlp_config.json").read_text("utf-8"))
    if cfg["agent_version"] != code:
        raise SystemExit("version differs: remote_agent.py %s, dlp_config.json %s"
                         % (code, cfg["agent_version"]))
    filled = [k for k in ("panel_url", "dlp_token", "remote_token") if cfg.get(k)]
    if filled or cfg.get("verify_tls") is not True or cfg.get("insecure_tls"):
        raise SystemExit("dlp_config.json is not a clean template: %s" % (filled or "TLS settings"))
    for name in dict.fromkeys(FILES + LINUX_FILES + MACOS_FILES):
        if SECRET.search((SRC / name).read_text("utf-8")):
            raise SystemExit("token found in " + name)
    return code


def _sha_file(target: Path) -> str:
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    (target.parent / (target.name + ".sha256")).write_text("%s  %s\n" % (digest, target.name))
    return digest


def build_tarball(target: Path, prefix: str, files=LINUX_FILES) -> str:
    """Reproducible tar.gz: fixed order, mtime, owner and gzip header."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        dirs = set()
        for name in files:
            parts = name.split("/")[:-1]
            for i in range(1, len(parts) + 1):
                d = "/".join(parts[:i])
                if d not in dirs:
                    dirs.add(d)
                    info = tarfile.TarInfo("%s/%s" % (prefix, d))
                    info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, MTIME
                    tar.addfile(info)
            data = (SRC / name).read_bytes()
            info = tarfile.TarInfo("%s/%s" % (prefix, name))
            info.size, info.mtime = len(data), MTIME
            info.mode = 0o755 if name in EXECUTABLE else 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            tar.addfile(info, io.BytesIO(data))
    with open(target, "wb") as fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=0) as gz:
            gz.write(raw.getvalue())
    return _sha_file(target)


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(OUT), help="output folder (default: static/downloads)")
    ap.add_argument("--no-pkg", action="store_true",
                    help="macOS: only the tarball, no .pkg/.dmg even on a Mac")
    args = ap.parse_args(argv)
    out = Path(args.out).resolve()
    ver = version()
    target = out / ("cakra-dlp-python-%s.zip" % ver)
    out.mkdir(parents=True, exist_ok=True)
    for old in (list(out.glob("cakra-dlp-python*.zip*")) + list(out.glob("cakra-dlp-linux-*.tar.gz*"))
                + list(out.glob("cakra-dlp-macos-*.tar.gz*"))):
        old.unlink()
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
        for name in FILES:
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, (SRC / name).read_bytes())
    print(target, _sha_file(target))
    # CAKRA-65: Linux package next to the zip
    tgz = out / ("cakra-dlp-linux-%s.tar.gz" % ver)
    print(tgz, build_tarball(tgz, "cakra-dlp-linux-%s" % ver))
    # CAKRA-86: macOS package (+ .pkg/.dmg when this runs on a Mac)
    mac = out / ("cakra-dlp-macos-%s.tar.gz" % ver)
    print(mac, build_tarball(mac, "cakra-dlp-macos-%s" % ver, MACOS_FILES))
    if not args.no_pkg and all(shutil.which(t) for t in ("pkgbuild", "productbuild", "hdiutil")):
        build_mac_pkg(mac, out)
    elif not args.no_pkg:
        print("macOS .pkg/.dmg skipped (no pkgbuild/hdiutil here): on a Mac run\n"
              "  tar xzf %s && bash cakra-dlp-macos-%s/macos/build-pkg.sh --out <folder>"
              % (mac.name, ver))


def build_mac_pkg(tgz: Path, out: Path) -> None:
    """Unpack the tarball in a temp folder and run its macos/build-pkg.sh (Mac only).
    The .pkg/.dmg are not reproducible (pkgbuild/hdiutil stamp the time)."""
    with tempfile.TemporaryDirectory(prefix="cakra-mac-") as tmp:
        with tarfile.open(tgz) as t:
            # Python 3.12+: the "data" filter (no absolute paths / links out)
            t.extractall(tmp, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))
        top = next(Path(tmp).iterdir())
        subprocess.run(["/bin/bash", str(top / "macos" / "build-pkg.sh"), "--out", str(out)],
                       check=True)


if __name__ == "__main__":
    main()
