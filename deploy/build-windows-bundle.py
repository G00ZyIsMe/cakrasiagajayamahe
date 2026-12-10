#!/usr/bin/env python3
"""Build the Windows agent zip served under /static/downloads.

Run this after every change in agent/windows (bump $script:AgentVersion in
CakraDlpAgent.ps1 and Setup-NewEndpoint.ps1 for a release). Output is
reproducible: the same sources always give the same SHA-256.
server/core/tests/test_windows_bundle.py fails when the zip is out of date.
"""
from __future__ import annotations

import hashlib
import re
import shutil
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "agent" / "windows"
STATIC = ROOT / "server" / "web" / "static"
OUT = STATIC / "downloads"
FILES = ("CakraDlpAgent.ps1", "CakraDlpRemoteAssist.ps1", "install.ps1",
         "Setup-NewEndpoint.ps1", "config.example.json", "README.md",
         "RUNBOOK-NEW-ENDPOINT.md")


def version() -> str:
    found = {re.search(r'^\$script:AgentVersion = "([\d.]+)"',
                       (SRC / name).read_text("utf-8-sig"), re.M).group(1)
             for name in ("CakraDlpAgent.ps1", "Setup-NewEndpoint.ps1")}
    if len(found) != 1:
        raise SystemExit("AgentVersion differs between scripts: %s" % sorted(found))
    return found.pop()


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("cakra-dlp-windows*.zip*"):
        old.unlink()
    target = OUT / ("cakra-dlp-windows-%s-full.zip" % version())
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
        for name in FILES:
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, (SRC / name).read_bytes())
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    (OUT / (target.name + ".sha256")).write_text("%s  %s\n" % (digest, target.name))
    # The dashboard also serves the bootstrap script on its own.
    shutil.copyfile(SRC / "Setup-NewEndpoint.ps1", STATIC / "Setup-NewEndpoint.ps1")
    print(target.relative_to(ROOT), digest)


if __name__ == "__main__":
    main()
