#!/usr/bin/env python3
"""Build the Python agent zip served under /static/downloads.

Run this after every change in agent/python (bump VERSION in remote_agent.py
and agent_version in dlp_config.json for a release). Output is reproducible:
the same sources always give the same SHA-256. Only the files listed here go
in, so state, queues and databases never do; a config with a token stops the
build. server/core/tests/test_python_agent.py fails when the zip is out of date.
"""
from __future__ import annotations

import hashlib
import json
import re
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "agent" / "python"
OUT = ROOT / "server" / "web" / "static" / "downloads"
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
         "native/__init__.py", "native/usb_devices.py", "native/fs_guard.py",
         "native/print_guard.py", "native/screen_guard.py",
         # CAKRA-79: malware detection phase 1
         "malware/__init__.py",
         "malware/contract.py",
         "malware/hash_detector.py",
         "malware/defender.py",
         "malware/script_detector.py",
         "malware/archive_detector.py",
         "malware/pe_static.py",
         "malware/aggregator.py",
         "malware/quarantine.py",
         "malware/hashlist.py",
         "malware/notify.py",
         "malware/scanner.py",
         "extension/manifest.json", "extension/background.js", "extension/content.js",
         "extension/com.cakra.dlp.json", "outlook-addin/CakraOutlookAddin.cs",
         "Setup-CakraDlp.ps1", "VisibilityWatchdog.ps1", "Deploy-PythonVisibility.ps1",
         "Watch-CakraVisibility.ps1", "Get-DlpEndpointState.ps1",
         "Test-DlpPrecision.ps1", "Test-DlpEndpointVisibility.ps1",
         "Test-PythonDocumentPipeline.ps1", "Test-DlpVisibilityFull.ps1",
         "Test-DlpEncryptCopyPrint.ps1", "Test-DlpWatermark.ps1")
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
    for name in FILES:
        if SECRET.search((SRC / name).read_text("utf-8")):
            raise SystemExit("token found in " + name)
    return code


def main() -> None:
    target = OUT / ("cakra-dlp-python-%s.zip" % version())
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("cakra-dlp-python*.zip*"):
        old.unlink()
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
        for name in FILES:
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, (SRC / name).read_bytes())
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    (OUT / (target.name + ".sha256")).write_text("%s  %s\n" % (digest, target.name))
    print(target.relative_to(ROOT), digest)


if __name__ == "__main__":
    main()
