"""The Windows agent zip served by the dashboard must match agent/windows.

Run from the project root:
    python3 -m server.core.tests.test_windows_bundle
Rebuild with deploy/build-windows-bundle.py when this fails.
"""
from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "agent" / "windows"
STATIC = ROOT / "server" / "web" / "static"


def test_bundle_matches_sources() -> None:
    zips = list((STATIC / "downloads").glob("cakra-dlp-windows*.zip"))
    assert len(zips) == 1, zips
    with zipfile.ZipFile(zips[0]) as z:
        names = set(z.namelist())
        assert {"install.ps1", "CakraDlpAgent.ps1", "CakraDlpRemoteAssist.ps1",
                "Setup-NewEndpoint.ps1"} <= names, names
        for name in names:
            assert z.read(name) == (SRC / name).read_bytes(), "outdated: " + name
    digest = hashlib.sha256(zips[0].read_bytes()).hexdigest()
    assert Path(str(zips[0]) + ".sha256").read_text().split()[0] == digest


def test_served_setup_script_matches_source() -> None:
    name = "Setup-NewEndpoint.ps1"
    assert (STATIC / name).read_bytes() == (SRC / name).read_bytes()


def main() -> int:
    failed = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print("PASS", name)
        except AssertionError as exc:
            failed += 1
            print("FAIL", name, "->", exc)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print("ERROR", name, "->", type(exc).__name__, exc)
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
