#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cakra screen-capture guard — honest user-mode controls.

What Python can do without a driver:
  - Mark OUR OWN windows as excluded from capture
    (SetWindowDisplayAffinity WDA_EXCLUDEFROMCAPTURE) — used for the agent's
    UI/console so screenshots of the agent don't leak the console.
  - Detect capture-tool processes (screenshot hotkeys are not observable in
    user mode; process presence is) and audit them.
  - NOT block the OS-level PrintScreen/DXGI duplication path — that needs a
    native hook or graphics-filter work, which is out of scope for a Python
    user-mode agent and is declared not_supported, not faked.

This module is deliberately small and honest: it provides
  - protect_own_window(hwnd)      -> bool
  - capture_tool_watch()          -> iterator of process audit events
  - status()                      -> {"block": "not_supported", ...}
"""
from __future__ import annotations

import ctypes
import platform
import time

CURRENT_OS = platform.system().lower()

WDA_NONE = 0x00000000
WDA_MONITOR = 0x00000001
WDA_EXCLUDEFROMCAPTURE = 0x00000011  # Win10 2004+

# Process names commonly used for capture; audit only, never blocked from
# user mode. Extend via config if needed.
CAPTURE_TOOL_NAMES = {
    "snippingtool.exe", "snipandscribble.exe", "screenclippinghost.exe",
    "greenshot.exe", "sharex.exe", "obs64.exe", "obs32.exe",
    "lightshot.exe", "snagit32.exe", "snagiteditor.exe",
}


def protect_own_window(hwnd):
    """Exclude our own window from screen capture. True on success."""
    if CURRENT_OS != "windows":
        return False
    try:
        ok = ctypes.windll.user32.SetWindowDisplayAffinity(
            int(hwnd), WDA_EXCLUDEFROMCAPTURE)
        return bool(ok)
    except Exception:
        return False


def capture_tool_watch(psutil_module=None):
    """Yield {"ts", "name", "pid"} when a capture tool process appears.

    Audit-only: presence is logged; the capture path itself is not blocked
    (user mode cannot).
    """
    try:
        import psutil as _ps
    except ImportError:
        _ps = psutil_module
    if _ps is None:
        return
    seen = set()
    while True:
        try:
            for proc in _ps.process_iter(["pid", "name"]):
                name = str(proc.info.get("name") or "").lower()
                if name in CAPTURE_TOOL_NAMES and proc.info["pid"] not in seen:
                    seen.add(proc.info["pid"])
                    yield {"ts": int(time.time()), "name": name,
                           "pid": int(proc.info["pid"])}
        except Exception:
            pass
        time.sleep(2.0)


def status():
    """Honest capability report — the panel reads this, not marketing."""
    return {
        "block": "not_supported",
        "exclude_own_window": "supported" if CURRENT_OS == "windows"
                              else "not_supported",
        "capture_tool_audit": "supported",
        "note": "OS-level PrintScreen/DXGI block needs a native graphics "
                "hook; user-mode Python cannot intercept it.",
    }
