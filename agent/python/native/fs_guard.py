#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cakra file-access guard — minifilter spec + user-mode fallback.

The only way to block open/copy/write BEFORE it completes is a filesystem
minifilter (kernel). Python cannot load one. What this module provides:

  1. `NATIVE_FS_FILTER_SPEC` — the build spec for the real driver
     (D3/native), including the callback registrations and test plan. This is
     the honest "here is exactly what the native component must do".

  2. `FileAccessWatchdog` — a user-mode watchdog that watches destination
     directories (USB roots, cloud sync folders, network shares mapped as
     drives) with ReadDirectoryChangesW-equivalent polling and *removes or
     quarantines* a sensitive file the moment it lands. This is reactive
     (the write completes first), and the status string says so. It closes
     the practical gap between "nothing" and "minifilter" for the common
     exfil paths.

The watchdog uses polling with a short interval so it also works on
filesystems where ReadDirectoryChangesW is flaky (SMB, some USB drivers).
"""
from __future__ import annotations

import os
import platform
import time

CURRENT_OS = platform.system().lower()

NATIVE_FS_FILTER_SPEC = {
    "component": "CakraFsFilter (filesystem minifilter)",
    "language": "C (WDK), signed (EV) + attestation",
    "altitude": "assigned by Microsoft (content-screening range)",
    "callbacks": {
        "pre_create": "inspect destination path; deny with STATUS_ACCESS_DENIED "
                      "when policy blocks the (label, destination) pair",
        "pre_write": "for streams we can't classify at create (rename/copy of "
                     "an already-classified file), deny on first write",
        "post_create": "audit allowed opens for the chain detector",
    },
    "policy_delivery": "signed policy blob via IOCTL from the service; "
                       "fail closed when the blob is invalid",
    "why_not_python": [
        "Minifilters run in the I/O path; a Python component cannot register",
        "FltRegisterFilter or survive the IRQL constraints.",
        "A bug here is a BSOD; it must be C, minimal, and WHQL-tested.",
    ],
    "test_plan": [
        "Win10/11 x64, NTFS + ReFS + exFAT USB",
        "copy/move/rename/drag-drop/powershell/cmd copy",
        "rollback: fltmc unload + uninstall leaves no filter attached",
    ],
}



def is_reparse_point(path):
    """CAKRA-71: symlink or NTFS junction/mount point. os.walk follows junctions
    on Windows (islink() is False for them), so a user could point a watched
    folder at C:\\Windows and make a SYSTEM process read or delete there."""
    try:
        st = os.lstat(path)
    except OSError:
        return True
    if getattr(st, "st_file_attributes", 0) & 0x400:   # FILE_ATTRIBUTE_REPARSE_POINT
        return True
    return os.path.islink(path)

class FileAccessWatchdog:
    """User-mode reactive guard for destination directories."""

    def __init__(self, decide_fn=None, quarantine_fn=None, poll_s=1.0):
        """decide_fn(path) -> "allow" | "quarantine" | "audit_only".
        quarantine_fn(path) -> detail string (defaults to os.remove)."""
        self.decide_fn = decide_fn or (lambda path: "allow")
        self.quarantine_fn = quarantine_fn or self._default_quarantine
        self.poll_s = max(0.2, float(poll_s))
        self._known = {}
        self._running = False

    @staticmethod
    def _default_quarantine(path):
        try:
            if is_reparse_point(path):
                return "remove_skipped: reparse point"
            os.remove(path)
            return "removed"
        except Exception as exc:
            return "remove_failed: %s" % exc

    def _snapshot(self, root):
        out = {}
        if is_reparse_point(root):
            return out
        for dirpath, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if not is_reparse_point(os.path.join(dirpath, d))]
            for name in files:
                p = os.path.join(dirpath, name)
                if is_reparse_point(p):
                    continue
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                out[p] = (int(st.st_size), st.st_mtime)
        return out

    def watch(self, roots, stop_event=None, max_iterations=None):
        """Poll roots for new files; decide + act on each new arrival."""
        decisions = []
        self._known = {}
        for root in roots:
            if os.path.isdir(root):
                self._known.update(self._snapshot(root))
        iterations = 0
        self._running = True
        while self._running:
            if stop_event is not None and stop_event.is_set():
                break
            if max_iterations is not None and iterations >= max_iterations:
                break
            iterations += 1
            for root in roots:
                if not os.path.isdir(root):
                    continue
                snap = self._snapshot(root)
                for path, meta in snap.items():
                    if path in self._known:
                        continue
                    action = self.decide_fn(path)
                    entry = {"path": path, "action": action,
                             "intercept": "reactive_watchdog",
                             "size": meta[0], "ts": int(time.time())}
                    if action == "quarantine":
                        entry["detail"] = self.quarantine_fn(path)
                    decisions.append(entry)
                self._known = snap
            time.sleep(self.poll_s)
        self._running = False
        return decisions

    def stop(self):
        self._running = False


def status():
    return {
        "pre_operation_block": "not_supported",  # needs the minifilter
        "reactive_watchdog": "supported",
        "note": "watchdog removes/quarantines after the write lands; "
                "true pre-op block is the native filter (see spec).",
    }
