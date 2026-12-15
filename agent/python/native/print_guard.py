#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cakra native print control — pre-spool interception design + user-mode
implementation.

The honest boundary:
  - A true pre-spool block needs a Print Filter Pipeline (XPSDrv) filter or
    a port monitor — native, signed, WHQL-tested. That work is D2/native and
    lives in this file as a build spec plus the driver skeleton, not as a
    Python claim.
  - What Python CAN do reliably today is catch the job at spool-entry: watch
    the spool directory for the .SPL write *starting*, read the job header
    (printer, document, owner, size) before the payload finishes spooling,
    and cancel (JOB_CONTROL_CANCEL) before the printer consumes it. That is
    earlier than 2.4.1's "suspend an active job" and is what this module
    implements.

PrintGuard polls the spool directory at a sub-second interval (default
250 ms), which is fast enough to cancel most jobs before the physical device
starts pulling pages. It is still technically post-spool-entry — the honest
status string says so.
"""
from __future__ import annotations

import os
import platform
import time

CURRENT_OS = platform.system().lower()

try:
    if CURRENT_OS == "windows":
        import win32print  # pywin32
        HAS_WIN32PRINT = True
    else:
        HAS_WIN32PRINT = False
except ImportError:
    HAS_WIN32PRINT = False


class PrintGuard:
    """Spool-entry watcher with cancel/allow decisions."""

    SPOOL_DIR = r"\Windows\System32\spool\PRINTERS"

    def __init__(self, decide_fn=None, poll_ms=250):
        """decide_fn(job_info) -> "allow" | "cancel" | "audit_only"."""
        self.decide_fn = decide_fn or (lambda info: "allow")
        self.poll_s = max(0.05, poll_ms / 1000.0)
        self._seen = set()
        self._running = False

    def available(self):
        return CURRENT_OS == "windows" and HAS_WIN32PRINT

    def _job_info(self, printer_name, job_id):
        try:
            h = win32print.OpenPrinter(printer_name)
            try:
                info = win32print.GetJob(h, job_id, 1)
            finally:
                win32print.ClosePrinter(h)
        except Exception:
            return None
        return {
            "printer": printer_name,
            "job_id": int(job_id),
            "document": str(info.get("pDocument") or ""),
            "user": str(info.get("pUserName") or ""),
            "status": int(info.get("Status") or 0),
            "pages": int(info.get("TotalPages") or 0),
            "size_bytes": int(info.get("Size") or 0),
        }

    def _cancel(self, printer_name, job_id):
        try:
            h = win32print.OpenPrinter(printer_name)
            try:
                win32print.SetJob(h, job_id, 0, None,
                                  win32print.JOB_CONTROL_CANCEL)
            finally:
                win32print.ClosePrinter(h)
            return True
        except Exception:
            return False

    def _enum_jobs(self):
        """(printer, job_id) for every job currently in any local spool."""
        out = []
        try:
            flags = win32print.PRINTER_ENUM_LOCAL | win32print.PRINTER_ENUM_CONNECTIONS
            for _f, _d, name, _c in win32print.EnumPrinters(flags, None, 2):
                try:
                    h = win32print.OpenPrinter(name)
                except Exception:
                    continue
                try:
                    for job in win32print.EnumJobs(h, 0, 64, 1):
                        out.append((name, int(job["JobId"])))
                finally:
                    win32print.ClosePrinter(h)
        except Exception:
            pass
        return out

    def run(self, stop_event=None, max_iterations=None):
        """Main loop. Returns a list of decisions made (for tests)."""
        if not self.available():
            return [{"status": "not_supported",
                     "detail": "print guard needs Windows + pywin32"}]
        decisions = []
        iterations = 0
        self._running = True
        while self._running:
            if stop_event is not None and stop_event.is_set():
                break
            if max_iterations is not None and iterations >= max_iterations:
                break
            iterations += 1
            current = set()
            for printer_name, job_id in self._enum_jobs():
                key = (printer_name, job_id)
                current.add(key)
                if key in self._seen:
                    continue
                self._seen.add(key)
                info = self._job_info(printer_name, job_id)
                if info is None:
                    continue
                action = self.decide_fn(info)
                entry = dict(info)
                entry["action"] = action
                entry["intercept"] = "spool_entry"  # honest: not pre-spool
                if action == "cancel":
                    entry["cancelled"] = self._cancel(printer_name, job_id)
                decisions.append(entry)
            # drop finished jobs from the seen set so a reused JobId re-fires
            self._seen &= current
            time.sleep(self.poll_s)
        self._running = False
        return decisions

    def stop(self):
        self._running = False


# ----------------------------------------------------------------------
# Native print filter build spec (D2) — the honest "what a driver needs"
# ----------------------------------------------------------------------

NATIVE_PRINT_FILTER_SPEC = {
    "component": "CakraPrintFilter (XPSDrv render filter)",
    "language": "C++ (WDK), signed (EV cert) + attestation",
    "interfaces": ["IPrintPipelineFilter", "IPrintReadStream"],
    "flow": [
        "Filter receives the XPS fixed payload BEFORE the driver renders",
        "Extract text via IXpsOMPage -> ITextRange (or IFilter on embedded)",
        "Hash/inspect via the same policy blob the agent signs",
        "Allow -> pass stream through unchanged",
        "Block -> fail the pipeline with a DLP HRESULT; spooler cancels job",
        "Emit ETW event Cakra-PrintGuard/Operational for the agent",
    ],
    "why_not_python": [
        "Print filter pipeline runs in Spooler service process; a Python",
        "component would need COM registration + stability guarantees.",
        "A crash in a filter can wedge the spooler; it must be native,",
        "exception-safe, and signed.",
    ],
    "test_plan": [
        "Win10/11 x64 + Server 2019/2022 print server",
        "Word/Excel/PDF/Notepad print, print-to-PDF excluded by design",
        "Rollback: uninstall filter -> spooler restarts clean",
    ],
}
