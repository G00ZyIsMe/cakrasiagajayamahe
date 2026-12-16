#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cakra local discovery — scheduled full-drive inventory with CPU/IO bounds.

Unlike watch_paths (which only watches a few folders), discovery walks the
configured roots once per schedule window, records path/size/mtime/label/top
findings into an inventory table, and supports pause + kill-switch + nice
priority so the endpoint stays responsive.

Remediation (quarantine/encrypt/delete) requires an explicit approval token
per item and is audited; nothing here deletes anything on its own.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time

DEFAULT_EXCLUDES = (
    "\\Windows\\", "\\Program Files\\", "\\Program Files (x86)\\",
    "\\$Recycle.Bin\\", "\\System Volume Information\\",
)



def _is_reparse_point(path):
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

class DiscoveryScanner:
    """Bounded, resumable local drive inventory."""

    def __init__(self, db_path, config=None, inspector=None, classifier=None):
        self.db_path = db_path
        self.config = config or {}
        self.inspector = inspector
        self.classifier = classifier
        self.db = sqlite3.connect(db_path, check_same_thread=False, timeout=10)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS inventory ("
            "path TEXT PRIMARY KEY, size INTEGER, mtime REAL, label TEXT, "
            "validators TEXT, last_scan REAL)")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS discovery_state ("
            "key TEXT PRIMARY KEY, value TEXT)")
        self.db.commit()
        self._killed = False
        self._paused = False

    # -- control ---------------------------------------------------------
    def kill(self):
        self._killed = True

    def pause(self, paused=True):
        self._paused = paused

    @property
    def killed(self):
        return self._killed

    def _state(self, key, default=""):
        row = self.db.execute(
            "SELECT value FROM discovery_state WHERE key = ?", (key,)).fetchone()
        return row[0] if row else default

    def _set_state(self, key, value):
        self.db.execute(
            "INSERT OR REPLACE INTO discovery_state (key, value) VALUES (?, ?)",
            (key, str(value)))
        self.db.commit()

    # -- scanning --------------------------------------------------------
    def scan(self, roots, exts=None, max_files=20000, max_seconds=1800,
             files_per_yield=50, yield_sleep=0.01, progress=None):
        """Walk roots, inventory matching files. Returns summary dict.

        Bounds: max_files, max_seconds, cooperative yield every
        files_per_yield files (yield_sleep seconds), honors kill()/pause().
        """
        exts = tuple(e.lower() for e in (exts or [])) or None
        excludes = tuple(self.config.get("discovery_excludes")
                         or DEFAULT_EXCLUDES)
        start = time.time()
        seen = scanned = findings = 0
        batch = []
        deadline = start + max_seconds

        for root in roots:
            if self._killed or time.time() > deadline:
                break
            if not os.path.isdir(root):
                continue
            for dirpath, dirnames, filenames in os.walk(root):
                if self._killed or time.time() > deadline:
                    break
                while self._paused and not self._killed:
                    time.sleep(0.5)
                # prune excluded dirs in place
                dirnames[:] = [d for d in dirnames
                               if not any(x.lower() in
                                          (dirpath + os.sep + d).lower()
                                          for x in excludes)
                               and not _is_reparse_point(os.path.join(dirpath, d))]
                for name in filenames:
                    if seen >= max_files or time.time() > deadline:
                        break
                    path = os.path.join(dirpath, name)
                    if exts and not name.lower().endswith(exts):
                        continue
                    seen += 1
                    try:
                        st = os.stat(path)
                    except OSError:
                        continue
                    rec = self._inspect(path, st)
                    batch.append(rec)
                    scanned += 1
                    if rec["validators"]:
                        findings += 1
                    if len(batch) >= 200:
                        self._flush(batch)
                        batch = []
                    if seen % files_per_yield == 0:
                        if progress:
                            progress(seen, findings, path)
                        time.sleep(yield_sleep)
                if batch:
                    self._flush(batch)
                    batch = []

        summary = {
            "seen": seen, "scanned": scanned, "findings": findings,
            "seconds": round(time.time() - start, 2),
            "killed": self._killed,
        }
        self._set_state("last_run", json.dumps(summary))
        return summary

    def _inspect(self, path, st):
        validators = []
        label = ""
        if self.classifier is not None:
            try:
                label = self.classifier.classify_by_folder(path)
            except Exception:
                label = ""
        if self.inspector is not None:
            try:
                text = None
                if hasattr(self.inspector, "extract_text"):
                    text = self.inspector.extract_text(path)
                if text:
                    f = self.inspector.inspect_rich(text, source=path)
                    if f.get("verdict"):
                        validators = list(f.get("validators") or [])
            except Exception:
                pass
        return {"path": path, "size": int(st.st_size), "mtime": st.st_mtime,
                "label": label, "validators": ",".join(validators),
                "last_scan": time.time()}

    def _flush(self, batch):
        with self.db:
            self.db.executemany(
                "INSERT OR REPLACE INTO inventory "
                "(path, size, mtime, label, validators, last_scan) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [(r["path"], r["size"], r["mtime"], r["label"],
                  r["validators"], r["last_scan"]) for r in batch])

    # -- queries ---------------------------------------------------------
    def inventory_count(self):
        return int(self.db.execute("SELECT COUNT(*) FROM inventory").fetchone()[0])

    def top_findings(self, limit=50):
        return self.db.execute(
            "SELECT path, size, label, validators FROM inventory "
            "WHERE validators <> '' ORDER BY last_scan DESC LIMIT ?",
            (int(limit),)).fetchall()

    def close(self):
        try:
            self.db.close()
        except Exception:
            pass
