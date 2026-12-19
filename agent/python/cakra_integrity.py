#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Agent file integrity baseline.

The installer writes `integrity.json` next to the agent with a SHA-256 hash for
each tracked source file. `python dlp_agent.py --verify-integrity` compares the
files on disk with that baseline and exits non-zero on a mismatch, so a modified
or missing agent file is visible instead of hidden.

This is tamper-evidence, not a signature: it catches accidental edits and
unsophisticated modification. Strong authenticity needs code signing or an
HMAC keyed outside the endpoint; the ACL on Program Files is the real barrier.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import time

TRACKED_FILES = (
    "dlp_agent.py",
    "dlp_document.py",
    "dlp_detect.py",
    "agent_policy.py",
    "data_flow.py",
    "evidence_mask.py",
    "scan_limits.py",
    "consent_ui.py",
    "panel_tls.py",
    "cakra_shipper.py",
    "cakra_crypto.py",
    "cakra_scoring.py",
    "cakra_integrity.py",
    "cakra_canary.py",
    "cakra_chain.py",
    "policy_engine.py",
    "usb_policy.py",
    "usb_block_events.py",
    "activity_shipper.py",
    "panel_check.py",
    "cakra_encrypt.py",
    "user_notice.py",
    "chat_guard.py",
    "cakra_watermark.py",
    "uninstall_guard.py",
    "cakra_platform.py",
    "safe_fs.py",          # CAKRA-85
    "agent_health.py",     # CAKRA-85
    "linux_desktop.py",    # CAKRA-87
    "browser_guard.py",
    "outlook_guard.py",
    "dlp_discovery.py",
    "dlp_fingerprint.py",
    "panel_api.py",
    "native/usb_devices.py",
    "native/print_guard.py",
    "native/fs_guard.py",
    "native/screen_guard.py",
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
    "malware/yara_detector.py",
    "malware/yara_default.yar",
    "malware/macro_detector.py",
    "malware/amsi.py",
    "malware/folders.py",
    "endpoint_vectors.py",
    "endpoint_visibility.py",
    "visibility_agent.py",
    "dlp_service_windows.py",
    "remote_agent.py",
    "cakra_updater.py",   # CAKRA-90
)


def sha256_file(path: str, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk_size), b""):
            digest.update(block)
    return digest.hexdigest()


def build_manifest(root: str, names=None) -> dict:
    files = {}
    for name in (names or TRACKED_FILES):
        path = os.path.join(root, name)
        if os.path.isfile(path):
            files[name] = {
                "sha256": sha256_file(path),
                "size": os.path.getsize(path),
            }
    return {
        "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "root": os.path.abspath(root),
        "files": files,
    }


def write_manifest(manifest_path: str, manifest: dict) -> None:
    directory = os.path.dirname(os.path.abspath(manifest_path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".integrity-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2, sort_keys=True)
        os.replace(tmp, manifest_path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def verify_manifest(root: str, manifest_path: str | None = None):
    """Return (ok, issues). issues is a list of plain dicts for logging."""
    manifest_path = manifest_path or os.path.join(root, "integrity.json")
    try:
        with open(manifest_path, "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
    except Exception:
        return False, [{"file": "integrity.json", "error": "missing_or_invalid"}]
    issues = []
    for name, meta in (manifest.get("files") or {}).items():
        path = os.path.join(root, name)
        if not os.path.isfile(path):
            issues.append({"file": name, "error": "missing"})
            continue
        actual = sha256_file(path)
        expected = str(meta.get("sha256") or "")
        if actual != expected:
            issues.append({"file": name, "error": "hash_mismatch",
                           "expected": expected, "actual": actual})
    return not issues, issues


if __name__ == "__main__":
    import sys
    base = os.path.dirname(os.path.abspath(__file__))
    ok, problems = verify_manifest(base)
    if ok:
        print("[integrity] OK: %s" % base)
        raise SystemExit(0)
    for problem in problems:
        print("[integrity] %s" % json.dumps(problem, sort_keys=True),
              file=sys.stderr)
    raise SystemExit(3)


# ----------------------------------------------------------------------
# Activity log hash-chain (tamper-evidence for the local audit DB)
# ----------------------------------------------------------------------
ACTIVITY_HASH_FIELDS = (
    "timestamp", "user", "file_path", "label", "detected_types", "channel",
    "action_taken", "detail", "risk_score", "incident", "incident_id",
    "content_hash", "chain_id",
)


def _activity_payload(row: dict) -> str:
    data = {name: row.get(name) for name in ACTIVITY_HASH_FIELDS}
    data["risk_score"] = float(data.get("risk_score") or 0)
    data["incident"] = int(data.get("incident") or 0)
    return json.dumps(data, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"))


def activity_row_hash(prev_hash: str, row: dict) -> str:
    digest = hashlib.sha256()
    digest.update(str(prev_hash or "").encode("utf-8"))
    digest.update(b"\x00")
    digest.update(_activity_payload(row).encode("utf-8"))
    return digest.hexdigest()


def _table_columns(conn, table="activity_log"):
    try:
        return {str(r[1]) for r in conn.execute("PRAGMA table_info(%s)" % table)}
    except Exception:
        return set()


def ensure_chain_head(conn) -> None:
    """Create the single-row chain-head table used to serialize writers."""
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS chain_head ("
            "id INTEGER PRIMARY KEY CHECK (id = 1), "
            "head_hash TEXT NOT NULL DEFAULT '')")
        conn.execute(
            "INSERT OR IGNORE INTO chain_head (id, head_hash) VALUES (1, '')")
        conn.commit()
    except Exception:
        # Older DB or read-only handle: fall back to the legacy head query.
        pass


def _chain_head_hash(conn) -> str:
    """Current head hash. Prefers chain_head; seeds it from legacy rows once."""
    try:
        row = conn.execute(
            "SELECT head_hash FROM chain_head WHERE id = 1").fetchone()
        if row is not None:
            head = str(row[0] or "")
            if head:
                return head
            # Seed from the newest hashed activity row (upgrade path).
            prev = conn.execute(
                "SELECT row_hash FROM activity_log WHERE row_hash<>'' "
                "ORDER BY id DESC LIMIT 1").fetchone()
            return str(prev[0]) if prev else ""
    except Exception:
        pass
    try:
        prev = conn.execute(
            "SELECT row_hash FROM activity_log WHERE row_hash<>'' "
            "ORDER BY id DESC LIMIT 1").fetchone()
        return str(prev[0]) if prev else ""
    except Exception:
        return ""


def _commit_chain_head(conn, head_hash: str) -> None:
    try:
        conn.execute("UPDATE chain_head SET head_hash=? WHERE id = 1",
                     (head_hash,))
    except Exception:
        pass


def insert_activity(conn, row: dict, hash_chain: bool = True):
    """Insert one activity_log row with an optional SHA-256 hash chain.

    Chain-head selection is serialized: the read of the current head, the row
    insert, and the head update run inside one IMMEDIATE transaction, so two
    writers can never pick the same prev_hash. Returns the inserted row id.

    Existing databases migrated from 2.4.0 may not have the chain columns yet;
    in that case the row is inserted in the legacy format and verification will
    report it as legacy instead of failing closed.
    """
    columns = _table_columns(conn)
    has_chain = {"prev_hash", "row_hash"}.issubset(columns)
    fields = [name for name in ACTIVITY_HASH_FIELDS if name in columns]
    values = dict(row)

    if hash_chain and has_chain:
        ensure_chain_head(conn)
        # BEGIN IMMEDIATE fails when the caller already holds a transaction;
        # in that case the caller's transaction provides the serialization.
        nested = getattr(conn, "in_transaction", False)
        try:
            if not nested:
                conn.execute("BEGIN IMMEDIATE")
            prev_hash = _chain_head_hash(conn)
            values["prev_hash"] = prev_hash
            values["row_hash"] = activity_row_hash(prev_hash, values)
            all_fields = fields + ["prev_hash", "row_hash"]
            marks = ",".join("?" for _ in all_fields)
            cur = conn.execute(
                "INSERT INTO activity_log (%s) VALUES (%s)" % (
                    ",".join(all_fields), marks),
                tuple(values.get(name) for name in all_fields))
            _commit_chain_head(conn, values["row_hash"])
            if not nested:
                conn.commit()
            return int(cur.lastrowid or 0)
        except Exception:
            if not nested:
                try:
                    conn.rollback()
                except Exception:
                    pass
            # Fall back to the legacy non-transactional insert below.
            values.pop("prev_hash", None)
            values.pop("row_hash", None)

    if has_chain:
        fields += ["prev_hash", "row_hash"]
        values.setdefault("prev_hash", "")
        values.setdefault("row_hash", "")
    marks = ",".join("?" for _ in fields)
    cur = conn.execute(
        "INSERT INTO activity_log (%s) VALUES (%s)" % (",".join(fields), marks),
        tuple(values.get(name) for name in fields))
    conn.commit()
    return int(cur.lastrowid or 0)


def verify_activity_chain(conn):
    """Return (ok, detail) for rows that carry hash-chain columns.

    Rows written before 2.4.1 (empty row_hash) are reported as legacy and do
    not fail verification; any tampered hashed row breaks the chain and fails.
    """
    columns = _table_columns(conn)
    if not {"prev_hash", "row_hash"}.issubset(columns):
        return False, {"state": "missing_columns", "checked": 0, "legacy": 0}
    try:
        rows = conn.execute(
            "SELECT id,%s,prev_hash,row_hash FROM activity_log ORDER BY id" %
            ",".join(ACTIVITY_HASH_FIELDS)).fetchall()
    except Exception as exc:
        return False, {"state": "error", "error": str(exc), "checked": 0, "legacy": 0}
    last_hash = ""
    checked = legacy = 0
    for row in rows:
        data = {name: row[idx + 1] for idx, name in enumerate(ACTIVITY_HASH_FIELDS)}
        prev_hash = str(row[len(ACTIVITY_HASH_FIELDS) + 1] or "")
        row_hash = str(row[len(ACTIVITY_HASH_FIELDS) + 2] or "")
        if not row_hash:
            legacy += 1
            continue
        checked += 1
        if prev_hash != last_hash:
            return False, {"state": "broken_link", "id": row[0],
                           "expected_prev": last_hash, "actual_prev": prev_hash,
                           "checked": checked, "legacy": legacy}
        expected = activity_row_hash(prev_hash, data)
        if expected != row_hash:
            return False, {"state": "hash_mismatch", "id": row[0],
                           "expected": expected, "actual": row_hash,
                           "checked": checked, "legacy": legacy}
        last_hash = row_hash
    state = "ok" if checked else "no_hashed_rows"
    return True, {"state": state, "checked": checked, "legacy": legacy}
