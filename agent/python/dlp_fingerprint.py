#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cakra file fingerprint + EDM (exact data match) helpers.

- File fingerprint: SHA-256 of the whole file plus a SimHash over chunk
  shingles, so near-duplicates are caught by hamming distance, not only exact
  hash. Stores hashes only — never the document itself.
- EDM: field values are normalized, salted, and hashed (HMAC-style) so the
  raw PII never lives on the endpoint or in the index.

Both stores are plain JSONL/SQLite in the agent state dir.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import time

CHUNK = 4096
_SIMHASH_BITS = 64


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _shingles(data: bytes, width: int = 8):
    for i in range(0, max(0, len(data) - width + 1), 4):
        yield data[i:i + width]


SIMHASH_MAX_BYTES = 16 * 1024 * 1024


def simhash_file(path: str) -> int:
    """64-bit SimHash over 8-byte shingles of the file content."""
    weights = [0] * _SIMHASH_BITS
    read = 0
    try:
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(CHUNK * 64), b""):
                if read >= SIMHASH_MAX_BYTES:   # CAKRA-71: bound CPU on huge files
                    break
                block = block[:SIMHASH_MAX_BYTES - read]
                read += len(block)
                for shingle in _shingles(block):
                    hv = int.from_bytes(
                        hashlib.blake2b(shingle, digest_size=8).digest(), "big")
                    for bit in range(_SIMHASH_BITS):
                        weights[bit] += 1 if (hv >> bit) & 1 else -1
    except (OSError, IOError):
        return 0
    out = 0
    for bit, w in enumerate(weights):
        if w > 0:
            out |= 1 << bit
    return out


def hamming(a: int, b: int) -> int:
    return bin(a ^ b).count("1")


def edm_hash(value: str, salt: str) -> str:
    """Salted hash of a normalized field value. Never store the raw value."""
    norm = re.sub(r"\s+", "", str(value or "")).lower()
    return hmac.new(salt.encode("utf-8"), norm.encode("utf-8"),
                    hashlib.sha256).hexdigest()


class FingerprintIndex:
    """SQLite store for file fingerprints + EDM hashes."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self.db = sqlite3.connect(db_path, check_same_thread=False, timeout=10)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS file_fp ("
            "sha256 TEXT PRIMARY KEY, simhash INTEGER NOT NULL, "
            "size INTEGER NOT NULL, label TEXT, added REAL NOT NULL)")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS edm ("
            "field_type TEXT NOT NULL, salted_hash TEXT NOT NULL, "
            "added REAL NOT NULL, PRIMARY KEY (field_type, salted_hash))")
        self.db.commit()

    # -- file fingerprints ---------------------------------------------
    def add_file(self, path: str, label: str = "") -> dict:
        digest = sha256_file(path)
        sim = simhash_file(path)
        size = os.path.getsize(path)
        self.db.execute(
            "INSERT OR REPLACE INTO file_fp (sha256, simhash, size, label, added)"
            " VALUES (?, ?, ?, ?, ?)",
            (digest, sim, size, label, time.time()))
        self.db.commit()
        return {"sha256": digest, "simhash": sim, "size": size, "label": label}

    def match_file(self, path: str, max_hamming: int = 6) -> dict:
        """Exact SHA-256 match, else near-duplicate by SimHash distance."""
        digest = sha256_file(path)
        row = self.db.execute(
            "SELECT sha256, label FROM file_fp WHERE sha256 = ?",
            (digest,)).fetchone()
        if row:
            return {"match": "exact", "label": row[1], "distance": 0}
        sim = simhash_file(path)
        best = None
        for s, label in self.db.execute("SELECT simhash, label FROM file_fp"):
            d = hamming(sim, int(s))
            if d <= max_hamming and (best is None or d < best[0]):
                best = (d, label)
        if best is not None:
            return {"match": "near", "label": best[1], "distance": best[0]}
        return {"match": "none", "label": "", "distance": -1}

    # -- EDM ------------------------------------------------------------
    def add_edm(self, field_type: str, values, salt: str) -> int:
        count = 0
        with self.db:
            for v in values:
                hv = edm_hash(str(v), salt)
                cur = self.db.execute(
                    "INSERT OR IGNORE INTO edm (field_type, salted_hash, added)"
                    " VALUES (?, ?, ?)", (field_type, hv, time.time()))
                count += int(cur.rowcount or 0)
        return count

    def match_edm(self, field_type: str, value: str, salt: str) -> bool:
        hv = edm_hash(value, salt)
        row = self.db.execute(
            "SELECT 1 FROM edm WHERE field_type = ? AND salted_hash = ? LIMIT 1",
            (field_type, hv)).fetchone()
        return row is not None

    def counts(self) -> dict:
        fp = self.db.execute("SELECT COUNT(*) FROM file_fp").fetchone()[0]
        edm = self.db.execute("SELECT COUNT(*) FROM edm").fetchone()[0]
        return {"file_fingerprints": int(fp), "edm_entries": int(edm)}

    def close(self):
        try:
            self.db.close()
        except Exception:
            pass
