#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Canary files for the Cakra endpoint DLP agent.

A canary file is a synthetic document with a unique token embedded in its
content. Any copy, upload, print, or clipboard operation that carries the
token is a high-confidence exfiltration signal: legitimate users have no
reason to touch these files, so a hit does not need a regex verdict.

The module only reads/writes JSON plus plain files; it is safe to import on
Linux for tests.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timedelta

TOKEN_RE = re.compile(r"CAKRA-CANARY-[A-F0-9]{12}", re.IGNORECASE)
TOKEN_PREFIX = "CAKRA-CANARY-"
TOKEN_HEX_LEN = 12
DEFAULT_LABEL = "Sangat Rahasia"

DEFAULT_FILES = [
    ("Payroll_2026.csv", "csv"),
    ("Customer_Database_2026.csv", "csv"),
    ("Board_Minutes_Q4.txt", "txt"),
    ("Vendor_Contacts_2026.csv", "csv"),
    ("Invoice_Register_2026.csv", "csv"),
    ("HR_Records_2026.csv", "csv"),
    ("Procurement_Log_Q4.csv", "csv"),
    ("Executive_Brief_2026.txt", "txt"),
    ("Settlement_Report_2026.csv", "csv"),
    ("Access_Review_2026.csv", "csv"),
    ("Legal_Matter_Index.txt", "txt"),
    ("Finance_Close_2026.csv", "csv"),
]


def _token_regex(prefix):
    prefix = str(prefix or TOKEN_PREFIX)
    return re.compile(re.escape(prefix) + r"[A-F0-9]{%d}" % TOKEN_HEX_LEN,
                      re.IGNORECASE)


def _resolve(value, base):
    raw = str(value or "").strip()
    if not raw:
        return ""
    raw = os.path.expandvars(os.path.expanduser(raw))
    if not os.path.isabs(raw):
        raw = os.path.join(base, raw)
    return os.path.abspath(raw)


def _sha256_file(path):
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return ""


def _token_id(token, prefix=TOKEN_PREFIX):
    token = str(token or "").upper()
    prefix = str(prefix or TOKEN_PREFIX)
    return token if token.startswith(prefix) else prefix + token


class CanaryRegistry:
    """Resolved canary registry for one agent instance."""

    def __init__(self, config, config_path="dlp_config.json"):
        self.config = dict(config or {})
        raw_section = self.config.get("canary")
        self.section = raw_section or {}
        if not isinstance(self.section, dict):
            self.section = {}
        # Section tidak ada = config lama; jangan munculkan canary tanpa opt-in.
        self.enabled = bool(self.section.get("enabled", raw_section is not None))
        self.label = str(self.section.get("label") or DEFAULT_LABEL)
        self.token_prefix = str(self.section.get("token_prefix") or TOKEN_PREFIX).upper()
        prefixes = [self.token_prefix]
        if self.token_prefix != TOKEN_PREFIX:
            prefixes.append(TOKEN_PREFIX)
        self.token_res = [_token_regex(prefix) for prefix in prefixes]
        self.base_dir = os.path.dirname(os.path.abspath(config_path))
        state_dir = self.config.get("agent_state_dir") or "state"
        self.state_dir = _resolve(state_dir, self.base_dir)
        self.registry_path = _resolve(
            self.section.get("registry_path") or "canary_registry.json",
            self.state_dir)
        self.directory = _resolve(
            self.section.get("directory") or "data/canary", self.base_dir)
        self.entries = []
        self.by_hash = {}
        self.by_path = {}
        self.by_token = {}
        self.status = {
            "enabled": self.enabled, "state": "disabled",
            "registry_path": self.registry_path, "registry_exists": False,
            "entries": 0, "expired": 0, "error": "",
        }
        if self.enabled:
            self._load()

    def _load(self):
        candidates = []
        self.status["registry_exists"] = os.path.isfile(self.registry_path)
        try:
            with open(self.registry_path, "r", encoding="utf-8-sig") as fh:
                data = json.load(fh)
            candidates.extend(data.get("files") or [])
        except FileNotFoundError:
            self.status["error"] = "registry_not_found"
        except Exception as exc:
            self.status["error"] = "registry_error: %s" % exc
        candidates.extend(self.section.get("files") or [])
        now = datetime.now()
        for raw in candidates:
            if not isinstance(raw, dict):
                continue
            token = str(raw.get("token") or raw.get("id") or "").upper()
            known_prefix = next((p for p in (self.token_prefix, TOKEN_PREFIX)
                                 if token.startswith(p)), "")
            if token and not known_prefix:
                token = _token_id(token, self.token_prefix)
            item = {
                "id": str(raw.get("id") or token),
                "token": token,
                "path": _resolve(raw.get("path") or "", self.base_dir),
                "sha256": str(raw.get("sha256") or "").lower(),
                "label": str(raw.get("label") or self.label),
                "created": str(raw.get("created") or ""),
                "expires_at": str(raw.get("expires_at") or ""),
            }
            if not item["token"] and not item["path"] and not item["sha256"]:
                continue
            if _expired(item, now):
                self.status["expired"] += 1
                continue
            self.entries.append(item)
            if item["token"]:
                self.by_token[item["token"].upper()] = item
            if item["sha256"]:
                self.by_hash[item["sha256"]] = item
            if item["path"]:
                self.by_path[os.path.normcase(item["path"])] = item
        self.status["entries"] = len(self.entries)
        if self.entries:
            self.status["state"] = "ok"
        elif self.status["registry_exists"]:
            self.status["state"] = "empty"
        else:
            self.status["state"] = "missing"

    def health(self):
        return dict(self.status)

    def match(self, path="", text="", sha256=""):
        """Return the canary entry matched by token, hash, or path."""
        if not self.enabled:
            return None
        text = str(text or "")
        match = None
        for regex in self.token_res:
            match = regex.search(text)
            if match:
                break
        if match:
            token = match.group(0).upper()
            entry = self.by_token.get(token)
            if entry:
                return entry
            return {
                "id": token, "token": token, "path": "",
                "sha256": "", "label": self.label, "created": "",
            }
        digest = str(sha256 or "").lower()
        if digest and digest in self.by_hash:
            return self.by_hash[digest]
        if path:
            key = os.path.normcase(os.path.abspath(str(path)))
            if key in self.by_path:
                return self.by_path[key]
        return None

    def finding(self, entry, source=""):
        token = str((entry or {}).get("token") or (entry or {}).get("id") or "")
        canary_id = str((entry or {}).get("id") or token or "unknown")
        return {
            "verdict": True,
            "validators": ["canary"],
            "match_count": 1,
            "data_class": "CANARY",
            "confidence": 1.0,
            "evidence": "canary=%s" % canary_id,
            "source": source,
        }


def _expired(item, now=None):
    raw = str((item or {}).get("expires_at") or "").strip()
    if not raw:
        return False
    try:
        expires = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return False
    if expires.tzinfo is not None:
        expires = expires.replace(tzinfo=None)
    return expires <= (now or datetime.now())


def _canary_content(name, token, label):
    """Realistic decoy content with the tripwire token embedded as a record id."""
    if name.lower().endswith(".csv"):
        rows = [
            "record_id,employee_name,department,period,amount",
            "EMP-2026-001,Karyawan A,Finance,2026-12,0",
            "EMP-2026-002,Karyawan B,Finance,2026-12,0",
            "EMP-2026-003,Karyawan C,Finance,2026-12,0",
            "%s,Restricted Archive,Finance,2026-12,0" % token,
        ]
        return "\n".join(rows) + "\n"
    return (
        "Internal working document\n"
        "classification: %s\n"
        "reference: %s\n"
        "Retain for reconciliation. Do not distribute outside the approved\n"
        "finance archive share.\n" % (label, token)
    )


def generate_canaries(config_path="dlp_config.json", directory="", count=3):
    """Create synthetic canary files and a registry; returns the registry dict."""
    try:
        with open(config_path, "r", encoding="utf-8-sig") as fh:
            config = json.load(fh)
    except Exception:
        config = {}
    section = config.get("canary") or {}
    base_dir = os.path.dirname(os.path.abspath(config_path))
    state_dir = _resolve(config.get("agent_state_dir") or "state", base_dir)
    registry_path = _resolve(
        section.get("registry_path") or "canary_registry.json", state_dir)
    target = _resolve(directory or section.get("directory") or "data/canary", base_dir)
    os.makedirs(target, exist_ok=True)
    os.makedirs(os.path.dirname(registry_path), exist_ok=True)

    registry = {"version": 1, "created": datetime.now().isoformat(timespec="seconds"),
                "files": []}
    try:
        with open(registry_path, "r", encoding="utf-8-sig") as fh:
            old = json.load(fh)
        if isinstance(old, dict):
            registry["files"] = list(old.get("files") or [])
    except Exception:
        pass

    # Rotasi: entri lama yang sudah kedaluwarsa tidak lagi dianggap canary.
    rotate_days = int(section.get("rotate_days", 30) or 0)
    now = datetime.now()
    kept = []
    for entry in registry["files"]:
        if isinstance(entry, dict) and _expired(entry, now):
            continue
        kept.append(entry)
    registry["files"] = kept

    wanted = max(1, min(int(count or 3), int(section.get("max_files", 50))))
    token_prefix = str(section.get("token_prefix") or TOKEN_PREFIX).upper()
    created = []
    for index in range(wanted):
        token = token_prefix + secrets.token_hex(6).upper()
        if index < len(DEFAULT_FILES):
            name = DEFAULT_FILES[index][0]
        else:
            name = "Archive_%02d_%s.csv" % (index + 1, token[-6:])
        path = os.path.join(target, name)
        if os.path.exists(path):
            # Never overwrite a file the operator may already use.
            stem, ext = os.path.splitext(name)
            path = os.path.join(target, "%s_%s%s" % (stem, token[-6:], ext))
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(_canary_content(path, token, section.get("label") or DEFAULT_LABEL))
        created_at = datetime.now()
        entry = {
            "id": token,
            "token": token,
            "path": path,
            "sha256": _sha256_file(path),
            "label": str(section.get("label") or DEFAULT_LABEL),
            "created": created_at.isoformat(timespec="seconds"),
            "expires_at": ((created_at + timedelta(days=rotate_days))
                           .isoformat(timespec="seconds") if rotate_days > 0 else ""),
        }
        registry["files"].append(entry)
        created.append(entry)

    tmp = registry_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(registry, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.replace(tmp, registry_path)
    try:
        os.chmod(registry_path, 0o600)
    except OSError:
        pass
    try:
        os.chmod(target, 0o700)
    except OSError:
        pass
    return {"registry": registry_path, "directory": target, "created": created}
