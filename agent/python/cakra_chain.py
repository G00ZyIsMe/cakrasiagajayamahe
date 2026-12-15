#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Exfiltration storyline detection for the Cakra endpoint DLP agent.

Individual DLP findings say "a sensitive file touched this channel". This
module joins recent DLP activity with endpoint visibility telemetry (process
start, file create, USB connect) into one causal chain:

    sensitive touch -> staging (archive/compress) -> external destination

A chain is emitted once as an incident, with its stages and evidence, instead
of flooding the panel with unrelated alerts. It is deliberately conservative:
events must belong to the same user, fall inside the configured window, and
match by content hash, path, or source stem.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from datetime import datetime
from pathlib import Path

from cakra_scoring import new_incident_id
from cakra_integrity import insert_activity

DEFAULT_CHAIN = {
    "enabled": True,
    "window_seconds": 900,
    "lookback_seconds": 3600,
    "max_chains": 20,
    "include_direct": False,
    "max_activity_events": 5000,
    "max_visibility_events": 10000,
    "max_sensitive_events": 2000,
    "staging_same_dir": True,
    "sensitive_labels": ["Rahasia", "Sangat Rahasia"],
    "sensitive_min_score": 55,
    "external_channels": [
        "usb", "upload_web", "email_eksternal", "print", "clipboard",
    ],
    "archive_exts": [".zip", ".rar", ".7z", ".tar", ".gz", ".cab", ".iso"],
    "archive_processes": [
        "7z.exe", "7za.exe", "7zg.exe", "winrar.exe", "rar.exe",
        "zip.exe", "tar.exe", "peazip.exe", "bandizip.exe",
        "compress-archive", "makecab.exe",
    ],
    "cloud_titles": [
        "gmail", "google drive", "drive.google", "dropbox", "wetransfer",
        "onedrive", "chatgpt", "claude", "gemini", "copilot", "perplexity",
        "telegram", "whatsapp", "slack", "outlook",
    ],
}


def _deep_merge(base, override):
    out = dict(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def _parse_timestamp(value):
    try:
        return datetime.fromisoformat(str(value)).timestamp()
    except Exception:
        return 0.0


def _norm(path):
    try:
        return os.path.normcase(os.path.abspath(str(path or "")))
    except Exception:
        return ""


def _stem(path):
    try:
        return os.path.splitext(os.path.basename(str(path or "")))[0].strip().lower()
    except Exception:
        return ""


def _json(text, fallback):
    try:
        value = json.loads(text or "")
        return value if isinstance(value, fallback.__class__) else fallback
    except Exception:
        return fallback


class ChainDetector:
    """Joins activity_log and visibility_events into exfiltration chains."""

    def __init__(self, config, conn, config_path="dlp_config.json"):
        self.config = dict(config or {})
        raw_chain = self.config.get("chain")
        self.cfg = _deep_merge(DEFAULT_CHAIN, raw_chain or {})
        # Config lama (2.2.2) belum punya section chain. Jangan aktifkan fitur
        # baru secara diam-diam saat upgrade; operator harus opt-in.
        if raw_chain is None:
            self.cfg["enabled"] = False
        self.conn = conn
        self.base_dir = os.path.dirname(os.path.abspath(config_path))
        self.visibility_db = self._visibility_path()
        self.window = max(60, int(self.cfg.get("window_seconds", 900)))
        self.lookback = max(self.window, int(self.cfg.get("lookback_seconds", 3600)))
        self.last_status = {
            "enabled": bool(self.cfg.get("enabled", True)),
            "state": "unknown", "activity": "unknown", "visibility": "unknown",
            "chains": 0, "direct": 0, "staged": 0, "sensitive": 0,
            "visibility_db": self.visibility_db, "degraded": False,
        }

    def _visibility_path(self):
        section = self.config.get("visibility") or {}
        state_dir = self.config.get("agent_state_dir") or "state"
        if not os.path.isabs(str(state_dir)):
            state_dir = os.path.join(self.base_dir, str(state_dir))
        raw = str(section.get("db_path") or "visibility.db")
        raw = os.path.expandvars(os.path.expanduser(raw))
        if not os.path.isabs(raw):
            raw = os.path.join(state_dir, raw)
        return os.path.abspath(raw)

    # ------------------------------------------------------------------
    # Readers
    # ------------------------------------------------------------------
    def _activity_events(self, cutoff):
        rows = []
        limit = max(100, int(self.cfg.get("max_activity_events", 5000)))
        try:
            cur = self.conn.execute(
                "SELECT id,timestamp,user,file_path,label,detected_types,channel,"
                "action_taken,risk_score,incident,incident_id,content_hash,chain_id "
                "FROM activity_log WHERE timestamp>=? ORDER BY id DESC LIMIT ?",
                (datetime.fromtimestamp(cutoff).isoformat(timespec="seconds"), limit))
            raw_rows = list(cur.fetchall())
            raw_rows.reverse()
            self.last_status["activity"] = "ok"
        except sqlite3.DatabaseError:
            self.last_status["activity"] = "error"
            return rows
        for row in raw_rows:
            ts = _parse_timestamp(row[1])
            if not ts:
                continue
            rows.append({
                "ref": "a:%s" % row[0], "source": "activity", "ts": ts,
                "user": str(row[2] or ""), "path": str(row[3] or ""),
                "label": str(row[4] or ""),
                "types": [x for x in str(row[5] or "").split(",") if x],
                "channel": str(row[6] or ""), "action": str(row[7] or ""),
                "score": float(row[8] or 0), "incident": int(row[9] or 0),
                "incident_id": str(row[10] or ""),
                "hash": str(row[11] or "").lower(), "chain_id": str(row[12] or ""),
            })
        return rows

    def _visibility_events(self, cutoff):
        rows = []
        path = self.visibility_db
        if not path or not os.path.isfile(path):
            self.last_status["visibility"] = "missing"
            return rows
        limit = max(100, int(self.cfg.get("max_visibility_events", 10000)))
        try:
            uri = Path(path).absolute().as_uri() + "?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=5)
            try:
                cur = conn.execute(
                    "SELECT id,ts,event_type,user,path,old_path,destination,size,"
                    "sha256,process_name,detail,raw_json FROM visibility_events "
                    "WHERE ts>=? ORDER BY id DESC LIMIT ?", (cutoff, limit))
                raw_rows = list(cur.fetchall())
                raw_rows.reverse()
                self.last_status["visibility"] = "ok"
                for row in raw_rows:
                    raw = _json(row[11], {})
                    detail = str(row[10] or "")
                    cmdline = str(raw.get("cmdline") or "")
                    rows.append({
                        "ref": "v:%s" % row[0], "source": "visibility",
                        "ts": float(row[1] or 0), "etype": str(row[2] or ""),
                        "user": str(row[3] or ""), "path": str(row[4] or ""),
                        "old_path": str(row[5] or ""), "destination": str(row[6] or ""),
                        "size": int(row[7] or 0), "hash": str(row[8] or "").lower(),
                        "process": str(row[9] or ""), "detail": detail,
                        "cmdline": cmdline.lower(),
                    })
            finally:
                conn.close()
        except (sqlite3.DatabaseError, OSError):
            self.last_status["visibility"] = "error"
            return rows
        return rows

    # ------------------------------------------------------------------
    # Matching
    # ------------------------------------------------------------------
    @staticmethod
    def _same_user(left, right):
        lu, ru = str(left.get("user") or ""), str(right.get("user") or "")
        return not lu or not ru or lu.lower() == ru.lower()

    @staticmethod
    def _same_file(left, right):
        if left.get("hash") and right.get("hash"):
            return left["hash"] == right["hash"]
        lp, rp = _norm(left.get("path")), _norm(right.get("path"))
        if lp and rp and (lp == rp or
                          (right.get("old_path") and _norm(right.get("old_path")) == lp)):
            return True
        stem = _stem(left.get("path"))
        if stem and len(stem) >= 4:
            needle = stem.lower()
            hay = " ".join((right.get("path") or "", right.get("detail") or "",
                            right.get("cmdline") or "")).lower()
            return needle in hay
        return False

    def _is_archive_process(self, event):
        name = str(event.get("process") or "").lower()
        if name in {str(x).lower() for x in self.cfg.get("archive_processes") or []}:
            return True
        text = " ".join((name, event.get("cmdline") or "",
                         event.get("detail") or "")).lower()
        return any(token in text for token in (
            "7z ", "7z.exe", "winrar", "rar.exe", "compress-archive",
            "makecab", "tar -", "zip -", "peazip", "bandizip"))

    def _is_archive_file(self, event):
        if event.get("etype") not in ("file.create", "file.modify", "file.rename"):
            return False
        ext = os.path.splitext(str(event.get("path") or ""))[1].lower()
        return ext in {str(x).lower() for x in self.cfg.get("archive_exts") or []}

    def _is_cloud_activity(self, event):
        """Inferensi tujuan upload dari judul window/proses cloud.

        Ini bukan intercept browser/HTTPS; ini korelasi telemetry foreground
        (`user.activity`) atau process start yang menyebut Gmail/Drive/dsb.
        """
        if event.get("etype") not in ("user.activity", "process.start"):
            return False
        titles = [str(x).lower() for x in self.cfg.get("cloud_titles") or []]
        if not titles:
            return False
        text = " ".join((event.get("process") or "", event.get("detail") or "",
                         event.get("cmdline") or "")).lower()
        return any(title in text for title in titles)

    def _is_external_file_create(self, event):
        if event.get("etype") not in ("file.create", "file.modify", "file.rename"):
            return False
        dest = str(event.get("destination") or "").lower()
        path = str(event.get("path") or "")
        if dest and dest != "local":
            return True
        try:
            if os.path.splitdrive(path)[0]:
                return True
        except Exception:
            pass
        return False

    def _staging_match(self, sensitive, event):
        if not self._same_user(sensitive, event):
            return False
        if not self._is_archive_process(event) and not self._is_archive_file(event):
            return False
        if event["ts"] < sensitive["ts"]:
            return False
        stem = _stem(sensitive.get("path"))
        text = " ".join((event.get("path") or "", event.get("cmdline") or "",
                         event.get("detail") or "")).lower()
        if stem and len(stem) >= 4 and stem in text:
            return True
        # Arsip sering dinamai netral (arsip_2026.zip). Untuk file.create,
        # korelasi satu folder + user + window masih lebih baik daripada blind.
        if (self.cfg.get("staging_same_dir", True)
                and (self._is_archive_file(event) or self._is_archive_process(event))):
            src = _norm(sensitive.get("path"))
            dst = _norm(event.get("path"))
            return bool(src and dst and os.path.dirname(src) == os.path.dirname(dst))
        return False

    def _destination_match(self, sensitive, event):
        if event["ts"] < sensitive["ts"] or not self._same_user(sensitive, event):
            return False
        if event.get("source") == "activity":
            if event.get("channel") not in (self.cfg.get("external_channels") or []):
                return False
            return self._same_file(sensitive, event) or event.get("ref") == sensitive.get("ref")
        if self._is_external_file_create(event):
            if sensitive.get("hash") and event.get("hash"):
                return sensitive["hash"] == event["hash"]
            return self._same_file(sensitive, event)
        if self._is_cloud_activity(event):
            # Setelah staging, window cloud yang aktif di user yang sama adalah
            # indikator tujuan upload meski payload HTTPS tidak bisa dibaca.
            event["channel"] = "upload_web"
            return True
        return False

    @staticmethod
    def _chain_id(sensitive, staging, destination):
        parts = [sensitive.get("ref", "")]
        if staging:
            parts.append(staging.get("ref", ""))
        parts.append(destination.get("ref", ""))
        raw = "|".join(parts).encode("utf-8", "replace")
        return "CHAIN-" + hashlib.sha256(raw).hexdigest()[:16].upper()

    def _seen(self, chain_id):
        try:
            row = self.conn.execute(
                "SELECT 1 FROM activity_log WHERE chain_id=? LIMIT 1",
                (chain_id,)).fetchone()
            return row is not None
        except sqlite3.DatabaseError:
            return False

    def _record(self, sensitive, stages, chain_id, now, parent_incident_id=""):
        path = sensitive.get("path") or ""
        destination = next((s.get("destination") or s.get("path") for s in reversed(stages)
                            if s.get("stage") == "destination"), "chain")
        score = min(100, max(90, int(sensitive.get("score") or 0)
                             + 5 * len(stages) + 5))
        # Chain adalah kelanjutan dari incident tujuan/sumber, bukan incident
        # ketiga yang membuat satu exfil dihitung dua kali di panel.
        incident_id = str(parent_incident_id or new_incident_id(now))
        label = "Rahasia"
        labels = {str(x) for x in self.cfg.get("sensitive_labels") or []}
        if sensitive.get("label") in labels:
            label = sensitive.get("label")
        detail = json.dumps({
            "chain_id": chain_id,
            "parent_incident_id": incident_id,
            "stages": [s.get("stage") for s in stages],
            "window_seconds": self.window,
            "evidence": [{k: s.get(k) for k in
                          ("stage", "ts", "ref", "path", "channel", "process")}
                         for s in stages],
        }, ensure_ascii=False)
        try:
            insert_activity(self.conn, {
                "timestamp": datetime.fromtimestamp(now).isoformat(timespec="seconds"),
                "user": sensitive.get("user") or "",
                "file_path": path,
                "label": label,
                "detected_types": "chain",
                "channel": "chain",
                "action_taken": "report",
                "detail": detail,
                "risk_score": score,
                "incident": 1,
                "incident_id": incident_id,
                "content_hash": sensitive.get("hash") or "",
                "chain_id": chain_id,
            }, hash_chain=bool(self.config.get("activity_hash_chain", True)))
        except sqlite3.DatabaseError:
            return None
        scoring = {
            "S": 100, "J": 90, "P": 0,
            "W": 60 if len(stages) >= 3 else 10,
            "score": score,
            "recommended_action": "report",
            "reasons": ["chain=%s" % chain_id,
                        "stages=%s" % ",".join(s.get("stage") for s in stages)],
            "incident": True,
            "incident_id": incident_id,
        }
        finding = {
            "verdict": True,
            "validators": ["chain"],
            "match_count": len(stages),
            "data_class": "EXFIL",
            "confidence": 0.96,
            "evidence": "chain=%s stages=%s" % (
                chain_id, ",".join(s.get("stage") for s in stages)),
            "source": path,
        }
        return {
            "chain_id": chain_id, "finding": finding, "scoring": scoring,
            "path": path, "destination": destination, "detail": detail,
            "stages": stages, "user": sensitive.get("user") or "",
            "incident_id": incident_id,
            "parent_incident_id": incident_id,
        }

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------
    def detect(self, user="", now=None):
        self.last_status.update({
            "state": "disabled" if not self.cfg.get("enabled", True) else "running",
            "activity": "unknown", "visibility": "unknown", "chains": 0,
            "direct": 0, "staged": 0, "sensitive": 0, "degraded": False,
        })
        if not self.cfg.get("enabled", True):
            return []
        now = float(now or time.time())
        cutoff = now - self.lookback
        activity = self._activity_events(cutoff)
        visibility = self._visibility_events(cutoff)
        labels = {str(x) for x in self.cfg.get("sensitive_labels") or []}
        min_score = float(self.cfg.get("sensitive_min_score", 55))
        external = set(self.cfg.get("external_channels") or [])
        sensitive = []
        for event in activity:
            if event.get("channel") == "chain" or event.get("chain_id"):
                continue
            if "canary" in event.get("types", []):
                continue
            if user and event.get("user") and event["user"] != user:
                continue
            if event.get("label") in labels or event.get("score", 0) >= min_score:
                sensitive.append(event)
        max_sensitive = max(50, int(self.cfg.get("max_sensitive_events", 2000)))
        sensitive = sensitive[-max_sensitive:]
        self.last_status["sensitive"] = len(sensitive)

        chains = []
        for event in sensitive:
            end = min(now, event["ts"] + self.window)
            # Direct external sudah incident sendiri. Dengan parent ID yang
            # sama, chain 2-stage aman ditambahkan tanpa dobel hitung.
            if event.get("channel") in external:
                if not self.cfg.get("include_direct", True):
                    continue
                chain_id = self._chain_id(event, None, event)
                if self._seen(chain_id):
                    continue
                stages = [
                    {"stage": "sensitive", "ts": event["ts"], "ref": event["ref"],
                     "path": event["path"], "channel": event["channel"]},
                    {"stage": "destination", "ts": event["ts"], "ref": event["ref"],
                     "path": event["path"], "channel": event["channel"]},
                ]
                item = self._record(event, stages, chain_id, now,
                                    event.get("incident_id") or "")
                if item:
                    chains.append(item)
                    self.last_status["direct"] += 1
                if len(chains) >= int(self.cfg.get("max_chains", 20)):
                    break
                continue

            possible_staging = [e for e in visibility
                                if event["ts"] <= e["ts"] <= end
                                and self._staging_match(event, e)]
            staging = possible_staging[0] if possible_staging else None
            if not staging:
                continue
            tail_start = staging["ts"]
            possible_dest = []
            for candidate in activity:
                if candidate is event or candidate.get("channel") == "chain":
                    continue
                if candidate.get("ts", 0) < tail_start or candidate.get("ts", 0) > end:
                    continue
                if self._destination_match(event, candidate):
                    possible_dest.append(candidate)
            for candidate in visibility:
                if candidate.get("ts", 0) < tail_start or candidate.get("ts", 0) > end:
                    continue
                if self._destination_match(event, candidate):
                    possible_dest.append(candidate)
            if not possible_dest:
                continue
            dest = sorted(possible_dest, key=lambda x: x["ts"])[-1]
            stages = [{"stage": "sensitive", "ts": event["ts"], "ref": event["ref"],
                       "path": event["path"], "channel": event["channel"]}]
            if staging:
                stages.append({
                    "stage": "staging", "ts": staging["ts"], "ref": staging["ref"],
                    "path": staging.get("path") or "", "process": staging.get("process") or "",
                    "channel": "process" if staging.get("process") else "file",
                })
            stages.append({
                "stage": "destination", "ts": dest["ts"], "ref": dest["ref"],
                "path": dest.get("path") or "", "channel": dest.get("channel") or
                dest.get("destination") or "",
            })
            chain_id = self._chain_id(event, staging, dest)
            if self._seen(chain_id):
                continue
            parent = dest.get("incident_id") or event.get("incident_id") or ""
            item = self._record(event, stages, chain_id, now, parent)
            if item:
                chains.append(item)
                self.last_status["staged"] += 1
            if len(chains) >= int(self.cfg.get("max_chains", 20)):
                break
        self.last_status["chains"] = len(chains)
        degraded = (self.last_status["activity"] != "ok"
                    or self.last_status["visibility"] != "ok")
        self.last_status["degraded"] = degraded
        self.last_status["state"] = "degraded" if degraded else "ok"
        return chains
