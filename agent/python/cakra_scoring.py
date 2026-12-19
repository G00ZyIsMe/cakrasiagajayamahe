#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Skor Siaga engine and incident helpers for the Cakra DLP agent.

The score follows the documented weighted formula:

    Score = 0.40*S + 0.25*J + 0.20*P + 0.15*W

S  data sensitivity (label + personal-data findings, capped at 100)
J  destination risk (internal share 10 ... personal cloud 90)
P  user profile (incidents in the last 30 days, plus configured overrides)
W  time of day (work hours 10, after hours 60, weekend/holiday 80)

Every finding gets a score and a recommended action; an incident is recorded
only when the score crosses `scoring.incident_min_score` (or a block is
recommended and `incident_on_block` is set), so "when to record an incident"
is an explicit, configurable rule instead of an accident.

`lookup_incident` is read-only and used by the remote-assist agent to verify
that a session is tied to a real, sufficiently scored local incident.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from datetime import datetime, timedelta

DEFAULT_SCORING = {
    "weights": {"S": 0.40, "J": 0.25, "P": 0.20, "W": 0.15},
    "s_values": {"Publik": 0, "Internal": 30, "Rahasia": 70, "Sangat Rahasia": 100},
    "pii_bonus_per_validator": 10,
    "j_values": {
        "network": 10, "local": 10, "simpan_lokal": 10,
        "document": 20, "document_open": 20,
        "print": 40, "clipboard": 50,
        "email_eksternal": 60, "upload_web": 60, "chat_app": 70,   # CAKRA-67
        "usb": 80, "cloud": 90,
    },
    "j_default": 30,
    "profile_incident_weight": 20,
    "profile_overrides": {},
    "work_hours": {"start": 8, "end": 17, "days": [1, 2, 3, 4, 5]},
    "holidays": [],
    "thresholds": {"monitor": 0, "warn": 30, "justify": 55, "block": 75},
    "incident_min_score": 55,
    "incident_on_block": True,
}

ACTION_BY_THRESHOLD = (
    ("block", "block"),
    ("justify", "minta_justifikasi"),
    ("warn", "peringatkan"),
    ("monitor", "pantau"),
)


def _deep_merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def new_incident_id(now: float | None = None) -> str:
    stamp = datetime.fromtimestamp(now or time.time()).strftime("%Y%m%d-%H%M%S")
    suffix = os.urandom(4).hex()
    return "INC-%s-%s" % (stamp, suffix)


class ScoringEngine:
    """Computes Skor Siaga and decides whether a finding is an incident."""

    def __init__(self, config: dict, conn: sqlite3.Connection | None = None):
        self.cfg = _deep_merge(DEFAULT_SCORING, (config or {}).get("scoring") or {})
        self.conn = conn
        self.thresholds = self.cfg.get("thresholds") or {}

    # ------------------------------------------------------------------
    def _sensitivity(self, label: str, validators: list[str]) -> int:
        value = int(self.cfg["s_values"].get(str(label), 0))
        bonus = int(self.cfg.get("pii_bonus_per_validator", 10)) * len(validators or [])
        return max(0, min(100, value + bonus))

    def _destination(self, channel: str, dest_type: str) -> int:
        values = self.cfg.get("j_values") or {}
        if channel in values:
            return int(values[channel])
        if dest_type in values:
            return int(values[dest_type])
        return int(self.cfg.get("j_default", 30))

    def _profile(self, user: str) -> int:
        overrides = self.cfg.get("profile_overrides") or {}
        if user and user in overrides:
            return max(0, min(100, int(overrides[user])))
        if not self.conn or not user:
            return 0
        cutoff = (datetime.now() - timedelta(days=30)).isoformat(timespec="seconds")
        try:
            row = self.conn.execute(
                "SELECT COUNT(*) FROM activity_log "
                "WHERE user=? AND incident=1 AND timestamp>=?",
                (user, cutoff)).fetchone()
            count = int(row[0] if row else 0)
        except Exception:
            count = 0
        weight = int(self.cfg.get("profile_incident_weight", 20))
        return max(0, min(100, count * weight))

    def _time_value(self, now: datetime) -> int:
        hours = self.cfg.get("work_hours") or {}
        start = int(hours.get("start", 8))
        end = int(hours.get("end", 17))
        days = set(int(d) for d in (hours.get("days") or [1, 2, 3, 4, 5]))
        holidays = set(str(d) for d in (self.cfg.get("holidays") or []))
        if now.isoweekday() not in days or now.strftime("%Y-%m-%d") in holidays:
            return 80
        if now.hour < start or now.hour >= end:
            return 60
        return 10

    def evaluate(self, user: str = "", label: str = "Internal",
                 channel: str = "", dest_type: str = "",
                 validators: list[str] | None = None,
                 now: datetime | None = None) -> dict:
        validators = list(validators or [])
        moment = now or datetime.now()
        weights = self.cfg.get("weights") or DEFAULT_SCORING["weights"]
        s = self._sensitivity(label, validators)
        j = self._destination(channel, dest_type)
        p = self._profile(user)
        w = self._time_value(moment)
        raw = (float(weights.get("S", 0.40)) * s
               + float(weights.get("J", 0.25)) * j
               + float(weights.get("P", 0.20)) * p
               + float(weights.get("W", 0.15)) * w)
        score = max(0, min(100, int(round(raw))))

        action = "monitor"
        for key, name in ACTION_BY_THRESHOLD:
            if score >= int(self.thresholds.get(key, 0)):
                action = name
                break

        reasons = ["label=%s" % label, "channel=%s" % (channel or dest_type or "-")]
        if validators:
            reasons.append("validators=%s" % ",".join(sorted(validators)))
        if p:
            reasons.append("profile_incidents_weight=%d" % p)
        if w >= 60:
            reasons.append("outside_work_hours")

        incident = score >= int(self.cfg.get("incident_min_score", 55))
        if action == "block" and self.cfg.get("incident_on_block", True):
            incident = True

        return {
            "S": s, "J": j, "P": p, "W": w,
            "score": score,
            "recommended_action": action,
            "reasons": reasons,
            "incident": bool(incident),
            "incident_id": new_incident_id(moment.timestamp()) if incident else "",
        }

    def mark_incident(self, result: dict) -> dict:
        """Force an incident when the executed action is a real block.

        The score can stay below incident_min_score (e.g. Rahasia + USB during
        work hours), but if the endpoint actually blocks the transfer, that is
        an incident by policy and must be recorded and shipped.
        """
        if result.get("incident"):
            return result
        result["incident"] = True
        result["incident_id"] = result.get("incident_id") or new_incident_id()
        return result


# ----------------------------------------------------------------------
# Incident lookup (read-only) for remote-assist gating
# ----------------------------------------------------------------------
def _readonly_uri(db_path: str) -> str:
    from pathlib import Path
    return Path(db_path).absolute().as_uri() + "?mode=ro"


def lookup_incident(db_path: str, incident_id: str) -> dict | None:
    """Return the local incident row for `incident_id`, or None."""
    if not db_path or not incident_id:
        return None
    try:
        conn = sqlite3.connect(_readonly_uri(db_path), uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute(
                "SELECT incident_id, timestamp, user, file_path, detected_types, "
                "channel, action_taken, risk_score, incident "
                "FROM activity_log WHERE incident_id=? ORDER BY id DESC LIMIT 1",
                (str(incident_id),)).fetchone()
        finally:
            conn.close()
        if not row:
            return None
        out = dict(row)
        out["score"] = float(out.get("risk_score") or 0.0)
        return out
    except Exception:
        return None


def verify_incident(db_path: str, incident_id: str,
                    min_score: float = 70.0) -> tuple[bool, str, dict | None]:
    """Gate a remote session on a real, locally recorded incident."""
    row = lookup_incident(db_path, incident_id)
    if not row:
        return False, "incident_not_found", None
    if not int(row.get("incident") or 0):
        return False, "incident_not_flagged", row
    if float(row.get("score") or 0.0) < float(min_score):
        return False, "incident_score_low", row
    return True, "", row


def load_activity_db_path(cfg: dict, base_dir: str = ".") -> str:
    """Resolve the activity DB path from agent config."""
    explicit = str(cfg.get("remote_incident_db") or "").strip()
    if explicit:
        path = explicit
    else:
        actions = cfg.get("actions_config") or {}
        path = str(actions.get("log_db_path") or "dlp_activity.db")
    path = os.path.expandvars(os.path.expanduser(path))
    if not os.path.isabs(path):
        path = os.path.join(base_dir, path)
    return os.path.abspath(path)


if __name__ == "__main__":  # tiny self-check: python cakra_scoring.py
    engine = ScoringEngine({"scoring": {}})
    demo = engine.evaluate(user="demo", label="Rahasia", channel="usb",
                           validators=["nik"], now=datetime(2026, 12, 13, 22, 0))
    print(json.dumps(demo, ensure_ascii=False, indent=2))
