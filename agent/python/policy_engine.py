#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cakra PolicyEngine — deterministic policy evaluation with exceptions and
cumulative (drip) rules.

Replaces the ad-hoc branching in run_endpoint. A policy matches on label /
vector / user / path / destination; the first matching policy (lowest
priority number) wins; exceptions are evaluated after the match. Cumulative
rules count hits per (user, policy_id, vector) inside a sliding window.

Policies are signed. Unsigned or invalid payloads are rejected (fail closed)
when a signing key is configured; when no key is configured the local policy
set is used as-is (development mode).

This module has no side effects beyond its own SQLite counter table.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import sqlite3
import time

try:
    from cakra_shipper import rsa_verify_sha256
    HAS_SIG = True
except Exception:
    HAS_SIG = False

    def rsa_verify_sha256(payload, signature_b64, pub):
        return False


# ----------------------------------------------------------------------
# Signing / canonicalization
# ----------------------------------------------------------------------

def canonical_json(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def verify_policy_set(policy_set: dict, pubkey: dict | None) -> bool:
    """Verify the RS256 signature over the policies list.

    policy_set = {"policies": [...], "signature": b64, "version": int}
    Returns False on any mismatch or missing signature. With pubkey=None the
    caller is in development mode and the check is skipped by the caller.
    """
    if pubkey is None:
        return False
    if not HAS_SIG:
        return False
    signature = policy_set.get("signature") or ""
    payload = {"policies": policy_set.get("policies") or [],
               "version": policy_set.get("version")}
    if not signature:
        return False
    return rsa_verify_sha256(canonical_json(payload), signature, pubkey)


# ----------------------------------------------------------------------
# PolicyEngine
# ----------------------------------------------------------------------

class PolicyDecision:
    __slots__ = ("policy_id", "policy_version", "action", "exception_id",
                 "cumulative_hits", "reason")

    def __init__(self, policy_id="", policy_version=0, action="report",
                 exception_id="", cumulative_hits=0, reason=""):
        self.policy_id = policy_id
        self.policy_version = int(policy_version or 0)
        self.action = action
        self.exception_id = exception_id
        self.cumulative_hits = int(cumulative_hits or 0)
        self.reason = reason

    def as_dict(self):
        return {
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "action": self.action,
            "exception_id": self.exception_id,
            "cumulative_hits": self.cumulative_hits,
            "reason": self.reason,
        }


class PolicyEngine:
    """Evaluate policies in priority order against a single finding context.

    ctx keys: label, vector, user, path, destination, score, confidence.
    """

    def __init__(self, policies=None, db_path=None, default_action="report",
                 min_version=0):
        # policies: list of dicts, already signature-verified by caller.
        self._policies = sorted(
            [p for p in (policies or [])
             if int(p.get("version") or 0) >= int(min_version or 0)],
            key=lambda p: int(p.get("priority") or 1000))
        self.default_action = default_action
        self.db_path = db_path
        self._db = None
        if db_path:
            self._db = sqlite3.connect(db_path, check_same_thread=False,
                                       timeout=10)
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS cumulative_hits ("
                "scope TEXT NOT NULL, ts REAL NOT NULL)")
            self._db.execute(
                "CREATE INDEX IF NOT EXISTS idx_cum_scope_ts "
                "ON cumulative_hits(scope, ts)")
            self._db.commit()

    # -- matching ------------------------------------------------------
    @staticmethod
    def _list(value):
        if value is None:
            return []
        if isinstance(value, (list, tuple, set)):
            return [str(v) for v in value]
        return [str(value)]

    @staticmethod
    def _match_value(rule_values, actual):
        if not rule_values:
            return True
        actual = str(actual or "")
        for rule in rule_values:
            if rule == "*" or rule == actual:
                return True
            if any(ch in rule for ch in "*?") and fnmatch.fnmatch(actual, rule):
                return True
        return False

    def _matches(self, policy, ctx):
        m = policy.get("match") or {}
        checks = (
            ("label", self._list(m.get("label"))),
            ("vector", self._list(m.get("vector"))),
            ("user", self._list(m.get("user"))),
            ("path", self._list(m.get("path_glob"))),
            ("destination", self._list(m.get("destination"))),
        )
        for key, rules in checks:
            if rules and not self._match_value(rules, ctx.get(key)):
                return False
        return True

    def _is_excepted(self, policy, ctx):
        exc = policy.get("exceptions") or {}
        for key, rules in (
            ("user", self._list(exc.get("user"))),
            ("path", self._list(exc.get("path_glob"))),
            ("destination", self._list(exc.get("destination"))),
            ("label", self._list(exc.get("label"))),
            ("vector", self._list(exc.get("vector"))),
        ):
            if rules and self._match_value(rules, ctx.get(key)):
                return True
        return False

    def _threshold_ok(self, policy, ctx):
        t = policy.get("threshold") or {}
        score_min = t.get("score")
        conf_min = t.get("confidence")
        if score_min is not None and float(ctx.get("score") or 0) < float(score_min):
            return False
        if conf_min is not None and float(ctx.get("confidence") or 0) < float(conf_min):
            return False
        return True

    # -- cumulative ----------------------------------------------------
    def _cumulative_hit(self, policy, ctx):
        window = policy.get("window") or {}
        seconds = float(window.get("seconds") or 0)
        hits_needed = int(window.get("hits") or 0)
        if seconds <= 0 or hits_needed <= 0 or self._db is None:
            return 0, False
        scope = "%s|%s|%s" % (ctx.get("user"), policy.get("policy_id"),
                              ctx.get("vector"))
        now = time.time()
        cur = self._db.cursor()
        cur.execute("INSERT INTO cumulative_hits(scope, ts) VALUES (?, ?)",
                    (scope, now))
        cur.execute("DELETE FROM cumulative_hits WHERE ts < ?", (now - seconds,))
        cur.execute("SELECT COUNT(*) FROM cumulative_hits WHERE scope = ? "
                    "AND ts >= ?", (scope, now - seconds))
        count = int(cur.fetchone()[0])
        self._db.commit()
        return count, count >= hits_needed

    # -- evaluation ----------------------------------------------------
    def evaluate(self, ctx) -> PolicyDecision:
        """First matching policy wins; exceptions checked after the match."""
        for policy in self._policies:
            if not self._matches(policy, ctx):
                continue
            if self._is_excepted(policy, ctx):
                return PolicyDecision(
                    policy_id=str(policy.get("policy_id") or ""),
                    policy_version=policy.get("version"),
                    action="report",
                    exception_id=str(policy.get("policy_id") or ""),
                    reason="exception")
            if not self._threshold_ok(policy, ctx):
                return PolicyDecision(
                    policy_id=str(policy.get("policy_id") or ""),
                    policy_version=policy.get("version"),
                    action="report",
                    reason="below_threshold")
            hits, cum_ok = self._cumulative_hit(policy, ctx)
            if (policy.get("window") or {}).get("hits") and not cum_ok:
                return PolicyDecision(
                    policy_id=str(policy.get("policy_id") or ""),
                    policy_version=policy.get("version"),
                    action="report",
                    cumulative_hits=hits,
                    reason="cumulative_below_window")
            return PolicyDecision(
                policy_id=str(policy.get("policy_id") or ""),
                policy_version=policy.get("version"),
                action=str(policy.get("action") or "report"),
                cumulative_hits=hits,
                reason="matched")
        return PolicyDecision(action=self.default_action, reason="no_match")

    def close(self):
        if self._db is not None:
            try:
                self._db.close()
            except Exception:
                pass
            self._db = None


def policy_set_hash(policies) -> str:
    return hashlib.sha256(canonical_json(policies or [])).hexdigest()
