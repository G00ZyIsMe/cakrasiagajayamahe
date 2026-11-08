"""Minimal YARA-like rule evaluation — literal/hex byte matching only.

NO third-party yara, NO regex eval on untrusted patterns, NO code exec. Rules are
loaded from a trusted rules dir baked into the image. Rule schema:
  {"name": str, "severity": "low|medium|high", "category": str,
   "literals": ["plain-string", ...], "hex": ["4d5a", ...]}
A rule hits when ANY of its literals/hex patterns is present. Deterministic.
"""
import json
import os
from .limits import AnalysisLimits, DEFAULT

_RULES_DIR = os.environ.get("GARUDA_SANDBOX_RULES", "/opt/garuda-sandbox/rules")


def _load_rules(limits: AnalysisLimits) -> list:
    rules = []
    if not os.path.isdir(_RULES_DIR):
        return rules
    for fn in sorted(os.listdir(_RULES_DIR)):
        if not fn.endswith(".json"):
            continue
        if len(rules) >= limits.max_rules:
            break
        try:
            with open(os.path.join(_RULES_DIR, fn), "r", encoding="utf-8") as f:
                r = json.load(f)
            if not isinstance(r, dict) or "name" not in r:
                continue
            lits = [s.encode()[:limits.max_rule_literal] for s in r.get("literals", []) if isinstance(s, str)]
            hexs = []
            for h in r.get("hex", []):
                try:
                    hexs.append(bytes.fromhex(h)[:limits.max_rule_literal])
                except ValueError:
                    continue
            if lits or hexs:
                rules.append({"name": r["name"], "severity": r.get("severity", "medium"),
                              "category": r.get("category", "generic"),
                              "description": r.get("description", ""),
                              "literals": lits, "hex": hexs})
        except Exception:
            continue
    return rules


def analyze(data: bytes, limits: AnalysisLimits = DEFAULT) -> dict:
    rules = _load_rules(limits)
    hits = []
    for r in rules:
        matched = []
        for lit in r["literals"]:
            if lit and lit in data:
                matched.append(lit.decode("utf-8", "replace")[:80])
        for hx in r["hex"]:
            if hx and hx in data:
                matched.append("hex:" + hx.hex()[:40])
        if matched:
            hits.append({"rule": r["name"], "severity": r["severity"],
                         "category": r["category"], "description": r["description"],
                         "matched": matched[:10]})
    return {
        "status": "ok", "rules_loaded": len(rules), "hits": hits,
        "note": "no hits != clean — only 'no indicators in static-v1 ruleset'",
    }
