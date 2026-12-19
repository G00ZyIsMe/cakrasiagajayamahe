"""CAKRA-34: the endpoint agent's own risk verdict on a DLP event.

Agent ref-py 2.4.0 and later score an event locally (Skor Siaga) and send the
result with it: risk_score, risk_breakdown {S, J, P, W}, recommended_action,
risk_reasons, incident and incident_id. The server keeps them for display only,
under keys that start with "agent_", so they can never be mistaken for the
server's own risk_score or for a case id:

    agent_risk_score, agent_risk_breakdown, agent_recommended_action,
    agent_risk_reasons, agent_incident, agent_incident_id

They are never read when the server scores the event, decides whether to keep
it, raises an alert or opens an incident. Every field is checked on its own:
a bad field is dropped and reported back to the sender, the event is still
stored.
"""
from __future__ import annotations

import math
import re

# Skor Siaga parts of agent/python/cakra_scoring.py; a later agent may add more
BREAKDOWN_KEY = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,15}$")
BREAKDOWN_MAX_KEYS = 8
# block / minta_justifikasi / peringatkan / pantau are cakra_scoring.ACTION_BY_THRESHOLD,
# report comes from cakra_chain; the English names are accepted for other senders.
ACTIONS = ("block", "minta_justifikasi", "peringatkan", "pantau",
           "report", "monitor", "warn", "justify", "allow")
INCIDENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
REASON = re.compile(r"^[A-Za-z0-9_.,:=/+ -]{1,80}$")
MAX_REASONS = 8
FIELDS = ("risk_score", "risk_breakdown", "recommended_action", "risk_reasons",
          "incident", "incident_id")


def _score(raw) -> int | None:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    if not math.isfinite(float(raw)) or not 0 <= raw <= 100:
        return None
    return int(round(raw))


def clean(ev: dict, errors: list | None = None) -> dict:
    """The agent_* signals of one event. `errors` gets (field, message) for every
    field that was sent but could not be kept."""
    out: dict = {}

    def bad(field: str, msg: str) -> None:
        if errors is not None:
            errors.append((field, msg))

    if "risk_score" in ev and ev["risk_score"] is not None:
        v = _score(ev["risk_score"])
        if v is None:
            bad("risk_score", "harus angka 0-100")
        else:
            out["agent_risk_score"] = v

    raw = ev.get("risk_breakdown")
    if raw is not None:
        if not isinstance(raw, dict):
            bad("risk_breakdown", "harus objek, misalnya {\"S\":80,\"J\":80,\"P\":0,\"W\":80}")
        elif len(raw) > BREAKDOWN_MAX_KEYS:
            bad("risk_breakdown", "paling banyak %d bagian" % BREAKDOWN_MAX_KEYS)
        else:
            parts = {}
            for k, v in raw.items():
                n = _score(v)
                if not isinstance(k, str) or not BREAKDOWN_KEY.match(k) or n is None:
                    bad("risk_breakdown.%s" % str(k)[:16],
                        "nama 1-16 huruf/angka dan nilai angka 0-100")
                    continue
                parts[k] = n
            if parts:
                out["agent_risk_breakdown"] = parts

    raw = ev.get("recommended_action")
    if raw not in (None, ""):
        v = raw.strip().lower() if isinstance(raw, str) else None
        if v not in ACTIONS:
            bad("recommended_action", "harus salah satu dari: %s" % ", ".join(ACTIONS))
        else:
            out["agent_recommended_action"] = v

    raw = ev.get("risk_reasons")
    if raw not in (None, []):
        if not isinstance(raw, (list, tuple)):
            bad("risk_reasons", "harus daftar teks")
        else:
            reasons = []
            for r in raw:
                if isinstance(r, str) and REASON.match(r.strip()) and r.strip() not in reasons:
                    reasons.append(r.strip())
                else:
                    bad("risk_reasons", "tiap alasan 1-80 karakter: huruf, angka, spasi, _.,:=/+-")
                    break
            if len(reasons) > MAX_REASONS:
                bad("risk_reasons", "hanya %d alasan pertama yang disimpan" % MAX_REASONS)
            if reasons:
                out["agent_risk_reasons"] = reasons[:MAX_REASONS]

    raw = ev.get("incident")
    if raw is not None:
        if isinstance(raw, bool):
            out["agent_incident"] = raw
        else:
            bad("incident", "harus true atau false")

    raw = ev.get("incident_id")
    if raw not in (None, ""):
        v = raw.strip() if isinstance(raw, str) else ""
        if not INCIDENT_ID.match(v):
            bad("incident_id", "1-64 karakter: huruf, angka, ._:- (diawali huruf/angka)")
        else:
            out["agent_incident_id"] = v
    return out
