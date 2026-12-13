#!/usr/bin/env python3
"""Masked evidence for DLP events (CAKRA-37).

The agent never stores or sends the text it matched. Evidence is a short list
of "kind:mask" items, the same shape the PowerShell agent sends:

    nik:3201****0001, kartu_kredit:4111****1111, password:****, private_key:header

safe() is the last check before an event is queued or sent, also for events
that an older version left in the offline queue: every item that does not
look like a mask is replaced by "redacted".
"""
from __future__ import annotations

import re

MAX_ITEMS = 6
# Kinds whose value is never shown, not even in part.
SECRET_KINDS = {"password", "kata_sandi", "credential", "jwt", "token", "secret",
                "api_key", "password_assignment"}
LABEL_KINDS = {"kata_kunci_rahasia", "keyword", "banner", "classification"}

_KIND = r"[a-z0-9_.\-]{1,40}"
_MASKED = re.compile(r"^(%s):(?:\*{4}|[A-Za-z0-9]{2,4}\*{4}[A-Za-z0-9]{2,4})$" % _KIND)
_LABEL = re.compile(r"^(%s):[A-Z][A-Z ]{0,39}$" % _KIND)


def kind_name(kind) -> str:
    return re.sub(r"[^a-z0-9_.\-]", "_", str(kind or "data").lower())[:40] or "data"


def mask(value, kind) -> str:
    """Like Get-Masked in the PowerShell agent: the first and last few letters
    or digits of a long value, nothing of a short one or of a secret. The
    shown part grows with the value but stays well under half of it:
    9-12 characters show 2+2, 13-15 show 3+3, 16 and more show 4+4."""
    kind = kind_name(kind)
    if kind == "private_key":
        return "private_key:header"
    if kind in LABEL_KINDS:
        label = re.sub(r"[^A-Za-z ]", "", str(value or "")).strip().upper()[:40]
        return "%s:%s" % (kind, label) if label else kind + ":****"
    clean = re.sub(r"[^0-9A-Za-z]", "", str(value or ""))
    if kind in SECRET_KINDS or len(clean) <= 8:
        return kind + ":****"
    show = 2 if len(clean) <= 12 else (3 if len(clean) <= 15 else 4)
    return "%s:%s****%s" % (kind, clean[:show], clean[-show:])


def build(matches) -> str:
    """matches: iterable of (kind, matched text). Returns the evidence string."""
    out = []
    for kind, value in matches:
        item = mask(value, kind)
        if item not in out:
            out.append(item)
        if len(out) >= MAX_ITEMS:
            break
    return ",".join(out)


def safe(evidence) -> str:
    """Evidence fit to store or send: items that are not masks become
    "redacted"."""
    text = str(evidence or "").strip()
    if not text:
        return ""
    out = []
    for item in text.split(",")[:MAX_ITEMS]:
        item = item.strip()
        m = _MASKED.match(item)
        if m and (m.group(1) not in SECRET_KINDS or item.endswith(":****")):
            out.append(item)
        elif item == "private_key:header":
            out.append(item)
        elif _LABEL.match(item) and item.split(":", 1)[0] in LABEL_KINDS:
            out.append(item)
        else:
            out.append("redacted")
    return ",".join(out)


def safe_event(event):
    """The event with its evidence made safe (changed in place, also returned)."""
    if isinstance(event, dict) and "evidence" in event:
        event["evidence"] = safe(event.get("evidence"))
    return event
