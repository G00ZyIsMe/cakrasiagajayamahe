"""Logging filters that keep bearer tokens out of uvicorn logs (W18).

The dashboard and legacy agents still pass ``?token=...`` in URLs, and
uvicorn logs the full path + query string both in the access log
(``uvicorn.access``) and in WebSocket handshake lines (``uvicorn.error``).
Attach :class:`RedactTokenFilter` to the handlers in the uvicorn
``--log-config`` (see ``deploy/uvicorn-log.json``) so every record is
scrubbed before it reaches journald/stdout.
"""
from __future__ import annotations

import logging
import re
from typing import Any

# Query/form-style secrets: token=, access_token=, refresh_token= (any case).
# The value runs until the next separator, quote or whitespace.
_TOKEN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])((?:access_|refresh_)?token=)[^&;\s\"'#]+"
)
REDACTED = "***"


def redact(text: str) -> str:
    """Return ``text`` with token query values replaced by ``***``."""
    if not text or "token=" not in text.lower():
        return text
    return _TOKEN_RE.sub(r"\1" + REDACTED, text)


def _scrub(value: Any) -> Any:
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, bytes):
        try:
            return redact(value.decode("latin-1"))
        except Exception:  # noqa: BLE001
            return value
    return value


class RedactTokenFilter(logging.Filter):
    """Rewrite ``record.msg``/``record.args`` in place; never drops records."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if isinstance(record.msg, str):
                record.msg = redact(record.msg)
            args = record.args
            if isinstance(args, tuple):
                record.args = tuple(_scrub(a) for a in args)
            elif isinstance(args, dict):
                record.args = {k: _scrub(v) for k, v in args.items()}
        except Exception:  # noqa: BLE001 - logging must never raise
            pass
        return True
