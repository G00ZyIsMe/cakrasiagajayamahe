"""Signing keys on disk (T17, T18): one random key per file, written in one step.

Rotation: stop the server, delete the file, start it again. Everything signed with
the old key (sessions, or remote agent tokens) is refused afterwards.
"""
from __future__ import annotations

import os
from pathlib import Path

from . import events

MIN_BYTES = 32


def load_or_create(path: Path) -> bytes:
    """The key in `path`. A missing or too short one (crash while writing) is replaced."""
    try:
        key = path.read_bytes()
        if len(key) >= MIN_BYTES:
            return key
        events.audit("system", "KEY_REPLACED", "%s hanya %d byte" % (path.name, len(key)))
    except FileNotFoundError:
        pass
    key = os.urandom(MIN_BYTES)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name("%s.%d.tmp" % (path.name, os.getpid()))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    return key
