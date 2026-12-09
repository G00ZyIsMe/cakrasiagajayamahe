"""Structured JSON logging with correlation IDs for new DLP features."""
from __future__ import annotations

import json
import logging
import os
import sys
import uuid
from contextvars import ContextVar

_CORRELATION: ContextVar[str] = ContextVar("cakra_correlation", default="")
_LEVEL = os.environ.get("DLP_LOG_LEVEL", "INFO").upper()


def new_correlation() -> str:
    cid = uuid.uuid4().hex
    _CORRELATION.set(cid)
    return cid


def correlation_id() -> str:
    cid = _CORRELATION.get()
    if not cid:
        cid = new_correlation()
    return cid


def set_correlation(cid: str) -> str:
    _CORRELATION.set(str(cid or "")[:64])
    return _CORRELATION.get()


def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger("cakra." + name)
    if not logger.handlers:
        h = logging.StreamHandler(sys.stderr)
        h.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(h)
    logger.setLevel(getattr(logging, _LEVEL, logging.INFO))
    logger.propagate = False
    return logger


def log(logger: logging.Logger, event: str, level: str = "info", **fields) -> None:
    payload = {
        "ts": __import__("time").time(),
        "level": level.lower(),
        "event": event,
        "correlation_id": correlation_id(),
    }
    payload.update(fields)
    line = json.dumps(payload, ensure_ascii=False, default=str, separators=(",", ":"))
    getattr(logger, level.lower(), logger.info)(line)
