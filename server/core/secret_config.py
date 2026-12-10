"""Encrypt and mask secret fields inside integration configs (M4).

SOAR hubs, DLP connectors and DSPM repos keep their settings as one JSON
column. Secret fields in it are sealed with the key from secure_store, so a
database copy does not hold usable passwords, and masked before they reach
the dashboard. A sealed value looks like {"$sealed": "<base64>"}.
"""
from __future__ import annotations

import base64
import json
from urllib.parse import urlsplit

from . import secure_store

MASK = "***"
_TAG = "$sealed"
_SECRET_PARTS = ("password", "secret", "token", "private_key", "credentials",
                 "service_account", "api_key", "apikey")


def is_secret(key: str, extra: tuple = ()) -> bool:
    k = str(key).lower()
    return k in extra or any(part in k for part in _SECRET_PARTS)


def _sealed(value) -> bool:
    return isinstance(value, dict) and _TAG in value


def seal(cfg: dict, scope: str, extra: tuple = ()) -> dict:
    out = {}
    for k, v in (cfg or {}).items():
        if is_secret(k, extra) and v not in (None, "") and not _sealed(v):
            blob = secure_store.seal_json(v, ("%s:%s" % (scope, k)).encode())
            out[k] = {_TAG: base64.b64encode(blob).decode()}
        else:
            out[k] = v
    return out


def unseal(cfg: dict, scope: str) -> dict:
    out = {}
    for k, v in (cfg or {}).items():
        if _sealed(v):
            try:
                v = secure_store.open_json(base64.b64decode(v[_TAG]),
                                           ("%s:%s" % (scope, k)).encode())
            except Exception as exc:
                raise ValueError("kredensial %s tidak bisa dibuka, simpan ulang "
                                 "konfigurasinya" % k) from exc
        out[k] = v
    return out


def mask(cfg: dict, scope: str, extra: tuple = ()) -> dict:
    """Copy for the dashboard. A secret URL keeps its host so the operator can
    still tell the entries apart."""
    out = {}
    for k, v in (cfg or {}).items():
        if not is_secret(k, extra) or v in (None, ""):
            out[k] = v
            continue
        out[k] = MASK
        if str(k).lower() == "url":
            try:
                parts = urlsplit(str(unseal({k: v}, scope)[k]))
                if parts.scheme and parts.hostname:
                    out[k] = "%s://%s/%s" % (parts.scheme, parts.hostname, MASK)
            except ValueError:
                pass
    return out


def loads(raw) -> dict:
    try:
        out = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return out if isinstance(out, dict) else {}


def dumps(cfg: dict, limit: int = 32000) -> str:
    raw = json.dumps(cfg, ensure_ascii=False)
    if len(raw) > limit:
        raise ValueError("konfigurasi terlalu besar")
    return raw


def migrate(c, table: str, scope: str, extra: tuple = ()) -> int:
    """Seal plain-text secrets written by older versions. Idempotent."""
    n = 0
    for r in c.execute("SELECT id, config_json FROM %s" % table).fetchall():
        cfg = loads(r["config_json"])
        new = seal(cfg, scope, extra)
        if new != cfg:
            c.execute("UPDATE %s SET config_json=? WHERE id=?" % table,
                      (json.dumps(new, ensure_ascii=False), r["id"]))
            n += 1
    return n
