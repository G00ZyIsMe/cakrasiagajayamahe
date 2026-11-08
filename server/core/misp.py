from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
import uuid

from . import events

_MAX_BODY = 2 * 1024 * 1024
_IOC_TYPES = {"ip", "ipv4", "ipv6", "domain", "hostname", "sha256", "md5", "url", "email"}
_TYPE_ALIASES = {"ipv4": "ip", "ipv6": "ip", "hostname": "domain"}


def _env(name: str, default: str = "") -> str:
    return str(os.environ.get(name, default) or "").strip()


def _cfg() -> dict:
    return {
        "url": _env("GARUDA_MISP_URL").rstrip("/"),
        "key": _env("GARUDA_MISP_KEY"),
        "verify": _env("GARUDA_MISP_INSECURE", "0") not in ("1", "true", "yes"),
    }


def configured() -> bool:
    cfg = _cfg()
    return bool(cfg["url"] and cfg["key"])


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS iocs(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, type TEXT, value TEXT,
              source TEXT, note TEXT, tlp TEXT DEFAULT 'amber');
            CREATE UNIQUE INDEX IF NOT EXISTS idx_iocs_value ON iocs(type, value);
            CREATE TABLE IF NOT EXISTS misp_sync(
              name TEXT PRIMARY KEY, ts REAL, pushed INTEGER, pulled INTEGER, detail TEXT);
            """
        )


def _norm_type(kind: str) -> str:
    kind = str(kind or "").strip().lower()
    kind = _TYPE_ALIASES.get(kind, kind)
    if kind not in _IOC_TYPES:
        raise ValueError("tipe IoC tidak valid: " + kind)
    return kind


def add_ioc(kind: str, value: str, source: str = "manual", note: str = "", tlp: str = "amber") -> dict:
    kind = _norm_type(kind)
    value = str(value or "").strip()
    if not value:
        raise ValueError("value IoC kosong")
    with events.db() as c:
        c.execute("INSERT INTO iocs(ts,type,value,source,note,tlp) VALUES(?,?,?,?,?,?) "
                  "ON CONFLICT(type,value) DO UPDATE SET ts=excluded.ts, "
                  "source=excluded.source, note=excluded.note",
                  (time.time(), kind, value[:512], str(source)[:120], str(note)[:300], str(tlp)[:20]))
    return {"ok": True, "type": kind, "value": value}


def list_iocs(limit: int = 200) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM iocs ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()]


def state() -> dict:
    cfg = _cfg()
    with events.db() as c:
        counts = {r["type"]: r["n"] for r in c.execute(
            "SELECT type, COUNT(*) n FROM iocs GROUP BY type").fetchall()}
        total = c.execute("SELECT COUNT(*) n FROM iocs").fetchone()["n"]
        last = c.execute("SELECT * FROM misp_sync ORDER BY ts DESC LIMIT 1").fetchone()
    return {"configured": configured(), "url": cfg["url"], "counts": counts, "total": total,
            "last_sync": dict(last) if last else None, "dry_run": not configured()}


def _http(path: str, payload: dict | None = None) -> dict:
    cfg = _cfg()
    url = cfg["url"] + path
    data = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Authorization": cfg["key"], "Accept": "application/json",
        "Content-Type": "application/json", "User-Agent": "cakra-siaga/1.0",
    })
    ctx = None
    if not cfg["verify"]:
        import ssl
        ctx = ssl._create_unverified_context()
    with urllib.request.urlopen(req, timeout=12, context=ctx) as resp:
        body = resp.read(_MAX_BODY)
    try:
        return json.loads(body.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return {"raw": body.decode("utf-8", "replace")[:2000]}


def _misp_type(kind: str) -> str:
    return {"ip": "ip-dst", "domain": "domain", "sha256": "sha256",
            "md5": "md5", "url": "url", "email": "email-src"}.get(kind, kind)


def push(items: list[dict], actor: str = "operator") -> dict:
    normalized = []
    for item in items or []:
        kind = _norm_type(item.get("type"))
        value = str(item.get("value") or "").strip()
        if not value:
            continue
        normalized.append({"type": kind, "value": value,
                           "note": str(item.get("note") or "")[:300],
                           "tlp": str(item.get("tlp") or "amber")[:20]})
    if not normalized:
        raise ValueError("tidak ada IoC untuk dikirim")
    for item in normalized:
        add_ioc(item["type"], item["value"], source="misp-push", note=item["note"], tlp=item["tlp"])

    if not configured():
        with events.db() as c:
            c.execute("INSERT INTO misp_sync(name,ts,pushed,pulled,detail) VALUES(?,?,?,?,?) "
                      "ON CONFLICT(name) DO UPDATE SET ts=excluded.ts, pushed=excluded.pushed, "
                      "pulled=excluded.pulled, detail=excluded.detail",
                      ("push", time.time(), len(normalized), 0, "dry-run: disimpan lokal"))
        events.audit(actor, "MISP_PUSH", "%d ioc (dry-run)" % len(normalized))
        return {"ok": True, "mode": "dry-run", "pushed": len(normalized),
                "detail": "MISP belum dikonfigurasi; IoC disimpan lokal dan dipakai rule IOC-MATCH-001"}

    sent, errors = 0, []
    for item in normalized:
        try:
            _http("/attributes/add", {
                "type": _misp_type(item["type"]), "value": item["value"],
                "to_ids": True, "comment": item["note"] or "cakra-siaga",
                "distribution": "0",
            })
            sent += 1
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            errors.append("%s=%s: %s" % (item["type"], item["value"][:60], exc))
    with events.db() as c:
        c.execute("INSERT INTO misp_sync(name,ts,pushed,pulled,detail) VALUES(?,?,?,?,?) "
                  "ON CONFLICT(name) DO UPDATE SET ts=excluded.ts, pushed=excluded.pushed, "
                  "pulled=excluded.pulled, detail=excluded.detail",
                  ("push", time.time(), sent, 0, "; ".join(errors)[:400]))
    events.audit(actor, "MISP_PUSH", "%d/%d terkirim" % (sent, len(normalized)))
    return {"ok": not errors, "mode": "misp", "pushed": sent,
            "failed": len(errors), "errors": errors[:5]}


def pull(limit: int = 100, actor: str = "operator") -> dict:
    if not configured():
        return {"ok": False, "mode": "dry-run",
                "detail": "set GARUDA_MISP_URL dan GARUDA_MISP_KEY untuk pull"}
    data = _http("/attributes/restSearch", {
        "returnFormat": "json", "limit": int(limit), "to_ids": 1,
    })
    attrs = (((data or {}).get("response") or {}).get("Attribute") or [])
    stored = 0
    for attr in attrs:
        kind = {"ip-dst": "ip", "ip-src": "ip", "domain": "domain", "hostname": "domain",
                "sha256": "sha256", "md5": "md5", "url": "url", "email-src": "email"}.get(
                    str(attr.get("type") or "").lower())
        value = str(attr.get("value") or "").strip()
        if not kind or not value:
            continue
        add_ioc(kind, value, source="misp", note=str(attr.get("comment") or "")[:300],
                tlp=str(attr.get("Tag") or "amber")[:20] if isinstance(attr.get("Tag"), str) else "amber")
        stored += 1
    with events.db() as c:
        c.execute("INSERT INTO misp_sync(name,ts,pushed,pulled,detail) VALUES(?,?,?,?,?) "
                  "ON CONFLICT(name) DO UPDATE SET ts=excluded.ts, pushed=excluded.pushed, "
                  "pulled=excluded.pulled, detail=excluded.detail",
                  ("pull", time.time(), 0, stored, "%d atribut" % len(attrs)))
    events.audit(actor, "MISP_PULL", "%d ioc" % stored)
    return {"ok": True, "mode": "misp", "pulled": stored, "received": len(attrs)}


def _pattern(kind: str, value: str) -> str:
    if kind == "ip":
        return "[ipv4-addr:value = '%s']" % value
    if kind == "domain":
        return "[domain-name:value = '%s']" % value
    if kind == "sha256":
        return "[file:hashes.'SHA-256' = '%s']" % value
    if kind == "md5":
        return "[file:hashes.MD5 = '%s']" % value
    if kind == "url":
        return "[url:value = '%s']" % value
    return "[email-addr:value = '%s']" % value


def export_stix(limit: int = 1000) -> dict:
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    objects = []
    for row in list_iocs(limit):
        pattern = _pattern(row["type"], row["value"])
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": "indicator--%s" % uuid.uuid5(uuid.NAMESPACE_URL, pattern),
            "created": now,
            "modified": now,
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": now,
            "name": "%s %s" % (row["type"], row["value"][:80]),
            "description": row.get("note") or "",
            "labels": ["malicious-activity"],
            "confidence": 80,
        })
    return {
        "type": "bundle",
        "id": "bundle--%s" % uuid.uuid4(),
        "spec_version": "2.1",
        "objects": objects,
    }


_STIX_PATTERNS = (
    (re.compile(r"ipv[46]-addr:value\s*=\s*'([^']+)'"), "ip"),
    (re.compile(r"domain-name:value\s*=\s*'([^']+)'"), "domain"),
    (re.compile(r"file:hashes\.'?sha-256'?\s*=\s*'([^']+)'", re.I), "sha256"),
    (re.compile(r"file:hashes\.md5\s*=\s*'([^']+)'", re.I), "md5"),
    (re.compile(r"url:value\s*=\s*'([^']+)'"), "url"),
    (re.compile(r"email-addr:value\s*=\s*'([^']+)'"), "email"),
)


def import_stix(bundle: dict, actor: str = "operator") -> dict:
    if not isinstance(bundle, dict) or not isinstance(bundle.get("objects"), list):
        raise ValueError("bundle STIX tidak valid")
    stored = 0
    for obj in bundle["objects"][:5000]:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        pattern = str(obj.get("pattern") or "")
        for rx, kind in _STIX_PATTERNS:
            match = rx.search(pattern)
            if not match:
                continue
            add_ioc(kind, match.group(1), source="stix",
                    note=str(obj.get("description") or obj.get("name") or "")[:300])
            stored += 1
            break
    events.audit(actor, "STIX_IMPORT", "%d ioc" % stored)
    return {"ok": True, "imported": stored, "objects": len(bundle["objects"])}
