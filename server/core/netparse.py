from __future__ import annotations

import json
import time

MAX_BYTES = 8 * 1024 * 1024
MAX_LINES = 20000


def _f(value, default=None):
    if value in (None, "", "-", "(empty)"):
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _i(value, default=None):
    if value in (None, "", "-", "(empty)"):
        return default
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _zeek_header(lines: list[str]) -> tuple[str, list[str], int]:
    sep = "\t"
    fields: list[str] = []
    start = 0
    for idx, line in enumerate(lines[:40]):
        if line.startswith("#separator"):
            raw = line.split(" ", 1)[1].strip() if " " in line else "\\x09"
            sep = raw.replace("\\x09", "\t").replace("\\x20", " ")
            if len(sep) != 1:
                sep = "\t"
        elif line.startswith("#fields"):
            fields = line.split(sep)[1:]
            start = idx + 1
        elif line.startswith("#") and fields:
            start = idx + 1
            break
        elif not line.startswith("#") and fields:
            start = idx
            break
    return sep, [f.strip() for f in fields], start


def _zeek_kind(fields: list[str], filename: str) -> str:
    name = filename.lower()
    if "query" in fields and ("qtype" in fields or "qtype_name" in fields):
        return "dns"
    if "id.orig_h" in fields and ("id.resp_p" in fields or "proto" in fields):
        if "method" in fields and "uri" in fields:
            return "http"
        return "conn"
    if "smb" in name or "share" in fields:
        return "smb"
    return "conn"


def _zeek_conn(rec: dict) -> dict | None:
    src = rec.get("id.orig_h")
    dst = rec.get("id.resp_h")
    if not src and not dst:
        return None
    return {
        "type": "network",
        "ts": _f(rec.get("ts"), time.time()),
        "src_ip": src,
        "dst_ip": dst,
        "dst_port": _i(rec.get("id.resp_p")),
        "proto": rec.get("proto"),
        "service": rec.get("service"),
        "bytes_out": _i(rec.get("orig_bytes")),
        "bytes_in": _i(rec.get("resp_bytes")),
        "action": rec.get("conn_state"),
        "detail": rec.get("service") or rec.get("conn_state"),
        "share": rec.get("share") or rec.get("path") if "share" in rec or "path" in rec else None,
    }


def _zeek_dns(rec: dict) -> dict | None:
    qname = rec.get("query")
    if not qname:
        return None
    return {
        "type": "dns",
        "ts": _f(rec.get("ts"), time.time()),
        "src_ip": rec.get("id.orig_h"),
        "dst_ip": rec.get("id.resp_h"),
        "qname": qname,
        "qtype": rec.get("qtype_name") or rec.get("qtype"),
        "action": rec.get("rcode_name") or rec.get("rcode"),
        "detail": rec.get("answers"),
    }


def _query_of(uri: str) -> str | None:
    raw = str(uri or "")
    if "?" not in raw:
        return None
    return raw.split("?", 1)[1][:4096] or None


def _zeek_http(rec: dict) -> dict | None:
    uri = rec.get("uri")
    if not uri:
        return None
    return {
        "type": "http",
        "ts": _f(rec.get("ts"), time.time()),
        "src_ip": rec.get("id.orig_h"),
        "dst_ip": rec.get("id.resp_h"),
        "dst_port": _i(rec.get("id.resp_p")),
        "method": rec.get("method"),
        "path": uri,
        "query": _query_of(uri),
        "host": rec.get("host"),
        "status": rec.get("status_code"),
        "user": rec.get("user"),
        "detail": rec.get("user_agent"),
    }


def _parse_zeek(text: str, filename: str) -> dict:
    lines = text.splitlines()
    sep, fields, start = _zeek_header(lines)
    if not fields:
        return {"events": [], "skipped": len(lines), "error": "header #fields Zeek tidak ditemukan"}
    kind = _zeek_kind(fields, filename)
    mapper = {"dns": _zeek_dns, "http": _zeek_http}.get(kind, _zeek_conn)
    events, skipped = [], 0
    for line in lines[start:start + MAX_LINES]:
        if not line or line.startswith("#"):
            continue
        parts = line.split(sep)
        if len(parts) < 2:
            skipped += 1
            continue
        rec = dict(zip(fields, parts))
        ev = mapper(rec)
        if ev is None:
            skipped += 1
        else:
            events.append(ev)
    return {"events": events, "skipped": skipped, "zeek_kind": kind, "fields": fields}


_SEV = {1: "high", 2: "medium", 3: "low"}


def _suricata_event(obj: dict) -> dict | None:
    etype = str(obj.get("event_type") or "").lower()
    ts = _f(obj.get("timestamp"), time.time())
    if isinstance(obj.get("timestamp"), str):
        try:
            from datetime import datetime
            ts = datetime.fromisoformat(obj["timestamp"].replace("Z", "+00:00")).timestamp()
        except ValueError:
            pass
    if etype == "dns":
        dns = obj.get("dns") or {}
        qname = dns.get("rrname") or dns.get("query") or ""
        if isinstance(qname, list):
            qname = qname[0].get("rrname") if qname and isinstance(qname[0], dict) else ""
        if not qname:
            return None
        return {"type": "dns", "ts": ts, "src_ip": obj.get("src_ip"),
                "dst_ip": obj.get("dest_ip"), "qname": qname,
                "qtype": dns.get("rrtype") or dns.get("qtype"),
                "action": "allowed" if dns.get("type") != "blocked" else "blocked"}
    if etype == "flow":
        flow = obj.get("flow") or {}
        return {"type": "network", "ts": ts, "src_ip": obj.get("src_ip"),
                "dst_ip": obj.get("dest_ip"), "dst_port": _i(obj.get("dest_port")),
                "proto": obj.get("proto"), "bytes_out": _i(flow.get("bytes_toserver")),
                "bytes_in": _i(flow.get("bytes_toclient")),
                "action": flow.get("state") or "flow", "service": obj.get("app_proto")}
    if etype in ("alert", "smb"):
        alert = obj.get("alert") or {}
        smb = obj.get("smb") or {}
        return {"type": "network", "ts": ts, "src_ip": obj.get("src_ip"),
                "dst_ip": obj.get("dest_ip"), "dst_port": _i(obj.get("dest_port")),
                "proto": obj.get("proto"), "share": smb.get("share"),
                "action": "alert", "severity": _SEV.get(_i(alert.get("severity")), "medium"),
                "detail": alert.get("signature") or smb.get("filename"),
                "indicator": alert.get("signature_id")}
    if etype == "http":
        http = obj.get("http") or {}
        url = http.get("url")
        return {"type": "http", "ts": ts, "src_ip": obj.get("src_ip"),
                "dst_ip": obj.get("dest_ip"), "dst_port": _i(obj.get("dest_port")),
                "method": http.get("http_method"), "path": url,
                "query": _query_of(url),
                "host": http.get("hostname"), "status": http.get("status"),
                "detail": http.get("http_user_agent")}
    if etype == "fileinfo":
        fi = obj.get("fileinfo") or {}
        return {"type": "file", "ts": ts, "src_ip": obj.get("src_ip"),
                "dst_ip": obj.get("dest_ip"), "sha256": fi.get("sha256"),
                "path": fi.get("filename"), "action": "fileinfo"}
    return None


def _parse_suricata(text: str) -> dict:
    events, skipped = [], 0
    lines = text.splitlines()
    for line in lines[:MAX_LINES]:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            skipped += 1
            continue
        ev = _suricata_event(obj) if isinstance(obj, dict) else None
        if ev is None:
            skipped += 1
        else:
            events.append(ev)
    return {"events": events, "skipped": skipped}


def _parse_json(text: str) -> dict:
    events, skipped = [], 0
    data = None
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = None
    if isinstance(data, dict) and isinstance(data.get("events"), list):
        data = data["events"]
    if isinstance(data, list):
        for obj in data[:MAX_LINES]:
            if isinstance(obj, dict):
                events.append(obj)
            else:
                skipped += 1
        return {"events": events, "skipped": skipped}
    for line in text.splitlines()[:MAX_LINES]:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            skipped += 1
            continue
        if isinstance(obj, dict):
            events.append(obj)
        else:
            skipped += 1
    return {"events": events, "skipped": skipped}


def detect_format(text: str, filename: str = "") -> str:
    name = (filename or "").lower()
    head = text[:8192]
    stripped = head.lstrip()
    if stripped.startswith("{"):
        if '"event_type"' in head:
            return "suricata"
        return "json"
    if stripped.startswith("["):
        return "json"
    if "#fields" in head:
        return "zeek"
    if name.endswith(".log"):
        return "zeek"
    if name.endswith((".json", ".jsonl", ".ndjson")):
        return "suricata" if '"event_type"' in head else "json"
    return "json" if stripped.startswith(("{", "[")) else "unknown"


def parse(text: str, fmt: str = "", filename: str = "") -> dict:
    text = str(text or "")
    truncated = len(text.encode("utf-8", "ignore")) > MAX_BYTES
    if truncated:
        text = text.encode("utf-8", "ignore")[:MAX_BYTES].decode("utf-8", "ignore")
    fmt = (fmt or "").strip().lower() or detect_format(text, filename)
    if fmt in ("auto", "detect"):
        fmt = detect_format(text, filename)
    if fmt == "zeek":
        out = _parse_zeek(text, filename)
    elif fmt == "suricata":
        out = _parse_suricata(text)
    elif fmt == "json":
        out = _parse_json(text)
    else:
        out = {"events": [], "skipped": 0, "error": "format tidak dikenali"}
    out["format"] = fmt
    out["truncated"] = truncated
    out["total"] = len(out.get("events", [])) + int(out.get("skipped", 0))
    return out
