"""Parser OT minimal: Modbus TCP dan DNP3 dari pcap, plus ingest JSON.

Tanpa dependensi eksternal — cukup untuk visibilitas perangkat di dashboard.
Parser tidak menebak otorisasi; event tulis hanya menjadi alert bila sumber
eksplisit mengirim authorized=false.
"""
from __future__ import annotations

import base64
import binascii
import struct
import time

from . import events, siem

_MODBUS_WRITE = {5, 6, 15, 16}
_DNP3_WRITE = {2, 3, 4, 5, 6}


def _norm(ev: dict, now: float) -> dict | None:
    if not isinstance(ev, dict):
        return None
    proto = str(ev.get("ot_protocol") or ev.get("protocol") or "modbus").lower()
    if proto not in ("modbus", "dnp3"):
        proto = "modbus"
    out = {
        "type": "ot", "ts": float(ev.get("ts") or now), "ot_protocol": proto,
        "src_ip": ev.get("src_ip") or "", "dst_ip": ev.get("dst_ip") or "",
        "src_port": ev.get("src_port"), "dst_port": ev.get("dst_port"),
        "unit_id": ev.get("unit_id"), "function_code": ev.get("function_code"),
        "register": ev.get("register"), "authorized": ev.get("authorized"),
        "host": ev.get("host") or ev.get("dst_ip") or "",
    }
    return out


def parse_json(items: list[dict], now: float | None = None) -> list[dict]:
    now = time.time() if now is None else float(now)
    return [r for r in (_norm(x, now) for x in (items or [])) if r]


def _tcp_payload(pkt: bytes) -> tuple[str, str, int, int, bytes] | None:
    if len(pkt) < 14:
        return None
    ether = struct.unpack("!6s6sH", pkt[:14])
    et = ether[2]
    off = 14
    if et == 0x8100 and len(pkt) >= 18:
        et = struct.unpack("!H", pkt[16:18])[0]
        off = 18
    if et != 0x0800 or len(pkt) < off + 20:
        return None
    ip = pkt[off:]
    ihl = (ip[0] & 0x0F) * 4
    if len(ip) < ihl + 20 or ip[9] != 6:
        return None
    src = ".".join(str(b) for b in ip[12:16])
    dst = ".".join(str(b) for b in ip[16:20])
    tcp = ip[ihl:]
    sport, dport = struct.unpack("!HH", tcp[:4])
    doff = (tcp[12] >> 4) * 4
    if len(tcp) < doff:
        return None
    return src, dst, sport, dport, tcp[doff:]


def parse_pcap(raw: bytes, now: float | None = None) -> list[dict]:
    now = time.time() if now is None else float(now)
    if len(raw) < 24:
        raise ValueError("pcap terlalu pendek")
    magic = raw[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise ValueError("format pcap tidak dikenal")
    out = []
    off = 24
    while off + 16 <= len(raw):
        ts_sec, _ts_usec, incl, _orig = struct.unpack(endian + "IIII", raw[off:off + 16])
        off += 16
        pkt = raw[off:off + incl]
        off += incl
        parsed = _tcp_payload(pkt)
        if not parsed:
            continue
        src, dst, sport, dport, payload = parsed
        if dport == 502 and len(payload) >= 8:
            _tid, pid, _length, unit = struct.unpack("!HHHB", payload[:7])
            if pid != 0:
                continue
            fn = payload[7]
            reg = struct.unpack("!H", payload[8:10])[0] if len(payload) >= 10 else None
            out.append({"type": "ot", "ts": ts_sec or now, "ot_protocol": "modbus",
                        "src_ip": src, "dst_ip": dst, "src_port": sport,
                        "dst_port": dport, "unit_id": unit, "function_code": fn,
                        "register": reg, "authorized": None})
        elif dport == 20000 and len(payload) >= 12 and payload[:2] == b"\x05\x64":
            dest = struct.unpack("<H", payload[4:6])[0]
            fn = payload[12] if len(payload) > 12 else None
            out.append({"type": "ot", "ts": ts_sec or now, "ot_protocol": "dnp3",
                        "src_ip": src, "dst_ip": dst, "src_port": sport,
                        "dst_port": dport, "unit_id": dest, "function_code": fn,
                        "register": None, "authorized": None})
    return out


def ingest(items: list[dict], source: str = "ot", actor: str = "ot-ingest") -> dict:
    return siem.ingest(source, items, actor=actor)


def ingest_pcap(data_b64: str, source: str = "ot-pcap", actor: str = "ot-ingest") -> dict:
    try:
        raw = base64.b64decode(str(data_b64 or ""), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("data_b64 bukan base64 valid")
    events_list = parse_pcap(raw)
    if not events_list:
        return {"ok": True, "accepted": 0, "detections": [], "note": "tidak ada frame Modbus/DNP3"}
    out = ingest(events_list, source=source, actor=actor)
    out["ok"] = True
    out["parsed"] = len(events_list)
    return out


def devices(limit: int = 200) -> list[dict]:
    with events.db() as c:
        rows = c.execute(
            "SELECT dst_ip, ot_protocol, unit_id, COUNT(*) n, MAX(ts) last_seen, "
            "GROUP_CONCAT(DISTINCT function_code) fns, GROUP_CONCAT(DISTINCT src_ip) srcs "
            "FROM siem_events WHERE type='ot' GROUP BY dst_ip, ot_protocol, unit_id "
            "ORDER BY last_seen DESC LIMIT ?", (siem.clamp_limit(limit, 200, 1000),)).fetchall()
    return [dict(r) for r in rows]


def state() -> dict:
    rows = devices()
    return {"devices": rows, "count": len(rows),
            "modbus": sum(1 for r in rows if r["ot_protocol"] == "modbus"),
            "dnp3": sum(1 for r in rows if r["ot_protocol"] == "dnp3")}
