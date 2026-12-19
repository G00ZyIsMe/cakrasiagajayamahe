"""Data flow of a DLP event (CAKRA-32): where the data came from, who moved it and
where it went.

`describe()` is called while an event is normalised. Everything an agent or gateway
sends is optional; what is neither sent nor certain stays unknown. The only value the
server works out from other events is the "likely origin" (`link_origin`): the same
file hash seen earlier on the same computer. It is stored with `origin_derived` so that
it can never be mistaken for a reported origin.
"""
from __future__ import annotations

import json
import re
import time

from . import events, siem, tenancy

DIRECTIONS = ("in", "out", "internal", "unknown")
ORIGIN_TYPES = ("local", "network", "removable", "cloud", "web", "email", "clipboard", "app")
DEST_TYPES = ("removable", "network", "cloud", "print", "clipboard", "local", "email", "web",
              "chatapp")

# Values shipped as an example. While they are active, mail of the real organisation
# cannot be told apart from outside mail.
EXAMPLE_DOMAINS = ("corp.local", "internal.id")

_DIRECTION_ALIASES = {
    "in": "in", "inbound": "in", "incoming": "in", "ingress": "in",
    "out": "out", "outbound": "out", "outgoing": "out", "egress": "out",
    "internal": "internal", "intraorg": "internal",
}
_ENDPOINT_DIRECTION = {
    "removable": "out", "cloud": "out", "network": "out", "print": "out",
    "clipboard": "internal", "local": "internal", "chatapp": "out",
}
_UPLOAD = {"upload", "uploaded", "uploading", "post", "send", "attach", "share"}
_DOWNLOAD = {"download", "downloaded", "downloading"}

# Optional text fields an agent may send, with their maximum length.
TEXT_FIELDS = {
    "origin_path": 1024, "origin_app": 128, "origin_url": 1024,
    "dest_device_serial": 128, "dest_device_name": 128, "dest_share": 256,
    "dest_provider": 64, "dest_account": 256, "referrer_url": 1024,
}
# Private mailboxes and consumer file sharing: data sent there leaves every control.
PUBLIC_DESTINATIONS = (
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.id", "ymail.com", "outlook.com",
    "hotmail.com", "live.com", "icloud.com", "proton.me", "protonmail.com",
    "dropbox.com", "mega.nz", "wetransfer.com", "mediafire.com", "pastebin.com",
    "drive.google.com", "transfer.sh", "gofile.io",
    # consumer web apps on a host of their own (browser extension events carry the page URL)
    "mail.google.com", "onedrive.live.com", "outlook.live.com", "web.whatsapp.com",
    "web.telegram.org",
)

_TYPES_SQL = "type IN ('dlp_email','dlp_web','dlp_endpoint')"
# Control characters, and the ones that reorder text on screen ("fdp.exe" tricks).
_UNSAFE = re.compile("[\x00-\x1f\x7f‎‏‪-‮⁦-⁩]+")
BACKFILL_ROWS = 20000


# ── fields of one event ───────────────────────────────────────────────────
def text(raw, limit: int) -> str:
    """Untrusted text: only plain values, no control characters, limited length."""
    if isinstance(raw, bool) or not isinstance(raw, (str, int, float)):
        return ""
    return _UNSAFE.sub(" ", str(raw)[:limit * 2]).strip()[:limit]


def file_hash(raw) -> str:
    val = text(raw, 80).lower()
    return val if re.fullmatch(r"[0-9a-f]{64}", val) else ""


def _split_path(path: str) -> tuple[str, str]:
    """(folder, file name) of a Windows, UNC or POSIX path."""
    cut = max(path.rfind("\\"), path.rfind("/"))
    if cut < 0:
        return "", path
    folder = path[:cut]
    return (folder + path[cut] if re.fullmatch(r"([A-Za-z]:)?", folder) else folder,
            path[cut + 1:])


def _url_host(url: str) -> str:
    m = re.match(r"[a-z][a-z0-9+.-]*://(?:[^/@?#]*@)?([^/:?#\s]+)", url, re.I)
    return m.group(1).lower() if m else ""


def mail_domains(*raw) -> set[str]:
    found: set[str] = set()
    for val in raw:
        if val:
            found.update(d.strip(".").lower() for d in re.findall(r"@([\w.-]+)", str(val)))
    found.discard("")
    return found


def _direction(channel: str, ev: dict, base: dict, internal: set[str]) -> tuple[str, str]:
    """(direction, who said so)."""
    sent = _DIRECTION_ALIASES.get(text(ev.get("direction"), 24).lower())
    if sent:
        return sent, "agent"
    if channel == "endpoint":
        return _ENDPOINT_DIRECTION.get(base["dest_type"], "unknown"), "server"
    if channel == "email":
        sender = mail_domains(base["sender"])
        # every address counts, also those cut from the stored recipient list
        to = mail_domains(base["recipients"], ev.get("cc"), ev.get("bcc"))
        if sender & internal and to:
            return ("internal" if to <= internal else "out"), "server"
        if sender and to & internal:
            return "in", "server"
        return "unknown", "server"
    if base["url_domain"] and base["url_domain"] in internal:
        return "internal", "server"
    words = set(re.findall(r"[a-z]+", " ".join(
        text(ev.get(k), 64).lower() for k in ("activity", "operation"))))
    if words & _UPLOAD or text(ev.get("method"), 10).upper() in ("POST", "PUT", "PATCH"):
        return "out", "server"
    if words & _DOWNLOAD:
        return "in", "server"
    return "unknown", "server"


def describe(channel: str, ev: dict, base: dict, conf: dict) -> tuple[dict, dict]:
    """(details for `signals`, columns of siem_events).

    `ev` is the event as sent, `base` what dlp._normalize already read from it:
    sender, recipients (uncut), recipient, url, url_domain, host, src_ip, path,
    destination and dest_type ("" when the sender named no valid one)."""
    det = {k: text(ev.get(k), n) for k, n in TEXT_FIELDS.items()}
    direction, source = _direction(channel, ev, base, set(conf["internal_domains"]))
    det["direction"], det["direction_source"] = direction, source
    sha = file_hash(ev.get("sha256") or ev.get("file_sha256"))

    o_type = text(ev.get("origin_type"), 24).lower()
    o_type = o_type if o_type in ORIGIN_TYPES else ""
    path = det["origin_path"]
    place = (_split_path(path)[0] or path) if path else (
        _url_host(det["origin_url"]) or det["origin_url"] or det["origin_app"])
    if not o_type:
        o_type = "network" if path.startswith("\\\\") else (
            "web" if det["origin_url"] and not path else "")
    if not o_type and not place and direction == "in":
        # incoming: the other side is named by the event itself
        if channel == "email":
            o_type, place = "email", base["sender"]
        elif channel == "web":
            o_type, place = "web", base["url_domain"]
    det["origin_type"] = o_type

    named = " ".join(x for x in (
        det["dest_device_name"],
        "(SN %s)" % det["dest_device_serial"] if det["dest_device_serial"] else "") if x)
    account = " ".join(x for x in (
        det["dest_provider"],
        "(%s)" % det["dest_account"] if det["dest_account"] else "") if x)
    if channel == "endpoint":
        d_type = base["dest_type"]
        dest = {"removable": named, "network": det["dest_share"],
                "cloud": account}.get(d_type) or base["destination"]
    elif channel == "email":
        d_type, dest = "email", base["recipient"]
    elif direction == "in":
        d_type, dest = "local", base["host"] or base["src_ip"]
    else:
        d_type, dest = "web", account or base["url_domain"] or base["url"]

    name = _split_path(base["path"] or path)[1]
    if d_type == "clipboard":
        name = ""
    columns = {
        "direction": direction, "origin_type": o_type or None, "origin": place or None,
        "origin_derived": 0, "dest_type": d_type or None, "dest_name": dest or None,
        "file_name": text(name, 255) or None, "sha256": sha or None,
    }
    if sha:
        det["sha256"] = sha
    return det, columns


def risk_delta(channel: str, det: dict, columns: dict, domains: set[str]) -> int:
    """Small correction of the risk score by direction, origin and destination. What
    the endpoint destination itself is worth stays in dlp.ENDPOINT_DEST_RISK."""
    direction = det["direction"]
    if channel == "endpoint":
        # taken from a shared folder and carried out of the building
        return 5 if (direction == "out" and columns["origin_type"] == "network"
                     and columns["dest_type"] in ("removable", "cloud")) else 0
    if direction == "internal":
        return -10
    if direction == "out" and any(
            d == p or d.endswith("." + p) for d in domains for p in PUBLIC_DESTINATIONS):
        return 5
    return 0


# ── likely origin ─────────────────────────────────────────────────────────
def _source_of(row: dict, sig: dict) -> tuple[int, str, str, str]:
    """(rank, type, folder, full path) of the place an earlier event names."""
    if row.get("origin") and not row.get("origin_derived"):
        return 0, row.get("origin_type") or "", row["origin"], sig.get("origin_path") or ""
    path = str(sig.get("path") or "")
    kind = row.get("dest_type") or ""
    return (1 if kind == "local" else 2), kind, _split_path(path)[0], path


def index_batch(rows: list[dict], now: float) -> dict:
    """Events of one request by (host, hash): they are not in the table yet."""
    out: dict[tuple, list] = {}
    for row in rows:
        if row.get("sha256") and row.get("host") and row["type"] == "dlp_endpoint":
            out.setdefault((row["host"].lower(), row["sha256"]), []).append(
                (siem.clamp_ts(row["ts"], now)[0], row))
    return out


def link_origin(c, row: dict, tenant: str, batch: dict, now: float) -> None:
    """Fill the likely origin of an endpoint event that names none: the earliest place
    where the same file was seen on the same computer. A reported origin goes first,
    then a file found on the disk, then an earlier copy."""
    if (row["type"] != "dlp_endpoint" or not row.get("sha256") or not row.get("host")
            or row.get("origin") or row.get("origin_type")):
        return
    ts = siem.clamp_ts(row["ts"], now)[0]
    host = row["host"].lower()
    seen = []
    for r in c.execute(
            "SELECT ts, origin_type, origin, origin_derived, dest_type, signals_json "
            "FROM siem_events WHERE tenant_id=? AND sha256=? AND %s "
            "AND type='dlp_endpoint' AND lower(host)=? AND ts<? ORDER BY ts LIMIT 50" % _TYPES_SQL,
            (tenant, row["sha256"], host, ts)).fetchall():
        seen.append((float(r["ts"]), dict(r), _signals(r["signals_json"])))
    seen += [(t, r, r["signals"]) for t, r in batch.get((host, row["sha256"]), ()) if t < ts]
    here = str(row["signals"].get("path") or "").lower()
    best = None
    for t, old, sig in seen:
        rank, kind, folder, path = _source_of(old, sig)
        if not folder or (path and path.lower() == here):
            continue
        if best is None or (rank, t) < best[0]:
            best = ((rank, t), kind, folder, path)
    if best:
        (_, t), kind, folder, path = best
        row.update(origin_type=kind or None, origin=folder[:1024], origin_derived=1)
        row["signals"].update(origin_derived=True, likely_origin_type=kind,
                              likely_origin_path=path or folder, likely_origin_ts=t)


def _signals(raw) -> dict:
    try:
        out = json.loads(raw or "{}")
    except ValueError:
        return {}
    return out if isinstance(out, dict) else {}


def backfill(conf: dict) -> int:
    """Fill the flow columns of the newest events stored before CAKRA-32."""
    with events.db(write=True) as c:
        rows = c.execute(
            "SELECT id, type, host, src_ip, signals_json FROM siem_events WHERE %s "
            "AND direction IS NULL ORDER BY id DESC LIMIT ?" % _TYPES_SQL,
            (BACKFILL_ROWS,)).fetchall()
        for r in rows:
            sig = _signals(r["signals_json"])
            base = {k: str(sig.get(k) or "") for k in (
                "sender", "recipient", "url", "url_domain", "path", "destination")}
            base.update(recipients=base["recipient"], host=r["host"] or "",
                        src_ip=r["src_ip"] or "",
                        dest_type=str(sig.get("destination_type") or ""))
            cols = describe(r["type"][4:], sig, base, conf)[1]
            c.execute("UPDATE siem_events SET %s WHERE id=?" % ",".join(
                "%s=?" % k for k in cols), [*cols.values(), r["id"]])
    return len(rows)


# ── reading ───────────────────────────────────────────────────────────────
def _where(tenant: str | None, days: int, direction: str, origin_type: str, origin: str,
           dest_type: str, dest: str, person: str, department: str = "",
           agent_incident: str = "") -> tuple[str, list]:
    sql = _TYPES_SQL + " AND ts>=?"
    args: list = [time.time() - max(1, min(90, int(days))) * 86400]
    for col, val in (("direction", direction), ("origin_type", origin_type),
                     ("dest_type", dest_type)):
        if val == "unknown":
            sql += " AND COALESCE(%s,'') IN ('','unknown')" % col
        elif val:
            sql += " AND %s=?" % col
            args.append(val)
    for cols, val in ((("origin",), origin), (("dest_name",), dest), (("user", "host"), person)):
        if val.strip():
            sql += " AND (%s)" % " OR ".join("instr(lower(COALESCE(%s,'')),?)>0" % x for x in cols)
            args += [val.strip().lower()[:256]] * len(cols)
    if department.strip():  # CAKRA-54: the department code from the web token
        sql += (" AND json_valid(signals_json) AND "
                "upper(COALESCE(json_extract(signals_json,'$.department_code'),''))=?")
        args.append(department.strip().upper()[:40])
    if agent_incident.strip():  # CAKRA-34: events the agent put under one incident id
        sql += (" AND json_valid(signals_json) AND "
                "json_extract(signals_json,'$.agent_incident_id')=?")
        args.append(agent_incident.strip()[:64])
    w, wargs = tenancy.tenant_where("tenant_id", tenant)
    return sql + w, [*args, *wargs]


_VIEW_SIGNALS = ("policy", "data_class", "sensitive", "path", "destination", "url", "subject",
                 "direction_source", *TEXT_FIELDS, "likely_origin_path", "likely_origin_ts",
                 "validators", "confidence", "playbook_name", "activity", "match_count",
                 "evidence", "reason_codes", "score", "strength", "checks", "audit",
                 "pipeline_version", "department", "department_code",
                 "encrypted_as", "encrypt_kid",   # CAKRA-81
                 # CAKRA-34: the agent's own verdict, shown as "menurut agen"
                 "agent_risk_score", "agent_risk_breakdown", "agent_recommended_action",
                 "agent_risk_reasons", "agent_incident", "agent_incident_id")


def _view(r) -> dict:
    """One event for the page. The columns are leading: older rows have no details."""
    d = {k: r[k] for k in ("id", "ts", "user", "host", "src_ip", "action", "severity",
                           "risk_score", "bytes_out", "origin", "file_name", "sha256")}
    d["dest"] = r["dest_name"]
    sig = _signals(r["signals_json"])
    d["channel"] = r["type"][4:]
    d["direction"] = r["direction"] if r["direction"] in DIRECTIONS else "unknown"
    d["origin_type"] = r["origin_type"] or "unknown"
    d["dest_type"] = r["dest_type"] or "unknown"
    d["origin_derived"] = bool(r["origin_derived"])
    d["details"] = {k: sig[k] for k in _VIEW_SIGNALS if sig.get(k) not in (None, "", [])}
    return d


def search(tenant: str | None = None, days: int = 7, direction: str = "", origin_type: str = "",
           origin: str = "", dest_type: str = "", dest: str = "", person: str = "",
           limit: int = 100, department: str = "", offset: int = 0,
           agent_incident: str = "") -> dict:
    """Events that match, newest first, and a summary of all matches.

    CAKRA-77: `offset` pages through the events; the summary always covers all matches.
    CAKRA-34: `agent_incident` keeps the events with that agent incident id."""
    where, args = _where(tenant, days, direction, origin_type, origin, dest_type, dest, person,
                         department, agent_incident)
    with events.db() as c:
        rows = c.execute("SELECT * FROM siem_events WHERE %s ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?"
                         % where, [*args, siem.clamp_limit(limit, 100, 500),
                                   max(0, int(offset or 0))]).fetchall()
        by_direction = dict.fromkeys(DIRECTIONS, 0)
        for r in c.execute("SELECT direction, COUNT(*) AS n FROM siem_events WHERE %s "
                           "GROUP BY direction" % where, args):
            by_direction[r["direction"] if r["direction"] in DIRECTIONS else "unknown"] += r["n"]

        def top(kind: str, name: str, extra: str = "0") -> list[dict]:
            return [dict(r) for r in c.execute(
                "SELECT %s AS type, %s AS name, COUNT(*) AS n, SUM(%s) AS derived, "
                "SUM(action IN ('block','quarantine','encrypt')) AS blocked FROM siem_events "
                "WHERE %s AND COALESCE(%s,'')<>'' GROUP BY 1, 2 ORDER BY n DESC, 2 LIMIT 8"
                % (kind, name, extra, where, name), args).fetchall()]

        return {
            "ok": True, "total": sum(by_direction.values()), "directions": by_direction,
            "offset": max(0, int(offset or 0)),
            "origins": top("COALESCE(origin_type,'unknown')", "origin",
                           "COALESCE(origin_derived,0)"),
            "destinations": top("COALESCE(dest_type,'unknown')", "dest_name"),
            "people": top("'person'", "COALESCE(NULLIF(user,''),host)"),
            "origin_unknown": int(c.execute(
                "SELECT COUNT(*) FROM siem_events WHERE %s AND COALESCE(origin,'')='' "
                "AND COALESCE(origin_type,'')=''" % where, args).fetchone()[0]),
            "events": _with_agent_incidents(c, _with_incidents([_view(r) for r in rows]),
                                            tenant),
        }


AGENT_GROUP_SCAN = 2000   # events read to group one page by agent incident id
AGENT_GROUP_DAYS = 90     # the longest window the flow page shows


def _with_agent_incidents(c, evs: list[dict], tenant: str | None) -> list[dict]:
    """CAKRA-34: events the agent put under the same incident id belong together.
    Each event gets `agent_group` (how many events of the tenant share its id) and,
    when it has no case of its own but a sibling has, that case as `incident_id` with
    `incident_shared`. Nothing is created: an operator still opens the case."""
    ids = sorted({str((e.get("details") or {}).get("agent_incident_id") or "")
                  for e in evs} - {""})
    if not ids:
        return evs
    w, wargs = tenancy.tenant_where("tenant_id", tenant)
    rows = c.execute(
        "SELECT id, json_extract(signals_json,'$.agent_incident_id') AS aid FROM siem_events "
        "WHERE %s AND ts>=? AND json_valid(signals_json) AND "
        "json_extract(signals_json,'$.agent_incident_id') IN (%s)%s ORDER BY id LIMIT ?"
        % (_TYPES_SQL, ",".join("?" * len(ids)), w),
        [time.time() - AGENT_GROUP_DAYS * 86400, *ids, *wargs, AGENT_GROUP_SCAN]).fetchall()
    members: dict[str, list[int]] = {}
    for r in rows:
        members.setdefault(r["aid"], []).append(int(r["id"]))
    cases = siem.incidents_for_refs(["dlp_event:%d" % i for m in members.values() for i in m])
    for e in evs:
        aid = (e.get("details") or {}).get("agent_incident_id")
        sib = members.get(aid) or []
        if not aid:
            continue
        e["agent_group"] = len(sib)
        if not e.get("incident_id"):
            case = min((cases[k] for k in ("dlp_event:%d" % i for i in sib) if k in cases),
                       default=None)
            if case:
                e["incident_id"] = case
                e["incident_shared"] = True
    return evs


REPORT_EVENTS = 200


def report(tenant: str | None = None, days: int = 7, person: str = "", host: str = "",
           limit: int = REPORT_EVENTS) -> dict:
    """CAKRA-80: everything the report page shows, in one answer. Every number is
    counted over all matching events; only the event table is the newest `limit`."""
    where, args = _where(tenant, days, "", "", "", "", "", person)
    if host.strip():
        where += " AND instr(lower(COALESCE(host,'')),?)>0"
        args = [*args, host.strip().lower()[:256]]
    with events.db() as c:
        by_direction = dict.fromkeys(DIRECTIONS, 0)
        for r in c.execute("SELECT direction, COUNT(*) AS n FROM siem_events WHERE %s "
                           "GROUP BY direction" % where, args):
            by_direction[r["direction"] if r["direction"] in DIRECTIONS else "unknown"] += r["n"]
        acts = c.execute(
            "SELECT SUM(action IN ('block','quarantine','encrypt')) AS blocked, "
            "SUM(action='report') AS reported FROM siem_events WHERE %s" % where,
            args).fetchone()
        channels: dict[str, int] = {}
        for r in c.execute("SELECT COALESCE(NULLIF(dest_type,''),'unknown') AS t, COUNT(*) AS n "
                           "FROM siem_events WHERE %s GROUP BY 1" % where, args):
            channels[r["t"]] = channels.get(r["t"], 0) + r["n"]

        def top(name: str) -> list[dict]:
            return [dict(r) for r in c.execute(
                "SELECT %s AS name, COUNT(*) AS n, "
                "SUM(action IN ('block','quarantine','encrypt')) AS blocked FROM siem_events "
                "WHERE %s AND COALESCE(%s,'')<>'' GROUP BY 1 ORDER BY n DESC, 1 LIMIT 8"
                % (name, where, name), args).fetchall()]

        rows = c.execute("SELECT * FROM siem_events WHERE %s ORDER BY ts DESC, id DESC LIMIT ?"
                         % where, [*args, max(1, min(500, int(limit)))]).fetchall()
        return {
            "ok": True, "days": max(1, min(90, int(days))), "person": person, "host": host,
            "total": sum(by_direction.values()), "directions": by_direction,
            "blocked": int(acts["blocked"] or 0), "reported": int(acts["reported"] or 0),
            "channels": sorted(({"type": k, "n": v} for k, v in channels.items()),
                               key=lambda x: (-x["n"], x["type"])),
            "people": top("COALESCE(NULLIF(user,''),host)"),
            "pcs": top("host"),
            "events": [_view(r) for r in rows],
        }


def _with_incidents(evs: list[dict]) -> list[dict]:
    """CAKRA-49: the incident already opened from an event ("Lihat insiden")."""
    found = siem.incidents_for_refs(["dlp_event:%d" % e["id"] for e in evs])
    for e in evs:
        e["incident_id"] = found.get("dlp_event:%d" % e["id"])
    return evs


def event_tenant(event_id: int) -> str | None:
    """Tenant of a DLP event, None when there is no such DLP event (CAKRA-49)."""
    with events.db() as c:
        r = c.execute("SELECT tenant_id FROM siem_events WHERE id=? AND %s" % _TYPES_SQL,
                      (int(event_id),)).fetchone()
    return None if r is None else (r["tenant_id"] or tenancy.DEFAULT_TENANT)


def timeline(event_id: int, tenant: str | None = None, limit: int = 200) -> dict | None:
    """Everything known about the file of one event, oldest first. `basis` tells how
    the events belong together: "sha256" is certain, "name" (same file name on the same
    computer, for agents that send no hash) is only likely."""
    w, wargs = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        row = c.execute("SELECT * FROM siem_events WHERE id=? AND %s%s" % (_TYPES_SQL, w),
                        [int(event_id), *wargs]).fetchone()
        if not row:
            return None
        basis, rows = "event", [row]
        own = [row["tenant_id"]]
        if row["sha256"]:
            basis, cond, args = "sha256", "sha256=?", [row["sha256"]]
        elif row["file_name"] and row["host"]:
            basis = "name"
            cond, args = "file_name=? COLLATE NOCASE AND lower(host)=lower(?)", [
                row["file_name"], row["host"]]
        if basis != "event":
            # newest first for the limit, shown oldest first
            rows = c.execute("SELECT * FROM siem_events WHERE tenant_id=? AND %s AND %s "
                             "ORDER BY ts DESC, id DESC LIMIT ?" % (cond, _TYPES_SQL),
                             [*own, *args, limit]).fetchall()[::-1]
    return {"ok": True, "basis": basis, "file_name": row["file_name"], "sha256": row["sha256"],
            "events": [_view(r) for r in rows]}
