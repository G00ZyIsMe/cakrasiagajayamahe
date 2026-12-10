from __future__ import annotations

import glob
import json
import os
import re
import threading
import time

from . import detect, events

DEFAULT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "rules", "sigma"))
_SEV = {"critical": "critical", "high": "high", "medium": "medium",
        "low": "low", "informational": "info", "info": "info"}
_TACTIC_TAGS = {
    "attack.reconnaissance": ("TA0043", "Reconnaissance"),
    "attack.resource_development": ("TA0042", "Resource Development"),
    "attack.initial_access": ("TA0001", "Initial Access"),
    "attack.execution": ("TA0002", "Execution"),
    "attack.persistence": ("TA0003", "Persistence"),
    "attack.privilege_escalation": ("TA0004", "Privilege Escalation"),
    "attack.defense_evasion": ("TA0005", "Defense Evasion"),
    "attack.credential_access": ("TA0006", "Credential Access"),
    "attack.discovery": ("TA0007", "Discovery"),
    "attack.lateral_movement": ("TA0008", "Lateral Movement"),
    "attack.collection": ("TA0009", "Collection"),
    "attack.command_and_control": ("TA0011", "Command and Control"),
    "attack.exfiltration": ("TA0010", "Exfiltration"),
    "attack.impact": ("TA0040", "Impact"),
}
_FIELD_MAP = {
    "image": "process", "originalfilename": "process", "commandline": "detail",
    "parentimage": "parent_process", "parentcommandline": "parent_detail",
    "user": "user", "username": "user", "destinationport": "dst_port",
    "destinationip": "dst_ip", "sourceip": "src_ip", "sourceport": "src_port",
    "targetfilename": "path", "filename": "path", "queryname": "qname",
    "querytype": "qtype", "protocol": "proto", "service": "service",
    "url": "path", "c-uri": "path", "cs-method": "method",
    "sc-status": "status", "eventid": "indicator", "hashes": "sha256",
    "sha256": "sha256", "md5": "md5", "host": "host",
}
_CATEGORY_TYPES = {
    "dns": ("dns",),
    "network_connection": ("network",),
    "webserver": ("http",),
    "authentication": ("auth",),
    "file_event": ("fim", "file"),
    "process_creation": ("behavior", "process"),
    "ps_script": ("behavior",),
    "driver_load": ("behavior",),
}
_TOKEN = re.compile(r"\(|\)|\bnot\b|\band\b|\bor\b|\ball of [\w*]+|\b\d+ of [\w*]+|[A-Za-z_][\w*]*")


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS sigma_rules(
              name TEXT PRIMARY KEY, path TEXT, title TEXT, level TEXT,
              enabled INTEGER DEFAULT 1, updated REAL, detail TEXT);
            """
        )
    reload_rules()


def _rules_dir() -> str:
    return os.environ.get("GARUDA_SIGMA_DIR") or DEFAULT_DIR


def _files() -> list[str]:
    root = _rules_dir()
    out = []
    for pat in ("*.yml", "*.yaml"):
        out.extend(glob.glob(os.path.join(root, pat)))
    return sorted(out)


def reload_rules() -> dict:
    import yaml
    found = {}
    for path in _files():
        try:
            with open(path, "r", encoding="utf-8") as fh:
                doc = yaml.safe_load(fh) or {}
        except Exception as exc:
            found[os.path.basename(path)] = {"path": path, "title": "invalid",
                                              "level": "info", "detail": str(exc)[:200],
                                              "enabled": 0}
            continue
        name = os.path.basename(path)
        found[name] = {
            "path": path,
            "title": str(doc.get("title") or name)[:160],
            "level": str(doc.get("level") or "medium").lower(),
            "detail": json.dumps(doc, ensure_ascii=False)[:4000],
            "enabled": 1,
        }
    _invalidate_cache()
    with events.db(write=True) as c:
        existing = {r["name"]: r["enabled"] for r in c.execute(
            "SELECT name, enabled FROM sigma_rules").fetchall()}
        for name, meta in found.items():
            enabled = existing.get(name, meta["enabled"])
            c.execute(
                "INSERT INTO sigma_rules(name,path,title,level,enabled,updated,detail) "
                "VALUES(?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
                "path=excluded.path, title=excluded.title, level=excluded.level, "
                "updated=excluded.updated, detail=excluded.detail",
                (name, meta["path"], meta["title"], meta["level"], enabled,
                 time.time(), meta["detail"]))
        for name in existing:
            if name not in found:
                c.execute("DELETE FROM sigma_rules WHERE name=?", (name,))
    return state()


def state() -> dict:
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT name,path,title,level,enabled,updated FROM sigma_rules ORDER BY name").fetchall()]
    return {"dir": _rules_dir(), "count": len(rows), "enabled": sum(1 for r in rows if r["enabled"]),
            "rules": rows}


def set_enabled(name: str, enabled: bool, actor: str = "operator") -> dict:
    with events.db() as c:
        cur = c.execute("UPDATE sigma_rules SET enabled=?, updated=? WHERE name=?",
                        (1 if enabled else 0, time.time(), name))
        if cur.rowcount == 0:
            raise ValueError("rule sigma tidak ditemukan: " + name)
    _invalidate_cache()
    events.audit(actor, "SIGMA_TOGGLE", "%s=%s" % (name, "on" if enabled else "off"))
    return {"ok": True, "name": name, "enabled": bool(enabled)}


_CACHE_LOCK = threading.Lock()
_CACHE: dict = {"sig": None, "rules": []}


def _invalidate_cache() -> None:
    with _CACHE_LOCK:
        _CACHE["sig"] = None


def _enabled_rows() -> list:
    with events.db() as c:
        return c.execute("SELECT name,path FROM sigma_rules WHERE enabled=1").fetchall()


def _rule_path(row) -> str:
    path = os.path.join(_rules_dir(), os.path.basename(row["name"]))
    return path if os.path.isfile(path) else row["path"]


def _load_enabled() -> list[dict]:
    """Parsed enabled rules (L4). Re-parsed only when the enabled set changes
    (toggle/reload invalidate) or a rule file's mtime/size changes, so one ingest
    costs one cheap query + one stat per rule instead of reading and parsing
    every YAML file."""
    import yaml
    rows = _enabled_rows()
    paths = [(r["name"], _rule_path(r)) for r in rows]
    sig = [(n, p, _stat_key(p)) for n, p in paths]
    with _CACHE_LOCK:
        if _CACHE["sig"] == sig:
            return _CACHE["rules"]
    out = []
    for name, path in paths:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                doc = yaml.safe_load(fh) or {}
        except Exception:
            continue
        if isinstance(doc, dict) and isinstance(doc.get("detection"), dict):
            doc["_name"] = name
            out.append(doc)
    with _CACHE_LOCK:
        _CACHE["sig"], _CACHE["rules"] = sig, out
    return out


def _stat_key(path: str):
    try:
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _get(ev: dict, field: str):
    key = field.lower()
    mapped = _FIELD_MAP.get(key, field)
    if mapped in ev:
        return ev.get(mapped)
    for k, v in ev.items():
        if str(k).lower() == key:
            return v
    return None


def _cmp(actual, expected, mods: list[str]) -> bool:
    if actual is None:
        return False
    a = str(actual)
    values = expected if isinstance(expected, list) else [expected]
    hits = []
    for value in values:
        e = str(value)
        if "re" in mods:
            try:
                hits.append(re.search(e, a, re.I) is not None)
            except re.error:
                hits.append(False)
        elif "startswith" in mods:
            hits.append(a.lower().startswith(e.lower()))
        elif "endswith" in mods:
            hits.append(a.lower().endswith(e.lower()))
        elif "contains" in mods:
            hits.append(e.lower() in a.lower())
        else:
            hits.append(a.lower() == e.lower())
    return all(hits) if "all" in mods else any(hits)


def _match_selection(sel, ev: dict) -> bool:
    if isinstance(sel, list):
        return any(_match_selection(item, ev) for item in sel)
    if not isinstance(sel, dict):
        return False
    for key, expected in sel.items():
        parts = key.split("|")
        field, mods = parts[0], [m.lower() for m in parts[1:]]
        if not _cmp(_get(ev, field), expected, mods):
            return False
    return True


def _match_condition(condition: str, selections: dict[str, bool]) -> bool:
    tokens = _TOKEN.findall(str(condition or ""))
    if not tokens:
        return False
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else ""

    def take():
        nonlocal pos
        tok = peek()
        pos += 1
        return tok

    def parse_or():
        left = parse_and()
        while peek().lower() == "or":
            take()
            left = parse_and() or left
        return left

    def parse_and():
        left = parse_not()
        while peek().lower() == "and":
            take()
            left = parse_not() and left
        return left

    def parse_not():
        if peek().lower() == "not":
            take()
            return not parse_not()
        return parse_atom()

    def parse_atom():
        tok = take()
        if tok == "(":
            val = parse_or()
            if peek() == ")":
                take()
            return val
        low = tok.lower()
        if low in ("all", "1") or low.isdigit():
            if peek().lower() == "of":
                take()
                pattern = take()
                if pattern.lower() == "them":
                    names = list(selections.keys())
                else:
                    import fnmatch
                    names = [n for n in selections if fnmatch.fnmatch(n, pattern)]
                vals = [selections[n] for n in names]
                if low == "all":
                    return bool(vals) and all(vals)
                need = 1 if low == "1" else int(low)
                return sum(1 for v in vals if v) >= need
        return bool(selections.get(tok, False))

    try:
        return bool(parse_or())
    except (IndexError, ValueError):
        return False


def _mitre(tags: list[str]) -> list[dict]:
    out = []
    for tag in tags or []:
        low = str(tag).strip().lower()
        if low in _TACTIC_TAGS:
            tid, name = _TACTIC_TAGS[low]
            if not any(x["tactic_id"] == tid for x in out):
                out.append({"tactic_id": tid, "tactic": name,
                            "technique_id": "", "technique": ""})
        elif re.match(r"^attack\.t\d{4}(\.\d{3})?$", low):
            tech = low.split(".", 1)[1].upper()
            if not any(x["technique_id"] == tech for x in out):
                out.append({"tactic_id": "", "tactic": "",
                            "technique_id": tech, "technique": ""})
    for item in out:
        if item["technique_id"] and not item["tactic_id"]:
            tactic = _TACTIC_TAGS.get("attack.command_and_control")
            item["tactic_id"], item["tactic"] = tactic
    return out


def evaluate(window: list[dict], allow, now: float | None = None) -> list[dict]:
    now = time.time() if now is None else float(now)
    rules = _load_enabled()
    if not rules:
        return []
    out = []
    seen = set()
    for doc in rules:
        rid = "SIGMA-" + re.sub(r"[^a-z0-9]+", "-", str(doc.get("_name") or doc.get("title") or "rule")
                                .lower()).strip("-")
        if rid in (allow.disabled_rules if allow else set()):
            continue
        detection = doc.get("detection") or {}
        condition = detection.get("condition")
        if isinstance(condition, list):
            condition = " and ".join("(%s)" % c for c in condition)
        if not condition:
            continue
        selections = {k: v for k, v in detection.items() if k not in ("condition", "timeframe")}
        logsource = doc.get("logsource") or {}
        category = str(logsource.get("category") or "").lower()
        types = _CATEGORY_TYPES.get(category)
        sev = _SEV.get(str(doc.get("level") or "medium").lower(), "medium")
        mitre = _mitre(doc.get("tags") or [])
        for ev in window:
            if types and str(ev.get("type") or "") not in types:
                continue
            flags = {name: _match_selection(sel, ev) for name, sel in selections.items()}
            if not _match_condition(condition, flags):
                continue
            entity = str(ev.get("src_ip") or ev.get("host") or ev.get("user")
                         or ev.get("process") or ev.get("qname") or "sigma")
            key = (rid, entity)
            if key in seen:
                continue
            seen.add(key)
            evidence = {"sigma_rule": doc.get("_name"), "condition": str(condition)[:200],
                        "matched": [k for k, v in flags.items() if v][:8],
                        "event_type": ev.get("type"), "src_ip": ev.get("src_ip"),
                        "host": ev.get("host"), "qname": ev.get("qname"),
                        "path": ev.get("path"), "process": ev.get("process")}
            out.append({
                "ts": float(ev.get("ts") or now),
                "rule_id": rid,
                "category": "sigma",
                "severity": sev,
                "confidence": 0.9,
                "entity": entity,
                "title": str(doc.get("title") or rid)[:160],
                "description": str(doc.get("description") or "Sigma rule match")[:400],
                "evidence": evidence,
                "mitre": mitre,
            })
    return out
