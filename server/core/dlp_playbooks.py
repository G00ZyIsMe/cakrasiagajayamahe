"""Operator-defined data-protection playbooks (DLP feature B).

Rules are stored structurally in SQLite, versioned, tested server-side, and
pushed to the endpoint as a signed payload.  The engine is intentionally
fail-safe: an invalid rule is rejected at authoring time; a rule that fails at
runtime is skipped and logged, never allowed to crash the agent.

Supported rule types:
  keyword, regex, fingerprint, folder_scope, classification, custom

Fingerprints store SHA-256 + metadata only.  The uploaded sample is never
persisted.  Regex execution has a wall-clock timeout on both server tests and
the Windows agent (PowerShell Regex MatchTimeout).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from pathlib import Path

from . import events, obs, secure_audit

try:  # cryptography is available in the deployment image; tests skip signing if not
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    _HAVE_CRYPTO = True
except Exception:  # pragma: no cover - fallback keeps read-only tests alive
    _HAVE_CRYPTO = False

DATA_DIR = os.environ.get("DATA_DIR", "/app/data")
KEY_PATH = Path(DATA_DIR) / "playbook_signing_key.pem"
SCHEMA_VERSION = 1
RULE_TYPES = ("keyword", "regex", "fingerprint", "folder_scope",
              "classification", "custom")
MODES = ("warn", "block")
STATUSES = ("draft", "active", "archived")
MAX_RULES = 50
MAX_PATTERN = 512
MAX_TEST_TEXT = 2_000_000
DEFAULT_REGEX_TIMEOUT_MS = 250
_log = obs.get_logger("playbooks")
_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="pb-regex")
_key_lock = threading.Lock()
_private_key = None


class RuleError(ValueError):
    """Invalid or unsafe rule definition."""


class RuleTimeout(RuntimeError):
    """Regex exceeded its configured budget."""


def enabled() -> bool:
    return os.environ.get("ENABLE_PLAYBOOKS", "true").strip().lower() in (
        "1", "true", "yes", "on")


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS playbooks(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL NOT NULL,
              name TEXT NOT NULL,
              description TEXT DEFAULT '',
              label TEXT DEFAULT '',
              mode TEXT NOT NULL DEFAULT 'warn',
              status TEXT NOT NULL DEFAULT 'draft',
              current_version INTEGER NOT NULL DEFAULT 0,
              created_by TEXT,
              updated_by TEXT,
              created_at REAL,
              updated_at REAL,
              tenant_id TEXT NOT NULL DEFAULT 'default'
            );
            CREATE INDEX IF NOT EXISTS idx_pb_tenant ON playbooks(tenant_id, status);
            CREATE TABLE IF NOT EXISTS playbook_versions(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              playbook_id INTEGER NOT NULL,
              version INTEGER NOT NULL,
              status TEXT NOT NULL DEFAULT 'draft',
              created_by TEXT,
              created_at REAL,
              note TEXT DEFAULT '',
              schema_version INTEGER NOT NULL DEFAULT 1,
              rules_sha256 TEXT,
              signature TEXT,
              snapshot_json TEXT,
              UNIQUE(playbook_id, version)
            );
            CREATE TABLE IF NOT EXISTS playbook_rules(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              playbook_id INTEGER NOT NULL,
              version_id INTEGER NOT NULL,
              rule_type TEXT NOT NULL,
              name TEXT DEFAULT '',
              description TEXT DEFAULT '',
              config_json TEXT NOT NULL DEFAULT '{}',
              positive_json TEXT NOT NULL DEFAULT '[]',
              negative_json TEXT NOT NULL DEFAULT '[]',
              enabled INTEGER NOT NULL DEFAULT 1,
              created_at REAL
            );
            CREATE INDEX IF NOT EXISTS idx_pb_rules_version ON playbook_rules(version_id, id);
            """
        )
    secure_audit.init_db()


# ── helpers ────────────────────────────────────────────────────────────────
def _now() -> float:
    return time.time()


def _canon(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), default=str)


def _sha(value) -> str:
    return hashlib.sha256(_canon(value).encode("utf-8")).hexdigest()


def _loads(raw, default):
    try:
        return json.loads(raw) if raw else default
    except (TypeError, ValueError):
        return default


def _audit(actor: str, action: str, detail) -> None:
    secure_audit.append(actor, action, detail)


def _text(value, name: str, limit: int = 240, required: bool = False) -> str:
    s = str(value or "").strip()
    if required and not s:
        raise RuleError("%s wajib diisi" % name)
    return s[:limit]


def _regex_flags(names) -> int:
    out = 0
    for n in names or []:
        n = str(n).lower()
        if n in ("i", "ignorecase"):
            out |= re.IGNORECASE
        elif n in ("m", "multiline"):
            out |= re.MULTILINE
        elif n in ("s", "dotall"):
            out |= re.DOTALL
    return out


def _looks_redos(pattern: str) -> bool:
    # Conservative heuristics: nested quantifiers over a group and repeated
    # wildcards are the usual catastrophic-backtracking shapes.
    if re.search(r"\([^)]*[+*][^)]*\)[+*]", pattern):
        return True
    if re.search(r"(\*\s*){2,}", pattern) or re.search(r"(\+\s*){2,}", pattern):
        return True
    if len(set(pattern)) < 4 and len(pattern) > 80:
        return True
    return False


def _compile(pattern: str) -> re.Pattern:
    if not pattern or len(pattern) > MAX_PATTERN:
        raise RuleError("regex kosong atau lebih dari %d karakter" % MAX_PATTERN)
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise RuleError("regex tidak valid: %s" % exc) from exc


def _safe_search(pattern: str, text: str, flags: int = 0,
                 timeout_ms: int = DEFAULT_REGEX_TIMEOUT_MS):
    """Run re.search with a wall-clock budget.  The worker may finish late, but
    the API never hangs; pattern length and ReDoS heuristics are checked first."""
    if len(text) > MAX_TEST_TEXT:
        text = text[:MAX_TEST_TEXT]
    if timeout_ms < 10 or timeout_ms > 5000:
        timeout_ms = DEFAULT_REGEX_TIMEOUT_MS
    if _looks_redos(pattern):
        # Still allow it only with a very small budget; the caller skips on timeout.
        timeout_ms = min(timeout_ms, 100)

    def work():
        return re.search(pattern, text, flags)

    future = _executor.submit(work)
    try:
        return future.result(timeout=max(1, timeout_ms) / 1000.0)
    except FutureTimeout as exc:
        raise RuleTimeout("regex melewati batas %d ms" % timeout_ms) from exc


def _preview(text: str, start: int, end: int, width: int = 48) -> str:
    s = max(0, int(start) - 8)
    e = min(len(text), int(end) + 8)
    out = text[s:e].replace("\n", " ").replace("\r", " ")
    if len(out) > width:
        out = out[:width] + "…"
    return out


def _normalize_rule(raw: dict) -> dict:
    if not isinstance(raw, dict):
        raise RuleError("rule harus object")
    rtype = _text(raw.get("rule_type"), "rule_type", 32, True).lower()
    if rtype not in RULE_TYPES:
        raise RuleError("rule_type tidak dikenal: %s" % rtype)
    cfg = raw.get("config") or {}
    if not isinstance(cfg, dict):
        raise RuleError("config rule harus object")
    name = _text(raw.get("name") or rtype, "nama rule", 120, True)
    desc = _text(raw.get("description"), "deskripsi", 500)
    enabled = bool(raw.get("enabled", True))
    positive = [str(x)[:500] for x in (raw.get("positive_examples") or [])][:20]
    negative = [str(x)[:500] for x in (raw.get("negative_examples") or [])][:20]
    out_cfg: dict = {}

    if rtype == "keyword":
        words = cfg.get("keywords", [])
        if isinstance(words, str):
            words = [x.strip() for x in words.splitlines() if x.strip()]
        words = [str(x).strip() for x in (words or []) if str(x).strip()]
        if not words:
            raise RuleError("keyword rule wajib punya minimal satu kata")
        if len(words) > 64:
            raise RuleError("maksimal 64 keyword per rule")
        if any(len(w) > 200 for w in words):
            raise RuleError("keyword maksimal 200 karakter")
        out_cfg = {"keywords": words, "case_sensitive": bool(cfg.get("case_sensitive")),
                   "match": "all" if str(cfg.get("match") or "any").lower() == "all" else "any"}
    elif rtype in ("regex", "custom"):
        pattern = _text(cfg.get("pattern"), "pattern", MAX_PATTERN, True)
        _compile(pattern)
        fl = _regex_flags(cfg.get("flags") or [])
        timeout = int(cfg.get("timeout_ms") or DEFAULT_REGEX_TIMEOUT_MS)
        if timeout < 10 or timeout > 5000:
            raise RuleError("timeout_ms harus 10..5000")
        out_cfg = {"pattern": pattern, "flags": cfg.get("flags") or [],
                   "timeout_ms": timeout, "match": "all" if str(cfg.get("match") or "any").lower() == "all" else "any"}
        compiled = _compile(pattern)
        if rtype == "custom":
            if not positive:
                raise RuleError("custom detector wajib punya contoh positif")
            for sample in positive:
                try:
                    if not _safe_search(compiled.pattern, sample, fl, timeout):
                        raise RuleError("contoh positif tidak cocok: %s" % sample[:80])
                except RuleTimeout as exc:
                    raise RuleError(str(exc)) from exc
            for sample in negative:
                try:
                    if _safe_search(compiled.pattern, sample, fl, timeout):
                        raise RuleError("contoh negatif ikut cocok: %s" % sample[:80])
                except RuleTimeout:
                    pass
    elif rtype == "fingerprint":
        sha = str(cfg.get("sha256") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise RuleError("fingerprint sha256 harus 64 karakter hex")
        try:
            size = int(cfg.get("size") or 0)
        except (TypeError, ValueError):
            size = 0
        out_cfg = {"sha256": sha, "size": max(0, size),
                   "filename": _text(cfg.get("filename"), "filename", 240),
                   "fuzzy": bool(cfg.get("fuzzy"))}
    elif rtype == "folder_scope":
        paths = cfg.get("paths", [])
        if isinstance(paths, str):
            paths = [x.strip() for x in paths.splitlines() if x.strip()]
        paths = [str(x).strip() for x in (paths or []) if str(x).strip()]
        if not paths:
            raise RuleError("folder_scope wajib punya minimal satu path")
        if any(len(p) > 500 for p in paths):
            raise RuleError("path maksimal 500 karakter")
        out_cfg = {"paths": paths, "recursive": bool(cfg.get("recursive", True))}
    elif rtype == "classification":
        label = _text(cfg.get("label") or raw.get("name"), "label klasifikasi", 120, True)
        patterns = cfg.get("patterns") or []
        if isinstance(patterns, str):
            patterns = [patterns]
        patterns = [str(p)[:MAX_PATTERN] for p in patterns if str(p).strip()][:10]
        for p in patterns:
            _compile(p)
        out_cfg = {"label": label, "patterns": patterns}
    return {
        "rule_type": rtype,
        "name": name,
        "description": desc,
        "config": out_cfg,
        "positive_examples": positive,
        "negative_examples": negative,
        "enabled": enabled,
    }


def _normalize_rules(raw_rules) -> list[dict]:
    if raw_rules is None:
        raw_rules = []
    if not isinstance(raw_rules, list):
        raise RuleError("rules harus array")
    if len(raw_rules) > MAX_RULES:
        raise RuleError("maksimal %d rule per playbook" % MAX_RULES)
    out = []
    seen = set()
    for raw in raw_rules:
        r = _normalize_rule(raw)
        key = (r["rule_type"], r["name"].lower(), _canon(r["config"]))
        if key in seen:
            raise RuleError("rule duplikat: %s" % r["name"])
        seen.add(key)
        out.append(r)
    if not out:
        raise RuleError("playbook wajib punya minimal satu rule")
    return out


def _snapshot(rules: list[dict]) -> str:
    return _canon(rules)


def _insert_rules(c, pid: int, version_id: int, rules: list[dict]) -> None:
    now = _now()
    for r in rules:
        c.execute(
            "INSERT INTO playbook_rules(playbook_id,version_id,rule_type,name,"
            "description,config_json,positive_json,negative_json,enabled,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (pid, version_id, r["rule_type"], r["name"], r.get("description", ""),
             _canon(r["config"]), _canon(r.get("positive_examples") or []),
             _canon(r.get("negative_examples") or []), 1 if r.get("enabled", True) else 0,
             now),
        )


def _rules_rows(version_id: int) -> list[dict]:
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM playbook_rules WHERE version_id=? ORDER BY id ASC",
            (version_id,)).fetchall()]
    for r in rows:
        r["config"] = _loads(r.get("config_json"), {})
        r["positive_examples"] = _loads(r.get("positive_json"), [])
        r["negative_examples"] = _loads(r.get("negative_json"), [])
        r["enabled"] = bool(r.get("enabled", 1))
    return rows


def _version_row(pid: int, version: int | None = None) -> dict | None:
    with events.db() as c:
        if version is None:
            row = c.execute(
                "SELECT * FROM playbook_versions WHERE playbook_id=? "
                "ORDER BY version DESC LIMIT 1", (pid,)).fetchone()
        else:
            row = c.execute(
                "SELECT * FROM playbook_versions WHERE playbook_id=? AND version=?",
                (pid, int(version))).fetchone()
    return dict(row) if row else None


def _playbook_row(pid: int, tenant: str | None = None) -> dict | None:
    with events.db() as c:
        if tenant:
            row = c.execute("SELECT * FROM playbooks WHERE id=? AND tenant_id=?",
                            (pid, tenant)).fetchone()
        else:
            row = c.execute("SELECT * FROM playbooks WHERE id=?", (pid,)).fetchone()
    return dict(row) if row else None


def _hydrate(pid: int, version: int | None = None) -> dict:
    pb = _playbook_row(pid)
    if not pb:
        raise RuleError("playbook tidak ditemukan")
    ver = _version_row(pid, version or pb["current_version"] or None)
    if not ver:
        # A draft with no current version still has version 1.
        ver = _version_row(pid, None)
    rules = _rules_rows(ver["id"]) if ver else []
    pb["version"] = ver["version"] if ver else 0
    pb["version_id"] = ver["id"] if ver else 0
    pb["version_status"] = ver["status"] if ver else "draft"
    pb["rules"] = rules
    pb["rule_count"] = len(rules)
    return pb


def _summary(pb: dict) -> dict:
    return {k: pb.get(k) for k in (
        "id", "name", "description", "label", "mode", "status", "current_version",
        "created_by", "updated_by", "created_at", "updated_at", "tenant_id")}


# ── matching engine ────────────────────────────────────────────────────────
def _path_in_scope(path: str, paths: list[str]) -> bool:
    if not path:
        return False
    p = str(path).replace("/", "\\").rstrip("\\").lower()
    for raw in paths:
        root = str(raw).replace("/", "\\").rstrip("\\").lower()
        if not root:
            continue
        if p == root or p.startswith(root + "\\"):
            return True
    return False


def _match_rule(rule: dict, ctx: dict) -> dict | None:
    if not rule.get("enabled", True):
        return None
    rtype = rule["rule_type"]
    cfg = rule.get("config") or {}
    text = str(ctx.get("text") or "")
    path = str(ctx.get("path") or "")
    sha = str(ctx.get("sha256") or "").lower()
    size = int(ctx.get("size") or 0)

    if rtype == "folder_scope":
        if _path_in_scope(path, cfg.get("paths") or []):
            return {"matched": True, "match_count": 1, "why": "path dalam scope",
                    "evidence": "folder_scope"}
        return None

    if rtype == "keyword":
        words = cfg.get("keywords") or []
        ci = not cfg.get("case_sensitive")
        hay = text.lower() if ci else text
        found = []
        for w in words:
            needle = w.lower() if ci else w
            if needle and needle in hay:
                found.append(w)
        if not found:
            return None
        if cfg.get("match") == "all" and len(found) != len(words):
            return None
        shown = found[0]
        masked = (shown[:3] + "***") if len(shown) > 3 else "***"
        return {"matched": True, "match_count": len(found),
                "why": "keyword cocok: %s" % shown[:80],
                "evidence": "keyword:%s x%d" % (masked, len(found))}

    if rtype in ("regex", "custom"):
        pattern = cfg.get("pattern") or ""
        if not pattern or not text:
            return None
        fl = _regex_flags(cfg.get("flags") or [])
        timeout = int(cfg.get("timeout_ms") or DEFAULT_REGEX_TIMEOUT_MS)
        try:
            m = _safe_search(pattern, text, fl, timeout)
        except (re.error, RuleTimeout) as exc:
            obs.log(_log, "rule_skipped", level="warning", rule=rule.get("name"),
                    rule_id=rule.get("id"), reason=str(exc))
            return None
        if not m:
            return None
        if rtype == "custom":
            for neg in rule.get("negative_examples") or []:
                if neg and neg in text:
                    return None
        try:
            count = len(list(re.finditer(pattern, text, fl)))
        except re.error:
            count = 1
        count = min(1000, max(1, count))
        return {"matched": True, "match_count": count,
                "why": "regex cocok di offset %d: %s" % (m.start(), _preview(text, m.start(), m.end())),
                "evidence": "regex:%s x%d" % (rule.get("name", "rule")[:60], count)}

    if rtype == "fingerprint":
        target = cfg.get("sha256", "")
        if sha and sha == target:
            if cfg.get("size") and size and int(cfg["size"]) != size:
                return None
            return {"matched": True, "match_count": 1,
                    "why": "SHA-256 sama dengan fingerprint",
                    "evidence": "fingerprint:%s" % target[:12]}
        return None

    if rtype == "classification":
        label = cfg.get("label") or rule.get("name") or "CLASSIFIED"
        patterns = cfg.get("patterns") or [
            r"(?im)^\s*(SANGAT\s+RAHASIA|RAHASIA|CONFIDENTIAL|RESTRICTED|"
            r"INTERNAL\s+ONLY|PII|SENSITIVE)\s*(?:$|[:|\-])"
        ]
        for pat in patterns:
            try:
                if _safe_search(pat, text, _regex_flags(["i", "m"]), 250):
                    return {"matched": True, "match_count": 1,
                            "why": "label klasifikasi terdeteksi: %s" % label,
                            "evidence": "classification:%s" % label}
            except (re.error, RuleTimeout) as exc:
                obs.log(_log, "rule_skipped", level="warning", rule=rule.get("name"),
                        rule_id=rule.get("id"), reason=str(exc))
        return None
    return None


def _playbook_scope_ok(rules: list[dict], path: str) -> bool:
    scopes = [r for r in rules if r.get("rule_type") == "folder_scope" and r.get("enabled", True)]
    if not scopes:
        return True
    for r in scopes:
        if _path_in_scope(path, (r.get("config") or {}).get("paths") or []):
            return True
    return False


def match_playbook(playbook: dict, ctx: dict) -> list[dict]:
    rules = playbook.get("rules") or []
    if not _playbook_scope_ok(rules, str(ctx.get("path") or "")):
        return []
    hits = []
    for rule in rules:
        if rule.get("rule_type") == "folder_scope":
            continue
        hit = _match_rule(rule, ctx)
        if hit:
            hit.update({
                "playbook_id": playbook.get("id"),
                "playbook_name": playbook.get("name"),
                "playbook_version": playbook.get("version") or playbook.get("current_version"),
                "playbook_label": playbook.get("label") or "",
                "playbook_mode": playbook.get("mode") or "warn",
                "rule_id": rule.get("id"),
                "rule_name": rule.get("name"),
                "rule_type": rule.get("rule_type"),
            })
            hits.append(hit)
    return hits


def match_text(text: str, path: str = "", filename: str = "", sha256: str = "",
               size: int = 0, tenant: str = "default") -> list[dict]:
    hits = []
    for pb in active_playbooks(tenant):
        hits.extend(match_playbook(pb, {
            "text": text, "path": path, "filename": filename,
            "sha256": sha256, "size": size,
        }))
    return hits


# ── CRUD / versioning ──────────────────────────────────────────────────────
def create_playbook(payload: dict, actor: str, tenant: str = "default") -> dict:
    name = _text(payload.get("name"), "nama playbook", 120, True)
    label = _text(payload.get("label"), "label", 120)
    mode = _text(payload.get("mode") or "warn", "mode", 16).lower()
    if mode not in MODES:
        raise RuleError("mode harus warn atau block")
    rules = _normalize_rules(payload.get("rules") or [])
    now = _now()
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO playbooks(ts,name,description,label,mode,status,current_version,"
            "created_by,updated_by,created_at,updated_at,tenant_id) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (now, name, _text(payload.get("description"), "deskripsi", 1000),
             label, mode, "draft", 0, actor, actor, now, now, tenant))
        pid = int(cur.lastrowid)
        vcur = c.execute(
            "INSERT INTO playbook_versions(playbook_id,version,status,created_by,created_at,"
            "note,schema_version,rules_sha256,snapshot_json) VALUES(?,?,?,?,?,?,?,?,?)",
            (pid, 1, "draft", actor, now, _text(payload.get("note"), "catatan", 500),
             SCHEMA_VERSION, _sha(rules), _snapshot(rules)))
        vid = int(vcur.lastrowid)
        _insert_rules(c, pid, vid, rules)
        c.execute("UPDATE playbooks SET current_version=1 WHERE id=?", (pid,))
    _audit(actor, "PLAYBOOK_CREATED", {"playbook_id": pid, "name": name,
                                      "version": 1, "rules": len(rules)})
    return get_playbook(pid)


def update_playbook(pid: int, payload: dict, actor: str, tenant: str = "default") -> dict:
    pb = _playbook_row(pid, tenant)
    if not pb:
        raise RuleError("playbook tidak ditemukan")
    if pb["status"] == "archived":
        raise RuleError("playbook archived tidak bisa diubah")
    base = _hydrate(pid, pb.get("current_version") or None)
    rules_raw = payload.get("rules")
    if rules_raw is None:
        rules = [{k: r.get(k) for k in ("rule_type", "name", "description", "config",
                                        "positive_examples", "negative_examples", "enabled")}
                 for r in base["rules"]]
        rules = _normalize_rules(rules)
    else:
        rules = _normalize_rules(rules_raw)
    name = _text(payload.get("name", pb["name"]), "nama playbook", 120, True)
    label = _text(payload.get("label", pb["label"]), "label", 120)
    mode = _text(payload.get("mode", pb["mode"]), "mode", 16).lower()
    if mode not in MODES:
        raise RuleError("mode harus warn atau block")
    with events.db() as c:
        latest = c.execute("SELECT COALESCE(MAX(version),0) FROM playbook_versions "
                           "WHERE playbook_id=?", (pid,)).fetchone()[0]
        version = int(latest) + 1
        now = _now()
        cur = c.execute(
            "INSERT INTO playbook_versions(playbook_id,version,status,created_by,created_at,"
            "note,schema_version,rules_sha256,snapshot_json) VALUES(?,?,?,?,?,?,?,?,?)",
            (pid, version, "draft", actor, now, _text(payload.get("note"), "catatan", 500),
             SCHEMA_VERSION, _sha(rules), _snapshot(rules)))
        vid = int(cur.lastrowid)
        _insert_rules(c, pid, vid, rules)
        c.execute(
            "UPDATE playbooks SET name=?,description=?,label=?,mode=?,updated_by=?,"
            "updated_at=?,current_version=? WHERE id=?",
            (name, _text(payload.get("description", pb["description"]), "deskripsi", 1000),
             label, mode, actor, now, version, pid))
    _audit(actor, "PLAYBOOK_VERSION_CREATED", {"playbook_id": pid, "version": version,
                                              "rules": len(rules)})
    return get_playbook(pid)


def add_rule(pid: int, rule: dict, actor: str, tenant: str = "default") -> dict:
    pb = _playbook_row(pid, tenant)
    if not pb:
        raise RuleError("playbook tidak ditemukan")
    base = _hydrate(pid, pb.get("current_version") or None)
    current = [{k: r.get(k) for k in ("rule_type", "name", "description", "config",
                                      "positive_examples", "negative_examples", "enabled")}
               for r in base["rules"]]
    current.append(rule)
    return update_playbook(pid, {"rules": current}, actor, tenant)


def activate(pid: int, version: int | None = None, actor: str = "operator",
             note: str = "", tenant: str = "default") -> dict:
    pb = _playbook_row(pid, tenant)
    if not pb:
        raise RuleError("playbook tidak ditemukan")
    ver = _version_row(pid, version) if version is not None else _version_row(pid, None)
    if not ver:
        raise RuleError("versi tidak ditemukan")
    rules = _rules_rows(ver["id"])
    if not rules:
        raise RuleError("versi tanpa rule tidak bisa diaktifkan")
    # Validate again so a manually edited DB row cannot bypass authoring checks.
    normalized = _normalize_rules([{
        "rule_type": r["rule_type"], "name": r["name"], "description": r.get("description", ""),
        "config": r["config"], "positive_examples": r.get("positive_examples") or [],
        "negative_examples": r.get("negative_examples") or [], "enabled": r.get("enabled", True),
    } for r in rules])
    sig = sign_bytes(_canon({"playbook_id": pid, "version": int(ver["version"]),
                             "rules": normalized}))
    now = _now()
    with events.db() as c:
        c.execute("UPDATE playbook_versions SET status='archived' WHERE playbook_id=? AND status='active'", (pid,))
        c.execute("UPDATE playbook_versions SET status='active', signature=?, rules_sha256=? "
                  "WHERE id=?", (sig, _sha(normalized), ver["id"]))
        c.execute("UPDATE playbooks SET status='active', current_version=?, updated_by=?, "
                  "updated_at=? WHERE id=?", (ver["version"], actor, now, pid))
    _audit(actor, "PLAYBOOK_ACTIVATED", {"playbook_id": pid, "version": ver["version"],
                                         "note": note[:500], "rules": len(rules)})
    return get_playbook(pid)


def rollback(pid: int, target_version: int, actor: str, tenant: str = "default") -> dict:
    pb = _playbook_row(pid, tenant)
    if not pb:
        raise RuleError("playbook tidak ditemukan")
    target = _version_row(pid, int(target_version))
    if not target:
        raise RuleError("versi target tidak ditemukan")
    rules = _rules_rows(target["id"])
    with events.db() as c:
        latest = c.execute("SELECT COALESCE(MAX(version),0) FROM playbook_versions "
                           "WHERE playbook_id=?", (pid,)).fetchone()[0]
        version = int(latest) + 1
        now = _now()
        cur = c.execute(
            "INSERT INTO playbook_versions(playbook_id,version,status,created_by,created_at,"
            "note,schema_version,rules_sha256,snapshot_json) VALUES(?,?,?,?,?,?,?,?,?)",
            (pid, version, "draft", actor, now, "rollback dari v%d" % target["version"],
             SCHEMA_VERSION, _sha(rules), target.get("snapshot_json") or _snapshot(rules)))
        vid = int(cur.lastrowid)
        _insert_rules(c, pid, vid, [{
            "rule_type": r["rule_type"], "name": r["name"],
            "description": r.get("description", ""), "config": r["config"],
            "positive_examples": r.get("positive_examples") or [],
            "negative_examples": r.get("negative_examples") or [],
            "enabled": r.get("enabled", True),
        } for r in rules])
        c.execute("UPDATE playbooks SET current_version=? WHERE id=?", (version, pid))
    _audit(actor, "PLAYBOOK_ROLLBACK", {"playbook_id": pid, "from_version": target["version"],
                                        "new_version": version})
    return activate(pid, version, actor, "rollback v%d" % target["version"], tenant)


def archive(pid: int, actor: str, tenant: str = "default") -> dict:
    pb = _playbook_row(pid, tenant)
    if not pb:
        raise RuleError("playbook tidak ditemukan")
    with events.db() as c:
        c.execute("UPDATE playbooks SET status='archived', updated_by=?, updated_at=? WHERE id=?",
                  (actor, _now(), pid))
        c.execute("UPDATE playbook_versions SET status='archived' WHERE playbook_id=? AND status='active'", (pid,))
    _audit(actor, "PLAYBOOK_ARCHIVED", {"playbook_id": pid})
    return get_playbook(pid)


def list_playbooks(tenant: str | None = None, include_archived: bool = True) -> list[dict]:
    where = " WHERE tenant_id=?" if tenant else ""
    args = [tenant] if tenant else []
    if not include_archived:
        where += (" AND " if where else " WHERE ") + "status!='archived'"
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM playbooks%s ORDER BY id DESC LIMIT 200" % where, args).fetchall()]
    for r in rows:
        ver = _version_row(r["id"], r["current_version"] or None)
        r["rule_count"] = len(_rules_rows(ver["id"])) if ver else 0
        r["version_status"] = ver["status"] if ver else "draft"
    return rows


def get_playbook(pid: int, version: int | None = None, tenant: str | None = None) -> dict:
    pb = _playbook_row(pid, tenant)
    if not pb:
        raise RuleError("playbook tidak ditemukan")
    return _hydrate(pid, version)


def active_playbooks(tenant: str = "default") -> list[dict]:
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT id FROM playbooks WHERE tenant_id=? AND status='active' ORDER BY id ASC",
            (tenant,)).fetchall()]
    out = []
    for r in rows:
        try:
            pb = _hydrate(r["id"])
            if pb["version_status"] == "active":
                out.append(pb)
        except RuleError:
            continue
    return out


def history(pid: int, tenant: str | None = None) -> list[dict]:
    if not _playbook_row(pid, tenant):
        raise RuleError("playbook tidak ditemukan")
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM playbook_versions WHERE playbook_id=? ORDER BY version DESC",
            (pid,)).fetchall()]
    for r in rows:
        r["rule_count"] = len(_rules_rows(r["id"]))
        r["snapshot"] = _loads(r.get("snapshot_json"), [])
        r.pop("signature", None)
    return rows


def diff_versions(pid: int, a: int, b: int, tenant: str | None = None) -> dict:
    if not _playbook_row(pid, tenant):
        raise RuleError("playbook tidak ditemukan")
    va, vb = _version_row(pid, a), _version_row(pid, b)
    if not va or not vb:
        raise RuleError("versi tidak ditemukan")
    ra = _loads(va.get("snapshot_json"), []) or []
    rb = _loads(vb.get("snapshot_json"), []) or []

    def key(r):
        return "%s|%s|%s" % (r.get("rule_type"), r.get("name"), _sha(r.get("config")))

    ma = {key(r): r for r in ra}
    mb = {key(r): r for r in rb}
    added = [mb[k] for k in mb if k not in ma]
    removed = [ma[k] for k in ma if k not in mb]
    changed = []
    by_name_a = {(r.get("rule_type"), r.get("name")): r for r in ra}
    by_name_b = {(r.get("rule_type"), r.get("name")): r for r in rb}
    for k, r in by_name_b.items():
        if k in by_name_a and key(r) != key(by_name_a[k]):
            changed.append({"from": by_name_a[k], "to": r})
    return {"ok": True, "from": a, "to": b, "added": added,
            "removed": removed, "changed": changed}


def test_playbook(pid: int, text: str = "", filename: str = "", path: str = "",
                  sha256: str = "", size: int = 0, version: int | None = None,
                  tenant: str | None = None) -> dict:
    pb = get_playbook(pid, version, tenant)
    ctx = {"text": text or "", "filename": filename, "path": path,
           "sha256": sha256, "size": size}
    hits = match_playbook(pb, ctx)
    rule_results = []
    for r in pb["rules"]:
        if r["rule_type"] == "folder_scope":
            rule_results.append({"rule_id": r["id"], "rule_name": r["name"],
                                 "rule_type": r["rule_type"], "matched": _path_in_scope(path, r["config"].get("paths") or []),
                                 "why": "path scope"})
            continue
        h = _match_rule(r, ctx)
        rule_results.append({
            "rule_id": r["id"], "rule_name": r["name"], "rule_type": r["rule_type"],
            "matched": bool(h), "why": (h or {}).get("why", ""),
            "match_count": (h or {}).get("match_count", 0),
            "negative_control_ok": _negative_control(r, ctx),
        })
    return {
        "ok": True, "playbook_id": pid, "playbook_name": pb["name"],
        "version": pb["version"], "matched": bool(hits), "hits": hits,
        "rules": rule_results, "false_positive_risk": any(
            r["matched"] and not r["negative_control_ok"] for r in rule_results),
    }


def test_all_active(text: str = "", filename: str = "", path: str = "",
                    sha256: str = "", size: int = 0, tenant: str = "default") -> dict:
    results = []
    for pb in active_playbooks(tenant):
        r = test_playbook(pb["id"], text, filename, path, sha256, size, tenant=tenant)
        results.append(r)
    return {"ok": True, "matched": any(r["matched"] for r in results), "results": results}


def _negative_control(rule: dict, ctx: dict) -> bool:
    negs = rule.get("negative_examples") or []
    if not negs:
        return True
    text = str(ctx.get("text") or "")
    for n in negs:
        if n and n in text:
            return False
    return True


def fingerprint_bytes(data: bytes, filename: str = "") -> dict:
    if not isinstance(data, (bytes, bytearray)):
        raise RuleError("file tidak valid")
    if len(data) > 64 * 1024 * 1024:
        raise RuleError("file contoh maksimal 64 MB")
    return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
            "filename": _text(filename, "filename", 240),
            "stored": False, "note": "file asli tidak disimpan"}


# ── signed agent payload ────────────────────────────────────────────────────
def _load_private_key():
    global _private_key
    if not _HAVE_CRYPTO:
        raise RuleError("cryptography tidak tersedia untuk signing payload")
    if _private_key is not None:
        return _private_key
    with _key_lock:
        if _private_key is not None:
            return _private_key
        os.makedirs(DATA_DIR, exist_ok=True)
        if KEY_PATH.exists():
            _private_key = serialization.load_pem_private_key(KEY_PATH.read_bytes(), password=None)
        else:
            _private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            pem = _private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            tmp = KEY_PATH.with_suffix(".tmp")
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, pem)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, KEY_PATH)
            try:
                os.chmod(KEY_PATH, 0o600)
            except OSError:
                pass
        return _private_key


def public_key() -> dict:
    key = _load_private_key()
    nums = key.public_key().public_numbers()
    n = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")
    e = nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")
    return {"alg": "RS256", "n": base64.b64encode(n).decode(),
            "e": base64.b64encode(e).decode()}


def sign_bytes(data: bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    key = _load_private_key()
    sig = key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    return base64.b64encode(sig).decode()


def verify_bytes(data: bytes, signature_b64: str, pub: dict | None = None) -> bool:
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not _HAVE_CRYPTO:
        return False
    pub = pub or public_key()
    try:
        n = int.from_bytes(base64.b64decode(pub["n"]), "big")
        e = int.from_bytes(base64.b64decode(pub["e"]), "big")
        key = rsa.RSAPublicNumbers(e, n).public_key()
        key.verify(base64.b64decode(signature_b64), data,
                   padding.PKCS1v15(), hashes.SHA256())
        return True
    except Exception:
        return False


def build_payload(tenant: str = "default") -> dict:
    pbs = []
    for pb in active_playbooks(tenant):
        rules = [{
            "id": r["id"], "rule_type": r["rule_type"], "name": r["name"],
            "description": r.get("description", ""), "config": r["config"],
            "positive_examples": r.get("positive_examples") or [],
            "negative_examples": r.get("negative_examples") or [],
            "enabled": bool(r.get("enabled", True)),
        } for r in pb["rules"]]
        pbs.append({"id": pb["id"], "name": pb["name"], "label": pb.get("label", ""),
                    "mode": pb.get("mode", "warn"), "version": pb["version"],
                    "rules": rules})
    body = {"schema": SCHEMA_VERSION, "tenant": tenant, "generated_at": time.time(),
            "playbooks": pbs}
    raw = _canon(body).encode("utf-8")
    return {
        "playbook_version": _sha(body)[:16],
        "playbook_payload": base64.b64encode(raw).decode(),
        "playbook_signature": sign_bytes(raw),
        "playbook_pubkey": public_key(),
        "playbook_count": len(pbs),
    }


def agent_payload(tenant: str = "default") -> dict:
    if not enabled():
        return {"playbook_version": "0", "playbook_payload": "",
                "playbook_signature": "", "playbook_pubkey": {}, "playbook_count": 0}
    try:
        return build_payload(tenant)
    except Exception as exc:
        obs.log(_log, "agent_payload_failed", level="error", error=str(exc))
        return {"playbook_version": "0", "playbook_payload": "",
                "playbook_signature": "", "playbook_pubkey": {}, "playbook_count": 0}
