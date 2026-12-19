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
import io
import json
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from pathlib import Path

from . import events, obs, secure_audit

try:
    import regex as _rx  # native match timeout + GIL release (ReDoS guard)
except Exception:  # pragma: no cover - optional dependency missing
    _rx = None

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
MAX_FINGERPRINT = 64 * 1024 * 1024
VALIDATE_BUDGET_S = 10.0      # all examples of one save or activate together
TEST_BUDGET_S = 10.0          # all rules of one test console request together
PAYLOAD_REFRESH_S = 3600      # see build_payload
_log = obs.get_logger("playbooks")
_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="pb-regex")
_key_lock = threading.Lock()
_private_key = None
_payload_lock = threading.Lock()
_payloads: dict[str, dict] = {}  # tenant -> last signed payload


class RuleError(ValueError):
    """Invalid or unsafe rule definition."""


class RuleTimeout(RuntimeError):
    """Regex exceeded its configured budget."""


_VERSIONED = ("name", "label", "mode")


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
        # P2: an edited draft must not change what the active version enforces,
        # so these three belong to the version and not only to the playbook.
        cols = {str(r[1]) for r in c.execute("PRAGMA table_info(playbook_versions)")}
        for col in _VERSIONED:
            if col not in cols:
                c.execute("ALTER TABLE playbook_versions ADD COLUMN %s TEXT" % col)
                c.execute("UPDATE playbook_versions SET %s=(SELECT %s FROM playbooks p "
                          "WHERE p.id=playbook_versions.playbook_id)" % (col, col))
    secure_audit.init_db()
    _upgrade_signatures()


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


# ── ReDoS guard ───────────────────────────────────────────────
# Operator-supplied patterns run inside the single uvicorn process.  The stdlib
# `re` engine holds the GIL for the whole match, so a catastrophic pattern
# freezes every request and WebSocket and a thread-pool timeout cannot stop it.
# The `regex` module has a native timeout and can release the GIL
# (concurrent=True); on top of that, risky shapes are rejected at save time.
_ALPHABET = frozenset(chr(i) for i in range(256)) | frozenset(
    "\u0101\u0416\u4e2d\u0663\u2028\u3000\U0001f600")
_CAT_PROBES = {"DIGIT": r"\d", "SPACE": r"\s", "WORD": r"\w", "LINEBREAK": r"\n"}
_cat_cache: dict = {}
_LOOP_MIN_MAX = 10            # repeats bounded below this are not "loops"
_redos_fallback_warned = False


def _category(name: str) -> frozenset:
    if name not in _cat_cache:
        base = name.replace("CATEGORY_", "").replace("UNI_", "").replace("LOC_", "")
        neg = base.startswith("NOT_")
        probe = _CAT_PROBES.get(base[4:] if neg else base)
        if probe is None:
            chars = _ALPHABET
        else:
            rx = re.compile(probe)
            chars = frozenset(c for c in _ALPHABET if rx.fullmatch(c))
            if neg:
                chars = _ALPHABET - chars
        _cat_cache[name] = chars
    return _cat_cache[name]


def _case(chars, icase: bool):
    if not icase:
        return frozenset(chars)
    out = set(chars)
    for ch in chars:
        out.add(ch.lower())
        out.add(ch.upper())
    return frozenset(out)


class _Redos:
    """Structural ReDoS check over the stdlib regex parse tree.

    A loop (``*``, ``+``, ``{n,}``, ``{n,m>=10}``) is rejected when one pass
    over its body can be split in more than one way: a variable-width piece
    that can consume the same character that follows it (``(a+)+``,
    ``(\\w+\\s?)*``, ``(.*)*``, ``(a|aa)+``), alternatives with overlapping
    starts (``(a|a?)+``, ``(\\w\\w|\\d\\d)+``) or a backreference."""

    def __init__(self, pattern: str, flags: int):
        self.sp = _sre_parse.parse(pattern, flags)
        self.icase = bool((self.sp.state.flags | flags) & re.IGNORECASE)
        self.c = _sre_c

    def width(self, seq) -> tuple:
        try:
            return _sre_parse.SubPattern(self.sp.state, list(seq)).getwidth()
        except Exception:
            return (0, self.c.MAXREPEAT)

    def nullable(self, seq) -> bool:
        return self.width(seq)[0] == 0

    def chars(self, node) -> frozenset:
        """Every character the node can consume."""
        op, av = node
        c = self.c
        if op is c.LITERAL:
            return _case({chr(av)}, self.icase)
        if op is c.NOT_LITERAL:
            return _ALPHABET - _case({chr(av)}, self.icase)
        if op is c.ANY:
            return _ALPHABET
        if op is c.IN:
            out, neg = set(), False
            for iop, iav in av:
                if iop is c.NEGATE:
                    neg = True
                elif iop is c.LITERAL:
                    out |= _case({chr(iav)}, self.icase)
                elif iop is c.RANGE:
                    lo, hi = iav
                    out |= _case({ch for ch in _ALPHABET if lo <= ord(ch) <= hi},
                                 self.icase)
                elif iop is c.CATEGORY:
                    out |= _category(str(iav))
                else:
                    out |= _ALPHABET
            return frozenset(_ALPHABET - out) if neg else frozenset(out)
        if op in _REPEATS:
            return self.seq_chars(av[2])
        if op is c.SUBPATTERN:
            return self.seq_chars(av[-1])
        if op is c.BRANCH:
            return frozenset().union(*(self.seq_chars(a) for a in av[1]))
        if op is c.GROUPREF_EXISTS:
            return self.seq_chars(av[1]) | (self.seq_chars(av[2]) if av[2] else frozenset())
        if op in _ZERO_WIDTH:
            return frozenset()
        if op is getattr(c, "ATOMIC_GROUP", None):
            return self.seq_chars(av)
        return _ALPHABET          # GROUPREF and anything unknown: assume all

    def seq_chars(self, seq) -> frozenset:
        return frozenset().union(*(self.chars(n) for n in seq)) if seq else frozenset()

    def first(self, seq) -> frozenset:
        out = set()
        for node in seq:
            out |= self.first_node(node)
            if not self.nullable([node]):
                break
        return frozenset(out)

    def first_node(self, node) -> frozenset:
        op, av = node
        c = self.c
        if op in _REPEATS:
            return self.first(av[2]) if av[1] else frozenset()
        if op is c.SUBPATTERN:
            return self.first(av[-1])
        if op is c.BRANCH:
            return frozenset().union(*(self.first(a) for a in av[1]))
        if op is c.GROUPREF_EXISTS:
            return self.first(av[1]) | (self.first(av[2]) if av[2] else frozenset())
        if op is getattr(c, "ATOMIC_GROUP", None):
            return self.first(av)
        return self.chars(node)

    def flatten(self, seq) -> list:
        out = []
        for node in seq:
            if node[0] is self.c.SUBPATTERN:
                out.extend(self.flatten(node[1][-1]))
            else:
                out.append(node)
        return out

    def has(self, seq, ops) -> bool:
        for op, av in seq:
            if op in ops:
                return True
            for sub in _children(op, av):
                if self.has(sub, ops):
                    return True
        return False

    def branches(self, seq):
        for op, av in seq:
            if op is self.c.BRANCH:
                yield av[1]
            if op is not getattr(self.c, "ATOMIC_GROUP", None):
                for sub in _children(op, av):
                    yield from self.branches(sub)

    def check_loop(self, body) -> str | None:
        if self.has(body, (self.c.GROUPREF, self.c.GROUPREF_EXISTS)):
            return "backreference di dalam grup berulang"
        if self.nullable(body):
            return "grup berulang bisa cocok string kosong, mis. (a*)*"
        for alts in self.branches(body):
            firsts = [self.first(a) for a in alts]
            for i in range(len(firsts)):
                for j in range(i + 1, len(firsts)):
                    if firsts[i] & firsts[j]:
                        return "alternasi tumpang-tindih di dalam grup berulang, mis. (a|aa)+"
        flat = self.flatten(body)
        loop_first = self.first(flat)
        for i, node in enumerate(flat):
            if node[0] is _POSSESSIVE or node[0] is getattr(self.c, "ATOMIC_GROUP", None):
                continue        # cannot give characters back: no ambiguity
            lo, hi = self.width([node])
            if lo == hi:
                continue
            rest = flat[i + 1:]
            follow = set(self.first(rest))
            if self.nullable(rest):
                follow |= loop_first
            if self.chars(node) & follow:
                if node[0] is self.c.BRANCH:
                    return "alternasi tumpang-tindih di dalam grup berulang, mis. (a|aa)+"
                return "quantifier bersarang, mis. (a+)+ atau (\\w+\\s?)*"
        return None

    def walk(self, seq) -> str | None:
        for op, av in seq:
            if op in _REPEATS and op is not _POSSESSIVE:
                lo, hi, body = av
                if hi == self.c.MAXREPEAT or hi >= _LOOP_MIN_MAX:
                    why = self.check_loop(body)
                    if why:
                        return why
            if op is getattr(self.c, "ATOMIC_GROUP", None) or op is _POSSESSIVE:
                continue        # no backtracking into these
            for sub in _children(op, av):
                why = self.walk(sub)
                if why:
                    return why
        return None


try:  # Python 3.11+
    from re import _constants as _sre_c, _parser as _sre_parse
except ImportError:  # pragma: no cover - Python 3.10
    import sre_constants as _sre_c  # type: ignore[no-redef]
    import sre_parse as _sre_parse  # type: ignore[no-redef]

_POSSESSIVE = getattr(_sre_c, "POSSESSIVE_REPEAT", object())
_REPEATS = (_sre_c.MAX_REPEAT, _sre_c.MIN_REPEAT, _POSSESSIVE)
_ZERO_WIDTH = (_sre_c.AT, _sre_c.ASSERT, _sre_c.ASSERT_NOT)


def _children(op, av):
    c = _sre_c
    if op in _REPEATS:
        return [av[2]]
    if op is c.SUBPATTERN:
        return [av[-1]]
    if op is c.BRANCH:
        return list(av[1])
    if op in (c.ASSERT, c.ASSERT_NOT):
        return [av[1]]
    if op is c.GROUPREF_EXISTS:
        return [x for x in (av[1], av[2]) if x]
    if op is getattr(c, "ATOMIC_GROUP", None):
        return [av]
    return []


def _redos_reason(pattern: str, flags: int = 0) -> str | None:
    """Why the pattern risks catastrophic backtracking, or None if it looks safe."""
    try:
        checker = _Redos(pattern, flags)
        return checker.walk(checker.sp)
    except RecursionError:
        return "pola terlalu dalam"
    except Exception:
        return None     # unparsable by stdlib; compile step reports the error


def _looks_redos(pattern: str, flags: int = 0) -> bool:
    return _redos_reason(pattern, flags) is not None


def _compile(pattern: str, flags: int = 0) -> re.Pattern:
    """Validate an operator-supplied pattern at save time."""
    if not pattern or len(pattern) > MAX_PATTERN:
        raise RuleError("regex kosong atau lebih dari %d karakter" % MAX_PATTERN)
    try:
        compiled = re.compile(pattern, flags)
    except re.error as exc:
        raise RuleError("regex tidak valid: %s" % exc) from exc
    except (RecursionError, OverflowError) as exc:
        raise RuleError("regex tidak valid: terlalu kompleks") from exc
    why = _redos_reason(pattern, flags)
    if why:
        raise RuleError("regex berisiko ReDoS (backtracking katastrofik): %s. "
                        "Sederhanakan pola atau pakai grup atomik (?>...)" % why)
    if _rx is not None:
        try:
            _rx.compile(pattern, flags)
        except _rx.error as exc:
            raise RuleError("regex tidak valid: %s" % exc) from exc
    return compiled


def _budget(timeout_ms) -> int:
    try:
        timeout_ms = int(timeout_ms)
    except (TypeError, ValueError):
        return DEFAULT_REGEX_TIMEOUT_MS
    if timeout_ms < 10 or timeout_ms > 5000:
        return DEFAULT_REGEX_TIMEOUT_MS
    return timeout_ms


def _fallback_guard(pattern: str, flags: int, timeout_ms: int) -> None:
    """Without the `regex` module a timeout cannot interrupt stdlib re, so risky
    patterns are refused instead of run."""
    global _redos_fallback_warned
    if not _redos_fallback_warned:
        _redos_fallback_warned = True
        obs.log(_log, "regex_module_missing", level="warning",
                reason="modul regex tidak tersedia; pakai stdlib re tanpa timeout nyata")
    if _looks_redos(pattern, flags):
        raise RuleTimeout("regex berisiko ReDoS ditolak (modul regex tidak tersedia)")


def _safe_search(pattern: str, text: str, flags: int = 0,
                 timeout_ms: int = DEFAULT_REGEX_TIMEOUT_MS):
    """Search with a real time budget.  With the `regex` module the match runs
    with the GIL released and aborts itself after `timeout_ms`; raises
    RuleTimeout on budget overrun and re.error on a bad pattern."""
    if len(text) > MAX_TEST_TEXT:
        text = text[:MAX_TEST_TEXT]
    timeout_ms = _budget(timeout_ms)
    if _rx is not None:
        try:
            return _rx.search(pattern, text, flags, concurrent=True,
                              timeout=timeout_ms / 1000.0)
        except TimeoutError as exc:
            raise RuleTimeout("regex melewati batas %d ms" % timeout_ms) from exc
        except _rx.error as exc:
            raise re.error(str(exc)) from exc
    _fallback_guard(pattern, flags, timeout_ms)
    future = _executor.submit(re.search, pattern, text, flags)
    try:
        return future.result(timeout=max(1, timeout_ms) / 1000.0)
    except FutureTimeout as exc:
        raise RuleTimeout("regex melewati batas %d ms" % timeout_ms) from exc


def _scan(pattern: str, text: str, flags: int = 0,
          timeout_ms: int = DEFAULT_REGEX_TIMEOUT_MS, negatives=(), cap: int = 1000):
    """One pass over the text: (span of the first match, number of matches), or
    None.  A match that is part of a negative example does not count.  On a
    timeout the matches found so far are returned; RuleTimeout if there are none."""
    timeout_ms = _budget(timeout_ms)
    stop_at = time.monotonic() + timeout_ms / 1000.0
    found: list = []

    def walk(matches) -> None:
        for m in matches:
            if not _in_negative(text, m.start(), m.end(), negatives):
                found.append(m.span())
            if len(found) >= cap:
                return
            if time.monotonic() > stop_at:
                raise TimeoutError

    try:
        if _rx is not None:
            walk(_rx.finditer(pattern, text, flags, concurrent=True, timeout=timeout_ms / 1000.0))
        else:
            _fallback_guard(pattern, flags, timeout_ms)
            _executor.submit(lambda: walk(re.finditer(pattern, text, flags))).result(
                timeout=timeout_ms / 1000.0)
    except (TimeoutError, FutureTimeout) as exc:
        if not found:
            raise RuleTimeout("regex melewati batas %d ms" % timeout_ms) from exc
    except Exception as exc:
        if _rx is not None and isinstance(exc, _rx.error):
            raise re.error(str(exc)) from exc
        raise
    return (found[0], len(found)) if found else None


def _in_negative(text: str, start: int, end: int, negatives) -> bool:
    """True when the match lies inside a negative example.  The example somewhere
    else in the document says nothing about this match (P7)."""
    return any(n and len(n) >= end - start and
               text.find(n, max(0, end - len(n)), start + len(n)) >= 0 for n in negatives)


def _preview(text: str, start: int, end: int, width: int = 48) -> str:
    s = max(0, int(start) - 8)
    e = min(len(text), int(end) + 8)
    out = text[s:e].replace("\n", " ").replace("\r", " ")
    if len(out) > width:
        out = out[:width] + "…"
    return out


def _try_example(pattern: str, sample: str, flags: int, timeout_ms: int, deadline: float):
    """Match one example.  Never finishing is an error, for negatives too: such a
    rule would also be skipped on real documents.  Tried twice, because a busy
    server can make a good pattern late once."""
    for last in (False, True):
        left = int((deadline - time.monotonic()) * 1000)
        if left < 10:
            raise RuleError("pengujian contoh melebihi %d detik, sederhanakan regex"
                            % VALIDATE_BUDGET_S)
        try:
            return _safe_search(pattern, sample, flags, min(timeout_ms, left))
        except RuleTimeout as exc:
            if last:
                raise RuleError("%s pada contoh: %s" % (exc, sample[:80])) from exc


def _normalize_rule(raw: dict, deadline: float) -> dict:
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
        fl = _regex_flags(cfg.get("flags") or [])
        compiled = _compile(pattern, fl)
        timeout = int(cfg.get("timeout_ms") or DEFAULT_REGEX_TIMEOUT_MS)
        if timeout < 10 or timeout > 5000:
            raise RuleError("timeout_ms harus 10..5000")
        out_cfg = {"pattern": pattern, "flags": cfg.get("flags") or [],
                   "timeout_ms": timeout, "match": "all" if str(cfg.get("match") or "any").lower() == "all" else "any"}
        if rtype == "custom":
            if not positive:
                raise RuleError("custom detector wajib punya contoh positif")
            for sample in positive:
                if not _try_example(compiled.pattern, sample, fl, timeout, deadline):
                    raise RuleError("contoh positif tidak cocok: %s" % sample[:80])
            for sample in negative:
                if _try_example(compiled.pattern, sample, fl, timeout, deadline):
                    raise RuleError("contoh negatif ikut cocok: %s" % sample[:80])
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
            _compile(p, re.IGNORECASE | re.MULTILINE)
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
    deadline = time.monotonic() + VALIDATE_BUDGET_S
    for raw in raw_rules:
        r = _normalize_rule(raw, deadline)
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
    return [_parse_rule(r) for r in rows]


def _parse_rule(r: dict) -> dict:
    r["config"] = _loads(r.get("config_json"), {})
    r["positive_examples"] = _loads(r.get("positive_json"), [])
    r["negative_examples"] = _loads(r.get("negative_json"), [])
    r["enabled"] = bool(r.get("enabled", 1))
    return r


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


def _active_version(pid: int) -> int | None:
    with events.db() as c:
        row = c.execute("SELECT version FROM playbook_versions WHERE playbook_id=? "
                        "AND status='active' ORDER BY version DESC LIMIT 1", (pid,)).fetchone()
    return int(row["version"]) if row else None


def _hydrate(pid: int, version: int | None = None) -> dict:
    pb = _playbook_row(pid)
    if not pb:
        raise RuleError("playbook tidak ditemukan")
    ver = _version_row(pid, version or pb["current_version"] or None)
    if not ver:
        # A draft with no current version still has version 1.
        ver = _version_row(pid, None)
    rules = _rules_rows(ver["id"]) if ver else []
    if ver:
        pb.update({k: ver[k] for k in _VERSIONED if ver.get(k) is not None})
    pb["active_version"] = _active_version(pid) if pb["status"] == "active" else None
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
    """A rule that fails or runs out of time is skipped and logged."""
    try:
        return _eval_rule(rule, ctx)
    except (re.error, RuleTimeout) as exc:
        obs.log(_log, "rule_skipped", level="warning", rule=rule.get("name"),
                rule_id=rule.get("id"), reason=str(exc))
        return None


def _time_left(ctx: dict, timeout_ms: int) -> int:
    """The rule's own limit, cut to what is left of the request (`deadline`)."""
    if not ctx.get("deadline"):
        return timeout_ms
    left = int((ctx["deadline"] - time.monotonic()) * 1000)
    if left < 10:
        raise RuleTimeout("waktu uji habis, aturan ini belum diperiksa")
    return min(_budget(timeout_ms), left)


def _eval_rule(rule: dict, ctx: dict) -> dict | None:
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
        if ci and "lower" not in ctx:
            ctx["lower"] = text.lower()
        hay = ctx["lower"] if ci else text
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
        timeout = _time_left(ctx, int(cfg.get("timeout_ms") or DEFAULT_REGEX_TIMEOUT_MS))
        negatives = (rule.get("negative_examples") or []) if rtype == "custom" else []
        hit = _scan(pattern, text[:MAX_TEST_TEXT], fl, timeout, negatives)
        if not hit:
            return None
        (start, end), count = hit
        return {"matched": True, "match_count": count,
                "why": "regex cocok di offset %d: %s" % (start, _preview(text, start, end)),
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
        failed = None
        for pat in patterns:
            try:
                if _safe_search(pat, text, _regex_flags(["i", "m"]), _time_left(ctx, 250)):
                    return {"matched": True, "match_count": 1,
                            "why": "label klasifikasi terdeteksi: %s" % label,
                            "evidence": "classification:%s" % label}
            except (re.error, RuleTimeout) as exc:
                failed = exc  # another pattern of this rule may still match
        if failed:
            raise failed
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
            hits.append(_playbook_hit(playbook, rule, hit))
    return hits


def _playbook_hit(playbook: dict, rule: dict, hit: dict) -> dict:
    return {
        **hit,
        "playbook_id": playbook.get("id"),
        "playbook_name": playbook.get("name"),
        "playbook_version": playbook.get("version") or playbook.get("current_version"),
        "playbook_label": playbook.get("label") or "",
        "playbook_mode": playbook.get("mode") or "warn",
        "rule_id": rule.get("id"),
        "rule_name": rule.get("name"),
        "rule_type": rule.get("rule_type"),
    }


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
            "note,schema_version,rules_sha256,snapshot_json,name,label,mode) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (pid, 1, "draft", actor, now, _text(payload.get("note"), "catatan", 500),
             SCHEMA_VERSION, _sha(rules), _snapshot(rules), name, label, mode))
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
    with events.db(write=True) as c:
        latest = c.execute("SELECT COALESCE(MAX(version),0) FROM playbook_versions "
                           "WHERE playbook_id=?", (pid,)).fetchone()[0]
        version = int(latest) + 1
        now = _now()
        cur = c.execute(
            "INSERT INTO playbook_versions(playbook_id,version,status,created_by,created_at,"
            "note,schema_version,rules_sha256,snapshot_json,name,label,mode) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (pid, version, "draft", actor, now, _text(payload.get("note"), "catatan", 500),
             SCHEMA_VERSION, _sha(rules), _snapshot(rules), name, label, mode))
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


_RULE_FIELDS = ("rule_type", "name", "description", "config", "positive_examples",
                "negative_examples", "enabled")
_SIGNED = "v2:"


def _signed_text(pid: int, version: int, values: dict, rules: list[dict]) -> str:
    """Everything an agent enforces, exactly as it is stored."""
    return _canon({"playbook_id": pid, "version": version,
                   **{k: values.get(k) for k in _VERSIONED},
                   "rules": [{k: r.get(k) for k in _RULE_FIELDS} for r in rules]})


def _untouched(ver: dict, rules: list[dict]) -> bool:
    """P10: the rows are still what somebody activated. Without the cryptography
    package nothing can be signed, and no agent gets rules either."""
    sig = str(ver.get("signature") or "")
    return not _HAVE_CRYPTO or (sig.startswith(_SIGNED) and verify_bytes(
        _signed_text(ver["playbook_id"], ver["version"], ver, rules), sig[len(_SIGNED):]))


def _upgrade_signatures() -> None:
    """Versions activated before CAKRA-24 have a signature over the rules only. When
    that one is correct, sign again in the new form."""
    if not _HAVE_CRYPTO:
        return
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM playbook_versions WHERE status='active' "
            "AND COALESCE(signature,'') NOT LIKE 'v2:%'")]
    for ver in rows:
        rules = _rules_rows(ver["id"])
        plain = [{k: r.get(k) for k in _RULE_FIELDS} for r in rules]
        if not verify_bytes(_canon({"playbook_id": ver["playbook_id"], "version": ver["version"],
                                    "rules": plain}), str(ver.get("signature") or "")):
            continue  # active_playbooks reports it
        sig = _SIGNED + sign_bytes(_signed_text(ver["playbook_id"], ver["version"], ver, rules))
        with events.db() as c:
            c.execute("UPDATE playbook_versions SET signature=? WHERE id=?", (sig, ver["id"]))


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
    values = {k: ver[k] if ver.get(k) is not None else pb[k] for k in _VERSIONED}
    sig = _SIGNED + sign_bytes(_signed_text(pid, int(ver["version"]), values, rules))
    now = _now()
    with events.db() as c:
        c.execute("UPDATE playbook_versions SET status='archived' WHERE playbook_id=? AND status='active'", (pid,))
        c.execute("UPDATE playbook_versions SET status='active', signature=?, rules_sha256=?, "
                  "name=?, label=?, mode=? WHERE id=?",
                  (sig, _sha(normalized), *(values[k] for k in _VERSIONED), ver["id"]))
        c.execute("UPDATE playbooks SET status='active', current_version=?, updated_by=?, "
                  "updated_at=?, name=COALESCE(?,name), label=COALESCE(?,label), "
                  "mode=COALESCE(?,mode) WHERE id=?",
                  (ver["version"], actor, now, *(ver.get(k) for k in _VERSIONED), pid))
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
    with events.db(write=True) as c:
        latest = c.execute("SELECT COALESCE(MAX(version),0) FROM playbook_versions "
                           "WHERE playbook_id=?", (pid,)).fetchone()[0]
        version = int(latest) + 1
        now = _now()
        cur = c.execute(
            "INSERT INTO playbook_versions(playbook_id,version,status,created_by,created_at,"
            "note,schema_version,rules_sha256,snapshot_json,name,label,mode) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (pid, version, "draft", actor, now, "rollback dari v%d" % target["version"],
             SCHEMA_VERSION, _sha(rules), target.get("snapshot_json") or _snapshot(rules),
             *(target.get(k) if target.get(k) is not None else pb[k] for k in _VERSIONED)))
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
        return [dict(r) for r in c.execute(
            """SELECT p.*, COALESCE(v.status,'draft') AS version_status,
                 (SELECT COUNT(*) FROM playbook_rules r WHERE r.version_id=v.id) AS rule_count,
                 a.version AS active_version,
                 CASE WHEN a.id IS NULL THEN NULL
                      ELSE COALESCE(NULLIF(a.mode,''),p.mode) END AS active_mode
               FROM (SELECT * FROM playbooks%s ORDER BY id DESC LIMIT 200) p
               LEFT JOIN playbook_versions v ON v.playbook_id=p.id AND v.version=COALESCE(
                 NULLIF(p.current_version,0),
                 (SELECT MAX(version) FROM playbook_versions WHERE playbook_id=p.id))
               LEFT JOIN playbook_versions a ON p.status='active' AND a.playbook_id=p.id
                 AND a.version=(SELECT MAX(version) FROM playbook_versions
                                WHERE playbook_id=p.id AND status='active')
               ORDER BY p.id DESC""" % where, args).fetchall()]


def get_playbook(pid: int, version: int | None = None, tenant: str | None = None) -> dict:
    pb = _playbook_row(pid, tenant)
    if not pb:
        raise RuleError("playbook tidak ditemukan")
    return _hydrate(pid, version)


def active_playbooks(tenant: str = "default") -> list[dict]:
    """What is enforced: the activated version, not a newer draft."""
    with events.db() as c:
        books = {r["id"]: dict(r) for r in c.execute(
            "SELECT * FROM playbooks WHERE tenant_id=? AND status='active' ORDER BY id ASC",
            (tenant,)).fetchall()}
        live = {r["playbook_id"]: dict(r) for r in c.execute(  # the last one is the newest
            "SELECT id,playbook_id,version,status,name,label,mode,signature FROM playbook_versions "
            "WHERE status='active' AND playbook_id IN (SELECT value FROM json_each(?)) "
            "ORDER BY version ASC", (json.dumps(list(books)),)).fetchall()}
        rules: dict[int, list] = {v["id"]: [] for v in live.values()}
        for r in c.execute("SELECT * FROM playbook_rules WHERE version_id IN "
                           "(SELECT value FROM json_each(?)) ORDER BY id ASC",
                           (json.dumps(list(rules)),)).fetchall():
            rules[r["version_id"]].append(_parse_rule(dict(r)))
    out = []
    for pid, pb in books.items():
        ver = live.get(pid)
        if ver and not _untouched(ver, rules[ver["id"]]):
            _report_changed(pid, ver)
        elif ver:
            pb.update({k: ver[k] for k in _VERSIONED if ver[k] is not None})
            pb.update(active_version=ver["version"], version=ver["version"], version_id=ver["id"],
                      version_status=ver["status"], rules=rules[ver["id"]],
                      rule_count=len(rules[ver["id"]]))
            out.append(pb)
    return out


_changed: dict[int, float] = {}  # version id -> last report


def _report_changed(pid: int, ver: dict) -> None:
    """Not enforced until somebody activates it again. Agents ask every few minutes,
    so this is written once an hour."""
    now = time.time()
    if now - _changed.get(ver["id"], 0) < 3600:
        return
    _changed[ver["id"]] = now
    obs.log(_log, "playbook_signature_invalid", level="error", playbook_id=pid)
    _audit("system", "PLAYBOOK_SIGNATURE_INVALID", {"playbook_id": pid, "version": ver["version"]})


def history(pid: int, tenant: str | None = None) -> list[dict]:
    if not _playbook_row(pid, tenant):
        raise RuleError("playbook tidak ditemukan")
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT v.*, (SELECT COUNT(*) FROM playbook_rules r WHERE r.version_id=v.id) "
            "AS rule_count FROM playbook_versions v WHERE playbook_id=? ORDER BY version DESC",
            (pid,)).fetchall()]
    for r in rows:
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
                  tenant: str | None = None, deadline: float | None = None) -> dict:
    pb = get_playbook(pid, version, tenant)
    ctx = {"text": (text or "")[:MAX_TEST_TEXT], "filename": filename, "path": path,
           "sha256": sha256, "size": size,
           "deadline": deadline or time.monotonic() + TEST_BUDGET_S}
    in_scope = _playbook_scope_ok(pb["rules"], path)
    hits = []
    rule_results = []
    for r in pb["rules"]:
        if r["rule_type"] == "folder_scope":
            rule_results.append({"rule_id": r["id"], "rule_name": r["name"],
                                 "rule_type": r["rule_type"], "matched": _path_in_scope(path, r["config"].get("paths") or []),
                                 "why": "path scope"})
            continue
        error = ""
        try:
            h = _eval_rule(r, ctx)
        except (re.error, RuleTimeout) as exc:  # say so: "no match" would be wrong
            h, error = None, str(exc)
        if h and in_scope:
            hits.append(_playbook_hit(pb, r, h))
        rule_results.append({
            "rule_id": r["id"], "rule_name": r["name"], "rule_type": r["rule_type"],
            "matched": bool(h), "why": (h or {}).get("why", "") or error, "error": error,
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
    deadline = time.monotonic() + TEST_BUDGET_S
    for pb in active_playbooks(tenant):
        r = test_playbook(pb["id"], text, filename, path, sha256, size,
                          version=pb["version"], tenant=tenant, deadline=deadline)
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
    return fingerprint_file(io.BytesIO(data), filename)


class StreamFingerprint:
    """CAKRA-84 (N8): hash an upload while it streams in. Nothing touches the disk;
    the route feeds request.stream() chunks here instead of a multipart temp file."""

    def __init__(self, filename: str = ""):
        self.filename = _text(filename, "filename", 240)
        self.digest, self.size = hashlib.sha256(), 0

    def feed(self, chunk: bytes) -> None:
        self.size += len(chunk)
        if self.size > MAX_FINGERPRINT:
            raise RuleError("file contoh maksimal 64 MB")
        self.digest.update(chunk)

    def finish(self) -> dict:
        return {"sha256": self.digest.hexdigest(), "size": self.size, "filename": self.filename,
                "stored": False, "note": "file asli tidak disimpan"}


def fingerprint_file(fh, filename: str = "") -> dict:
    """Hash in pieces; the file is never held in memory as a whole."""
    digest, size = hashlib.sha256(), 0
    while chunk := fh.read(1024 * 1024):
        size += len(chunk)
        if size > MAX_FINGERPRINT:
            raise RuleError("file contoh maksimal 64 MB")
        digest.update(chunk)
    return {"sha256": digest.hexdigest(), "size": size,
            "filename": _text(filename, "filename", 240),
            "stored": False, "note": "file asli tidak disimpan"}


# ── protected documents (CAKRA-80) ──────────────────────────────────────────
# Pengaturan > Kebijakan > "Dokumen dilindungi": an uploaded document becomes a
# fingerprint rule (SHA-256 only, the file is not kept) in one playbook of the
# tenant, activated right away so agents pull it with the signed payload.
PROTECTED_NAME = "Dokumen dilindungi"
PROTECTED_LABEL = "RAHASIA"


def _rule_input(r: dict) -> dict:
    return {k: r.get(k) for k in _RULE_FIELDS}


def protected_docs(tenant: str = "default") -> list[dict]:
    """Every fingerprint rule of the tenant's playbooks that are not archived."""
    out = []
    for pb in list_playbooks(tenant, include_archived=False):
        book = _hydrate(int(pb["id"]))
        for r in book["rules"]:
            if r.get("rule_type") != "fingerprint":
                continue
            cfg = r.get("config") or {}
            out.append({"sha256": cfg.get("sha256", ""), "size": int(cfg.get("size") or 0),
                        "filename": cfg.get("filename") or "", "name": r.get("name") or "",
                        "added_at": r.get("created_at"), "playbook_id": book["id"],
                        "playbook": book["name"], "active": book["status"] == "active"})
    return out


def add_protected_doc(fp: dict, actor: str, tenant: str = "default") -> dict:
    """`fp` is what fingerprint_file returned for the uploaded document."""
    sha = str(fp.get("sha256") or "").lower()
    if any(d["sha256"] == sha for d in protected_docs(tenant)):
        raise RuleError("dokumen ini sudah dilindungi")
    filename = str(fp.get("filename") or "")[:240]
    rule = {"rule_type": "fingerprint", "name": ("Dokumen: " + (filename or sha[:12]))[:120],
            "config": {"sha256": sha, "size": int(fp.get("size") or 0), "filename": filename},
            "enabled": True}
    with events.db() as c:
        row = c.execute("SELECT id FROM playbooks WHERE tenant_id=? AND name=? AND "
                        "status!='archived' ORDER BY id DESC LIMIT 1",
                        (tenant, PROTECTED_NAME)).fetchone()
    if row:
        book = add_rule(int(row["id"]), rule, actor, tenant)
    else:
        book = create_playbook({"name": PROTECTED_NAME, "label": PROTECTED_LABEL, "mode": "warn",
                                "description": "Dokumen yang diunggah di Pengaturan > Kebijakan.",
                                "note": "dokumen dilindungi", "rules": [rule]}, actor, tenant)
    activate(int(book["id"]), int(book["current_version"]), actor, "dokumen dilindungi", tenant)
    return {"ok": True, "sha256": sha, "filename": filename, "size": rule["config"]["size"],
            "playbook_id": int(book["id"])}


def remove_protected_doc(sha256: str, playbook_id: int, actor: str,
                         tenant: str = "default") -> dict:
    pb = _playbook_row(int(playbook_id), tenant)
    if not pb or pb["status"] == "archived":
        raise RuleError("playbook tidak ditemukan")
    sha = str(sha256 or "").strip().lower()
    rules = _hydrate(int(playbook_id))["rules"]
    keep = [_rule_input(r) for r in rules
            if not (r.get("rule_type") == "fingerprint" and (r.get("config") or {}).get("sha256") == sha)]
    if len(keep) == len(rules):
        raise RuleError("dokumen tidak ditemukan")
    if not keep:  # a playbook without rules cannot be active: stop it
        archive(int(playbook_id), actor, tenant)
        return {"ok": True, "removed": sha, "archived": True}
    book = update_playbook(int(playbook_id), {"rules": keep, "note": "dokumen dilepas"}, actor, tenant)
    if pb["status"] == "active":
        activate(int(playbook_id), int(book["current_version"]), actor, "dokumen dilepas", tenant)
    return {"ok": True, "removed": sha, "archived": False}


# ── signed agent payload ────────────────────────────────────────────────────
def _passphrase() -> bytes | None:
    return os.environ.get("PLAYBOOK_KEY_PASSPHRASE", "").encode() or None


def _write_private_key(key) -> None:
    secret = _passphrase()
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(secret) if secret else serialization.NoEncryption())
    tmp = KEY_PATH.with_suffix(".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, KEY_PATH)


def _load_private_key():
    """PLAYBOOK_KEY_PASSPHRASE encrypts the key file; an existing plain file is
    encrypted at the next start. Agents pin the key (key_fingerprint), so after a new
    key every agent must be installed again and every playbook activated again."""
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
            raw = KEY_PATH.read_bytes()
            locked = b"ENCRYPTED" in raw[:64]
            if locked and not _passphrase():
                raise RuleError("PLAYBOOK_KEY_PASSPHRASE belum diisi")
            _private_key = serialization.load_pem_private_key(
                raw, password=_passphrase() if locked else None)
            if _passphrase() and not locked:
                _write_private_key(_private_key)
        else:
            _private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            _write_private_key(_private_key)
        return _private_key


def public_key() -> dict:
    key = _load_private_key()
    nums = key.public_key().public_numbers()
    n = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")
    e = nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")
    return {"alg": "RS256", "n": base64.b64encode(n).decode(),
            "e": base64.b64encode(e).decode()}


def key_fingerprint() -> str:
    """What an agent pins (playbook_key_sha256 in its config)."""
    key = public_key()
    return hashlib.sha256(("%s.%s" % (key["n"], key["e"])).encode()).hexdigest()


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


def build_payload(tenant: str = "default", on: bool = True) -> dict:
    """on=False is the signed way to say "no rules": agents since 1.0.7 ignore
    an unsigned empty answer, anyone in between could send that.

    While nothing changes the same signed bytes are returned, under the same
    playbook_version. They are signed again once an hour only because agents
    refuse a payload whose generated_at is more than 24 hours from their clock."""
    with _payload_lock:  # also keeps generated_at in order: agents refuse older ones
        return dict(_signed_payload(tenant, on))


def _signed_payload(tenant: str, on: bool) -> dict:
    pbs = []
    for pb in active_playbooks(tenant) if on else []:
        rules = [{
            "id": r["id"], "rule_type": r["rule_type"], "name": r["name"],
            "description": r.get("description", ""), "config": r["config"],
            "positive_examples": r.get("positive_examples") or [],
            # Agents drop every hit of a document that contains one of these
            # (P7). They are checked when the rule is saved, so send none.
            "negative_examples": [],
            "enabled": bool(r.get("enabled", True)),
        } for r in pb["rules"]]
        pbs.append({"id": pb["id"], "name": pb["name"], "label": pb.get("label", ""),
                    "mode": pb.get("mode", "warn"), "version": pb["version"],
                    "rules": rules})
    body = {"schema": SCHEMA_VERSION, "tenant": tenant, "enabled": on, "playbooks": pbs}
    version, key_id, now = _sha(body)[:16], key_fingerprint(), time.time()
    last = _payloads.get(tenant)
    if last and -300 <= now - last["stamp"] < PAYLOAD_REFRESH_S:
        out = last["out"]
        if (out["playbook_version"], out["playbook_key_sha256"]) == (version, key_id):
            return out
        now = max(now, last["stamp"])  # small clock correction: never older than before
    raw = _canon({**body, "generated_at": now}).encode("utf-8")
    out = {
        "playbook_version": version,
        "playbook_payload": base64.b64encode(raw).decode(),
        "playbook_signature": sign_bytes(raw),
        "playbook_pubkey": public_key(),
        "playbook_key_sha256": key_id,
        "playbook_count": len(pbs),
    }
    _payloads[tenant] = {"stamp": now, "out": out}
    return out


def agent_payload(tenant: str = "default") -> dict:
    try:
        return build_payload(tenant, enabled())
    except Exception as exc:
        obs.log(_log, "agent_payload_failed", level="error", error=str(exc))
        return {"playbook_version": "0", "playbook_payload": "",
                "playbook_signature": "", "playbook_pubkey": {}, "playbook_count": 0}
