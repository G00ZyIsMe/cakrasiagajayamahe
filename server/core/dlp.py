"""DLP v2 — konektor Email & Web/CASB, normalisasi, anti-false-positive,
klasifikasi label, dan feedback loop suppression.

Alur: log gateway (JSON/CEF/syslog kv) → normalisasi → filter & dedup →
SIEM (type dlp_email / dlp_web) → rule DLP → SOAR → tindakan.

Kontrol false-positive (berlapis, bukan afterthought):
  1. Hanya policy-hit / aksi block|quarantine|report yang diindeks.
  2. Fingerprint unik per (channel, user, policy, message-id/URL, jendela 6 jam).
  3. Suppression eksplisit: user, sender_domain, recipient_domain, url_domain,
     policy, atau pola substring — dicek sebelum event masuk SIEM.
  4. Skor risiko berbasis sinyal kuat: eksternal + label sensitif + aksi gateway.
  5. Rule SIEM hanya menembak bila sinyal kuat (lihat detect._rule_dlp_*).
  6. Tombol "false positive" pada detection membuat suppression otomatis dari
     bukti (pengirim/policy), sehingga kejadian serupa tidak mengulang alert.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import threading
import time
from datetime import datetime, timezone

from . import (detect, dlp_agent_verdict, dlp_encrypt, dlp_flow, dlp_malware, dlp_playbooks, dlp_device_policy, dlp_policy, dlp_token_bind, dlp_watermark, events, siem,
               tenancy)

CHANNELS = ("email", "web", "endpoint")
# CAKRA-48: new ingest tokens are for Windows PCs only (DLP agent, browser
# extension). Tokens of other channels made before keep working.
NEW_TOKEN_CHANNELS = ("endpoint", "web")
SOURCE_KIND = {"email": "dlp-email", "web": "dlp-web", "endpoint": "dlp-endpoint"}

# Endpoint DLP (Windows agent). Kanal ini sengaja punya gerbang presisi tinggi:
# event hanya diterima bila ada validator kuat (NIK/Luhn/API key/private key),
# label klasifikasi eksplisit, atau verdict block/quarantine. Keyword saja = buang.
# CAKRA-67: "chatapp" = desktop chat apps (WhatsApp Desktop, Zoom).
ENDPOINT_DESTINATIONS = ("removable", "network", "cloud", "print", "clipboard", "local",
                         "chatapp")
ENDPOINT_DEST_RISK = {
    "removable": 25, "network": 20, "cloud": 20, "print": 15,
    "clipboard": 10, "local": 0, "chatapp": 20,
}
ENDPOINT_CONF_MIN = 0.85
ENDPOINT_CONF_BLOCK = 0.95

# CAKRA-39: fields of the gated pipeline (agent 2.6.0, pipeline_version "2"). All
# optional; a malformed value is dropped, the event itself is still judged as before.
ACTIVITIES = ("clipboard", "removable", "print", "cloud", "network", "local",
              "upload", "download", "chatapp")
REASON_CODE = re.compile(r"^[A-Z0-9_]{1,32}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_DATA_CLASS = re.compile(r"^[A-Za-z0-9_.:-]{1,40}$")
_PIPELINE = re.compile(r"^[0-9]{1,3}$")
_STAT_EXT = re.compile(r"^\.[a-z0-9]{1,10}$")
MAX_REASON_CODES = 16           # per event or sample
STATS_MAX_CODES = 64            # distinct reasons in one decision_stats
STATS_MAX_SAMPLES = 20
STATS_MAX_COUNT = 10_000_000
STATS_MAX_TOTAL = 20_000_000   # CAKRA-40 M5: sum of all counts of one window
STATS_MAX_ROWS_HOST = 3000     # windows kept per (tenant, host); an hourly agent needs ~2200
STATS_MAX_HOSTS = 2000         # distinct hosts with stats per tenant
STATS_MAX_WINDOW = 7 * 86400
EVENT_ID_DAYS = 90              # how long a repeat of the same event_id is recognised
STATS_KEEP_DAYS = 90
REASON_PERIODS = {"24h": 86400, "7d": 7 * 86400}

# Label klasifikasi yang dianggap sensitif bila keluar dari perimeter.
DEFAULT_SENSITIVE = (
    "secret,top secret,restricted,confidential,sensitive,pii,personal data,"
    "pci,phi,financial,credential,internal-only,internal only,rahasia,terbatas"
)
DEFAULT_INTERNAL_DOMAINS = ""
MODES = ("detect", "prevent")
DEFAULT_MODE = "detect"
DEFAULT_INGEST_RPM = 600
DEFAULT_INGEST_EVENTS_PM = 20000
INGEST_BATCH_CAP = 2000
# Ingest token lifetime. It slides: a token still in use is renewed to a full
# lifetime once less than a third is left, so only idle tokens expire.
TOKEN_TTL_DAYS = 90
# Accepted range for the ingest rate limits. A limit close to zero would
# silently stop every agent, an unbounded one disables the protection.
RATE_LIMIT_BOUNDS = {"ingest_rpm": (30, 100_000),
                     "ingest_events_pm": (1_000, 5_000_000)}
DEFAULT_TUNING = {
    "email_risk_min": 75,
    "email_require_high": 1,
    "web_risk_min": 70,
    "endpoint_risk_min": 80,
    "endpoint_confidence_min": 85,
    "volume_hits": 3,
    "volume_window": 600,
    "volume_policies": 2,
    "dspm_risk_min": 90,
}

_SEV_MAP = {
    "critical": "critical", "crit": "critical", "very high": "critical",
    "high": "high", "major": "high",
    "medium": "medium", "moderate": "medium", "med": "medium",
    "low": "low", "minor": "low", "info": "info", "informational": "info",
}
_SEV_SCORE = {"critical": 95, "high": 80, "medium": 55, "low": 25, "info": 10}
_ACTIONS_BLOCK = {"block", "blocked", "quarantine", "quarantined", "reject",
                  "rejected", "deny", "denied", "drop", "dropped", "report",
                  "reported", "hold", "held"}
_ACTION_ALIASES = {
    "allow": "allow", "allowed": "allow", "deliver": "allow", "delivered": "allow",
    "pass": "allow", "permit": "allow", "clean": "allow",
    "block": "block", "blocked": "block", "deny": "block", "denied": "block",
    "reject": "block", "rejected": "block", "drop": "block", "dropped": "block",
    "quarantine": "quarantine", "quarantined": "quarantine", "hold": "quarantine",
    "held": "quarantine", "report": "report", "reported": "report",
    "encrypt": "encrypt", "encrypted": "encrypt",   # CAKRA-81: file replaced by .cakra
    "notify": "report", "alert": "report",
}


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS dlp_settings(
              key TEXT PRIMARY KEY, value TEXT, updated REAL);
            CREATE TABLE IF NOT EXISTS dlp_seen(
              fp TEXT PRIMARY KEY, ts REAL);
            CREATE TABLE IF NOT EXISTS dlp_suppressions(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT,
              value TEXT, policy TEXT, note TEXT, created_by TEXT);
            CREATE TABLE IF NOT EXISTS dlp_labels(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, entity TEXT,
              label TEXT, source TEXT, detection_id INTEGER, actor TEXT);
            CREATE TABLE IF NOT EXISTS dlp_actions(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT,
              entity TEXT, message_id TEXT, status TEXT, detail TEXT, actor TEXT);
            CREATE TABLE IF NOT EXISTS dlp_spool(
              path TEXT PRIMARY KEY, offset INTEGER, updated REAL, inode TEXT, tail TEXT);
            CREATE TABLE IF NOT EXISTS dlp_ingest_tokens(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, name TEXT,
              channel TEXT, token_hash TEXT UNIQUE, tenant_id TEXT NOT NULL DEFAULT 'default',
              enabled INTEGER DEFAULT 1, note TEXT, created_by TEXT, last_used REAL);
            CREATE TABLE IF NOT EXISTS dlp_event_ids(
              tenant_id TEXT NOT NULL, event_id TEXT NOT NULL, ts REAL,
              PRIMARY KEY(tenant_id, event_id));
            CREATE TABLE IF NOT EXISTS dlp_decision_stats(
              id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL,
              host TEXT NOT NULL, window_start REAL NOT NULL, window_end REAL NOT NULL,
              counts_json TEXT NOT NULL, samples_json TEXT, received REAL);
            """
        )
        for tbl in ("dlp_suppressions", "dlp_labels", "dlp_actions", "dlp_seen"):
            tenancy.ensure_column(c, tbl)
        have = {r["name"] for r in c.execute("PRAGMA table_info(dlp_spool)").fetchall()}
        for col in ("inode", "tail"):
            if col not in have:
                c.execute("ALTER TABLE dlp_spool ADD COLUMN %s TEXT" % col)
        c.execute("CREATE INDEX IF NOT EXISTS idx_dlp_actions_ts ON dlp_actions(ts)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_dlp_actions_tenant ON dlp_actions(tenant_id, id)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_dlp_tokens_tenant ON dlp_ingest_tokens(tenant_id)")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_dlp_decision_stats ON "
                  "dlp_decision_stats(tenant_id, host, window_start, window_end)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_dlp_decision_stats_end ON "
                  "dlp_decision_stats(tenant_id, window_end)")
    dlp_policy.init_db()
    dlp_encrypt.init_db()   # CAKRA-81
    dlp_device_policy.init_db()  # CAKRA-63
    dlp_malware.init_db()  # CAKRA-79
    dlp_watermark.init_db()  # CAKRA-68
    from . import dlp_uninstall
    dlp_uninstall.init_db()  # CAKRA-66
    from . import dlp_enroll
    dlp_enroll.init_db()  # CAKRA-91: enrollment codes
    _cleanup_seen()
    _migrate_token_expiry()
    with events.db() as c:
        upgraded = _table_exists(c, "siem_events")
    if upgraded and not _get("flow_backfill"):
        dlp_flow.backfill(settings())
        set_setting("flow_backfill", "1", "system")


def _migrate_token_expiry() -> None:
    """Add expires_at / ttl_days. Existing tokens get a full lifetime from now,
    so an upgrade never locks out agents whose token is older than the TTL."""
    with events.db() as c:
        cols = [r["name"] for r in c.execute("PRAGMA table_info(dlp_ingest_tokens)")]
        if "expires_at" not in cols:
            c.execute("ALTER TABLE dlp_ingest_tokens ADD COLUMN expires_at REAL")
        if "ttl_days" not in cols:
            c.execute("ALTER TABLE dlp_ingest_tokens ADD COLUMN ttl_days INTEGER "
                      "NOT NULL DEFAULT %d" % TOKEN_TTL_DAYS)
        c.execute("UPDATE dlp_ingest_tokens SET expires_at=?+ttl_days*86400 "
                  "WHERE expires_at IS NULL", (time.time(),))
        dlp_token_bind.migrate(c)  # CAKRA-53: one token per PC; old ones become "shared"


def _cleanup_seen() -> None:
    now = time.time()
    with events.db() as c:
        c.execute("DELETE FROM dlp_seen WHERE ts<?", (now - 7 * 86400,))
        c.execute("DELETE FROM dlp_event_ids WHERE ts<?", (now - EVENT_ID_DAYS * 86400,))
        c.execute("DELETE FROM dlp_decision_stats WHERE window_end<?",
                  (now - STATS_KEEP_DAYS * 86400,))


# ── settings ───────────────────────────────────────────────────────────────
def _all_settings() -> dict[str, str]:
    """All rows of dlp_settings in ONE query (a handful of keys). settings() used
    to open ~14 connections per call, and ingest called it per event."""
    with events.db() as c:
        return {str(r["key"]): r["value"] for r in
                c.execute("SELECT key, value FROM dlp_settings").fetchall()}


def _get(key: str, default: str = "", snap: dict | None = None) -> str:
    if snap is None:
        snap = _all_settings()
    v = snap.get(key)
    return str(v) if v is not None else default


def set_setting(key: str, value: str, actor: str = "operator") -> dict:
    with events.db() as c:
        c.execute(
            "INSERT INTO dlp_settings(key,value,updated) VALUES(?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated",
            (str(key)[:64], str(value)[:4000], time.time()))
    _RL_CONF.clear()
    events.audit(actor, "DLP_SETTING", "%s" % key)
    return {"ok": True}


def _get_int(key: str, default: int, snap: dict | None = None) -> int:
    try:
        return int(float(_get(key, str(default), snap)))
    except (TypeError, ValueError):
        return int(default)


def mode(snap: dict | None = None) -> str:
    val = _get("mode", DEFAULT_MODE, snap).strip().lower()
    return val if val in MODES else DEFAULT_MODE


def tuning(snap: dict | None = None) -> dict:
    if snap is None:
        snap = _all_settings()
    out = {}
    for key, default in DEFAULT_TUNING.items():
        out[key] = _get_int(key, default, snap)
    out["email_require_high"] = 1 if out["email_require_high"] else 0
    return out


def settings() -> dict:
    snap = _all_settings()
    internal = _split(_get("internal_domains", DEFAULT_INTERNAL_DOMAINS, snap))
    return {
        "mode": mode(snap),
        "internal_domains": internal,
        "internal_domains_example": [d for d in internal if d in dlp_flow.EXAMPLE_DOMAINS],
        "sensitive_labels": _split(_get("sensitive_labels", DEFAULT_SENSITIVE, snap)),
        "ingest_rpm": _get_int("ingest_rpm", DEFAULT_INGEST_RPM, snap),
        "ingest_events_pm": _get_int("ingest_events_pm", DEFAULT_INGEST_EVENTS_PM, snap),
        "tuning": tuning(snap),
    }


def set_mode(value: str, actor: str = "operator") -> dict:
    val = str(value or "").strip().lower()
    if val not in MODES:
        raise ValueError("mode harus detect atau prevent")
    return set_setting("mode", val, actor)


def set_tuning(values: dict, actor: str = "operator") -> dict:
    allowed = set(DEFAULT_TUNING)
    for key, val in (values or {}).items():
        if key not in allowed:
            continue
        try:
            n = int(float(val))
        except (TypeError, ValueError):
            continue
        if key in ("email_require_high",):
            n = 1 if n else 0
        if key == "volume_window":
            n = min(n, detect.MAX_VOLUME_WINDOW)
        if n < 0:
            continue
        set_setting(key, str(n), actor)
    return {"ok": True, "tuning": tuning()}

def _domains(raw) -> list[str]:
    """Checked list of mail domains. A wrong entry is refused, not silently changed:
    "budi@contoh.id" used to become "budicontoh.id"."""
    items = raw if isinstance(raw, (list, tuple)) else str(raw or "").split(",")
    out: list[str] = []
    for item in items:
        dom = str(item).strip().lower().removeprefix("@")
        if not dom or dom in out:
            continue
        if len(dom) > 253 or not re.fullmatch(
                r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", dom):
            raise ValueError("domain tidak valid: %s" % dom[:80])
        out.append(dom)
    if len(out) > 64 or len(",".join(out)) > 4000:
        raise ValueError("maksimal 64 domain internal")
    return out


def set_general_settings(values: dict, actor: str = "operator") -> dict:
    """Ubah setting non-tuning (internal_domains, sensitive_labels, rate limit)."""
    out: dict = {}
    if not isinstance(values, dict):
        return {"ok": True, "settings": settings()}
    # Validate first so a rejected limit does not leave a half-applied change.
    limits: dict[str, int] = {}
    for key, (low, high) in RATE_LIMIT_BOUNDS.items():
        if values.get(key) is None:
            continue
        try:
            n = int(float(values[key]))
        except (TypeError, ValueError, OverflowError):
            raise ValueError("%s harus angka" % key)
        if not low <= n <= high:
            raise ValueError("%s harus antara %d dan %d" % (key, low, high))
        limits[key] = n
    domains = _domains(values["internal_domains"]) if "internal_domains" in values else None
    if domains is not None:
        items = domains
        set_setting("internal_domains", ",".join(items), actor)
        out["internal_domains"] = items
    if "sensitive_labels" in values:
        raw = values.get("sensitive_labels")
        items = raw if isinstance(raw, (list, tuple)) else _split(str(raw or ""))
        items = [str(x).strip().lower()[:64] for x in items if str(x).strip()][:64]
        set_setting("sensitive_labels", ",".join(items), actor)
        out["sensitive_labels"] = items
    for key, n in limits.items():
        set_setting(key, str(n), actor)
        out[key] = n
    return {"ok": True, "changed": out, "settings": settings()}


def _split(raw: str) -> list[str]:
    return [x.strip().lower() for x in str(raw or "").split(",") if x.strip()]


# ── normalisasi ────────────────────────────────────────────────────────────
def _first(ev: dict, *keys):
    for k in keys:
        v = ev.get(k)
        if v not in (None, "", []):
            return v
    return None


def _domain(addr: str) -> str:
    addr = str(addr or "").strip().lower()
    if not addr:
        return ""
    if addr.startswith("\\\\"):
        parts = [p for p in addr.split("\\") if p]
        return parts[0] if parts else ""
    if "@" in addr:
        return addr.rsplit("@", 1)[1].strip("> ")
    m = re.search(r"https?://([^/\s:]+)", addr)
    if m:
        return m.group(1).lower()
    return ""


def _severity(raw) -> str:
    s = str(raw or "").strip().lower()
    if s in _SEV_MAP:
        return _SEV_MAP[s]
    try:
        n = float(s)
        if n >= 9:
            return "critical"
        if n >= 7:
            return "high"
        if n >= 4:
            return "medium"
        if n > 0:
            return "low"
    except (TypeError, ValueError):
        pass
    return "medium"


def _action(raw) -> str:
    s = str(raw or "").strip().lower()
    return _ACTION_ALIASES.get(s, s[:24] or "report")


def _label(raw) -> str:
    return str(raw or "").strip()[:80]


def _is_sensitive(label: str, conf: dict | None = None) -> bool:
    lab = str(label or "").strip().lower()
    if not lab:
        return False
    sensitive = (conf or settings())["sensitive_labels"]
    return any(tok and tok in lab for tok in sensitive)


def _external(sender: str, recipient: str, explicit, kind: str,
              conf: dict | None = None) -> bool:
    if explicit is not None:
        return bool(explicit)
    internal = set((conf or settings())["internal_domains"])
    rd = _domain(recipient)
    sd = _domain(sender)
    if kind == "web":
        return bool(rd) and rd not in internal
    if rd and sd:
        return rd != sd if not internal else rd not in internal
    if rd and internal:
        return rd not in internal
    return False


def _endpoint_validators(ev: dict) -> list[str]:
    raw = _first(ev, "validators", "validator", "match_types", "detectors") or []
    if isinstance(raw, str):
        raw = [x.strip() for x in raw.split(",") if x.strip()]
    if not isinstance(raw, (list, tuple)):
        raw = []
    return [str(x).strip()[:40].lower() for x in raw if str(x).strip()][:8]


def _codes(raw) -> list[str]:
    """Reason codes as sent; unknown codes are kept, malformed ones dropped."""
    if not isinstance(raw, (list, tuple)):
        return []
    out: list[str] = []
    for code in raw:
        if isinstance(code, str) and REASON_CODE.match(code) and code not in out:
            out.append(code)
        if len(out) >= MAX_REASON_CODES:
            break
    return out


def _unit(raw) -> float | None:
    """A score between 0 and 1, or None."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    n = float(raw)
    return round(n, 4) if math.isfinite(n) and 0.0 <= n <= 1.0 else None


def _pipeline_fields(ev: dict) -> dict:
    """CAKRA-39 event fields, checked one by one. Old agents send none of them."""
    out: dict = {}
    for key in ("event_id", "content_sha256"):
        v = ev.get(key)
        if isinstance(v, str) and _HEX64.match(v.strip().lower()):
            out[key] = v.strip().lower()
    v = ev.get("activity")
    if isinstance(v, str) and v.strip().lower() in ACTIVITIES:
        out["activity"] = v.strip().lower()
    score = _unit(ev.get("score"))
    if score is not None:
        out["score"] = score
    if ev.get("strength") in ("strong", "normal"):
        out["strength"] = ev["strength"]
    codes = _codes(ev.get("reason_codes"))
    if codes:
        out["reason_codes"] = codes
    checks = ev.get("checks")
    if isinstance(checks, dict):
        clean = {k: checks[k] for k in ("valid", "context", "not_sample")
                 if isinstance(checks.get(k), bool)}
        data = checks.get("data")
        if isinstance(data, str) and _DATA_CLASS.match(data.strip()):
            clean["data"] = data.strip()
        if clean:
            out["checks"] = clean
    v = ev.get("pipeline_version")
    if isinstance(v, int) and not isinstance(v, bool):
        v = str(v)
    if isinstance(v, str) and _PIPELINE.match(v.strip()):
        out["pipeline_version"] = v.strip()
    if isinstance(ev.get("audit"), bool):
        out["audit"] = ev["audit"]
    return out


def _passed_checks(fields: dict) -> bool:
    """Pipeline 2 emits only after its four checks; those count as a strong signal."""
    c = fields.get("checks") or {}
    return (fields.get("pipeline_version") not in (None, "", "1") and bool(c.get("data"))
            and c.get("valid") is True and c.get("context") is True
            and c.get("not_sample") is True)


# CAKRA-34: why an event was not stored, as returned to the sender
SKIP_REASONS = {
    "not_object": "event harus objek JSON",
    "channel_invalid": "channel tidak dikenal (email, web atau endpoint)",
    "no_policy": "policy kosong dan action bukan block/quarantine/encrypt/report",
    "endpoint_weak": ("bukan pelanggaran: tujuan tidak berisiko, atau tanpa validators "
                      "dan data_class tidak sensitif"),
    "confidence_low": "confidence di bawah %.2f tanpa playbook" % ENDPOINT_CONF_MIN,
    "unreadable": "event tidak dapat dibaca",
}
MAX_INGEST_NOTES = 50   # skipped / field_errors entries in one reply


def _drop(why: list | None, code: str) -> None:
    if why is not None:
        why.append(code)
    return None


def _normalize(channel: str, ev: dict, now: float,
               conf: dict | None = None, why: list | None = None,
               field_errors: list | None = None) -> dict | None:
    """`why` gets the SKIP_REASONS code when the event is dropped; `field_errors`
    gets (field, message) for optional fields that were sent but not kept."""
    if not isinstance(ev, dict):
        return _drop(why, "not_object")
    raw_channel = str(ev.get("channel") or "").strip().lower()
    if channel not in CHANNELS:
        # Channel tak valid: hormati deklarasi per-event bila valid,
        # selain itu dibuang daripada diam-diam dipetakan ke email.
        channel = raw_channel if raw_channel in CHANNELS else ""
        if not channel:
            return _drop(why, "channel_invalid")

    try:
        ts = float(_first(ev, "ts", "time", "timestamp", "@timestamp") or now)
        if ts > 1e12:
            ts /= 1000.0
    except (TypeError, ValueError):
        ts = now
        if field_errors is not None:
            field_errors.append(("ts", "bukan detik epoch; diganti waktu terima"))
    if not math.isfinite(ts):
        ts = now

    policy = str(_first(ev, "policy", "policy_name", "policyName", "rule",
                        "rule_name", "ruleName", "category") or "").strip()[:128]
    action = _action(_first(ev, "action", "verdict", "decision", "disposition"))
    severity = _severity(_first(ev, "severity", "priority", "level", "risk"))
    data_class = _label(_first(ev, "data_class", "dataClass", "classification",
                               "label", "sensitivity", "sensitivity_label",
                               "cs1", "cs1Label"))
    sender = str(_first(ev, "sender", "from", "sender_address",
                        "userPrincipalName", "user", "actor", "suser") or "").strip()[:256]
    recipient = _first(ev, "recipient", "recipients", "to",
                       "duser", "recipient_address")
    if channel != "endpoint":
        recipient = _first(ev, "recipient", "recipients", "to", "destination",
                           "duser", "recipient_address")
    all_recipients = recipient  # the stored list is cut, the direction needs them all
    if isinstance(recipient, (list, tuple)):
        recipient = ",".join(str(x) for x in recipient[:10])
    recipient = str(recipient or "").strip()[:512]
    message_id = str(_first(ev, "message_id", "messageId", "internetMessageId",
                            "msg_id", "mail_id") or "").strip().strip("<>")[:256]
    subject = str(_first(ev, "subject", "mail_subject", "msg") or "").strip()[:400]
    url = str(_first(ev, "url", "request", "destination_url", "dest_url",
                     "web_url", "requestURL") or "").strip()[:1024]
    host = str(_first(ev, "host", "device", "client_host", "dhost") or "").strip()[:128]
    src_ip = str(_first(ev, "src_ip", "src", "source_ip", "client_ip",
                        "sourceAddress") or "").strip()[:64]
    try:
        nbytes = int(float(_first(ev, "bytes", "size", "bytes_out",
                                  "total_bytes", "out") or 0))
    except (TypeError, ValueError):
        nbytes = 0
    explicit = _first(ev, "external", "is_external", "outside")
    if isinstance(explicit, str):
        explicit = explicit.strip().lower() in ("1", "true", "yes", "y")

    try:
        confidence = float(_first(ev, "confidence", "score", "match_score") or 0)
    except (TypeError, ValueError):
        confidence = 0.0
    if confidence > 1.0 and confidence <= 100.0:
        confidence /= 100.0
    # web: the browser extension checks the page text and attached files itself
    validators = _endpoint_validators(ev) if channel in ("endpoint", "web") else []
    destination = str(_first(ev, "destination", "dest", "target", "device",
                             "drive", "printer", "share") or "").strip()[:1024]
    pipe = _pipeline_fields(ev)
    declared = _first(ev, "destination_type", "dest_type", "device_type", "vector")
    if not declared and channel == "endpoint" and pipe.get("activity") in ENDPOINT_DESTINATIONS:
        declared = pipe["activity"]   # agent 2.6.0 names the activity, not the vector
    dest_type = str(declared or "local").strip().lower()[:24]
    known_dest = dest_type if declared and dest_type in ENDPOINT_DESTINATIONS else ""
    if dest_type not in ENDPOINT_DESTINATIONS:
        dest_type = "local"
    path = str(_first(ev, "path", "file_path", "file", "filename") or "").strip()[:1024]
    try:
        match_count = int(float(_first(ev, "match_count", "matches", "count") or 0))
    except (TypeError, ValueError):
        match_count = 0
    try:
        playbook_id = int(float(_first(ev, "playbook_id", "playbookId", "pb_id") or 0))
    except (TypeError, ValueError):
        playbook_id = 0
    playbook_name = str(_first(ev, "playbook_name", "playbookName", "pb_name") or "").strip()[:120]
    playbook_version = str(_first(ev, "playbook_version", "playbookVersion", "pb_version") or "").strip()[:32]
    playbook_rule = str(_first(ev, "playbook_rule", "playbookRule", "pb_rule") or "").strip()[:120]
    playbook_hit = playbook_id > 0 or bool(playbook_name and match_count)
    malware = dlp_malware.clean_event(ev) if channel == "endpoint" else None   # CAKRA-79
    # CAKRA-85: agent health (malware scan incomplete / stuck, watermark overlay gone):
    # a report from the agent itself, stored without content checks, never a block
    health = channel == "endpoint" and ev.get("kind") == "agent_health"
    if health:
        action = "report"

    if not policy and action not in ("block", "quarantine", "encrypt", "report"):
        return _drop(why, "no_policy")
    if not policy:
        policy = "gateway-policy"

    conf = conf or settings()
    flow, flow_cols = dlp_flow.describe(channel, ev, {
        "sender": sender, "recipients": all_recipients, "recipient": recipient, "url": url,
        "url_domain": _domain(url), "host": host, "src_ip": src_ip, "path": path,
        "destination": destination, "dest_type": known_dest}, conf)
    sensitive = _is_sensitive(data_class, conf)
    if channel == "endpoint":
        risky_dest = dest_type in ENDPOINT_DESTINATIONS
        strong = (action in ("block", "quarantine", "encrypt")
                  or (risky_dest and (bool(validators) or sensitive)))
        if playbook_hit or _passed_checks(pipe) or malware or health:
            strong = True   # a malware verdict is final: the agent judged it already
        if not strong:
            return _drop(why, "endpoint_weak")
        if confidence and confidence < ENDPOINT_CONF_MIN - 1e-9 and not playbook_hit \
                and not malware and not health:
            return _drop(why, "confidence_low")
        if playbook_hit:
            confidence = max(confidence, 0.95)
        if action == "allow" or (pipe.get("audit") and action in ("block", "quarantine",
                                                                  "encrypt")):
            action = "report"   # audit mode never prevents
        is_ext = dest_type in ("removable", "network", "cloud", "chatapp")
    else:
        is_ext = _external(sender, recipient, explicit, channel, conf)
        if explicit is None and flow["direction"] == "out":
            is_ext = True  # an upload, or any one of the recipients outside

    risk = _SEV_SCORE.get(severity, 55)
    if channel == "endpoint":
        risk += ENDPOINT_DEST_RISK.get(dest_type, 0)
        if validators:
            risk += 10
        if confidence:
            risk = max(risk, int(round(confidence * 100)))
        if playbook_hit:
            risk = max(risk + 20, 86)
        if malware:   # CAKRA-79: by severity, not by data class
            risk = max(risk, {"critical": 96, "high": 88, "medium": 70, "low": 40}.get(
                malware["malware_severity"], 70))
    elif is_ext and flow["direction"] not in ("in", "internal"):
        risk += 10
    if sensitive:
        risk += 15
    if action in ("block", "quarantine", "encrypt"):
        risk += 10
    out_domains = {_domain(url)} if channel == "web" else dlp_flow.mail_domains(all_recipients)
    risk = max(0, min(100, risk + dlp_flow.risk_delta(channel, flow, flow_cols, out_domains)))

    if channel == "endpoint":
        dest_domain = _domain(destination) if dest_type == "network" else ""
        entity = sender or host or src_ip or "unknown"
        detail = "%s — %s" % (policy, (destination or path or dest_type)[:180])
    else:
        dest_domain = _domain(recipient) if channel == "email" else _domain(url)
        entity = sender or src_ip or host or "unknown"
        detail = subject or policy
        if channel == "web" and url:
            detail = "%s — %s" % (policy, url[:180])

    meta = {
        "channel": channel,
        "policy": policy,
        "action": action,
        "severity": severity,
        "data_class": data_class,
        "sender": sender,
        "sender_domain": _domain(sender),
        "recipient": recipient,
        "recipient_domain": _domain(recipient),
        "message_id": message_id,
        "subject": subject,
        "url": url,
        "url_domain": _domain(url),
        "external": is_ext,
        "sensitive": sensitive,
        "bytes": max(0, nbytes),
        "risk_score": risk,
        "entity": entity,
        "vendor": str(_first(ev, "vendor", "device", "product") or "")[:64],
    }
    if channel == "endpoint":
        meta.update({
            "host": host,
            "destination": destination,
            "destination_type": dest_type,
            "path": path,
            "confidence": round(confidence, 3),
            "validators": validators,
            "match_count": max(0, match_count),
            "evidence": safe_evidence(_first(ev, "evidence", "sample", "detail")),
        })
        meta.update(pipe)
        if malware:
            meta.update(malware)
            meta["data_class"] = "MALWARE"
        if action == "encrypt":   # CAKRA-81: name of the .cakra file and key id, never a key
            enc = str(ev.get("encrypted_as") or "")
            kid = str(ev.get("encrypt_kid") or "").lower()
            if enc and len(enc) <= 255 and not re.search(r"[\x00-\x1f\\/]", enc):
                meta["encrypted_as"] = enc
            if re.fullmatch(r"[0-9a-f]{32}", kid):
                meta["encrypt_kid"] = kid
        if playbook_hit:
            meta.update({
                "playbook_id": playbook_id,
                "playbook_name": playbook_name,
                "playbook_version": playbook_version,
                "playbook_rule": playbook_rule,
                "playbook_hit": True,
            })
    if channel == "web":
        activity = str(_first(ev, "activity", "operation") or "").strip().lower()[:24]
        extra = {"path": path, "activity": activity, "validators": validators,
                 "match_count": max(0, match_count) if validators else 0,
                 "evidence": safe_web_evidence(_first(ev, "evidence", "sample")) if validators else ""}
        meta.update({k: v for k, v in extra.items() if v})
    meta.update(flow)
    # CAKRA-34: the agent's own verdict, display only; read after every server
    # decision above, so it cannot change the risk, the action or the drop
    meta.update(dlp_agent_verdict.clean(ev, field_errors))
    row = {
        **flow_cols,
        "ts": ts,
        "type": "dlp_%s" % channel,
        "user": sender or None,
        "src_ip": src_ip or None,
        "host": host or None,
        "action": action,
        "severity": severity,
        "status": action,
        "domain": dest_domain or None,
        "path": ((destination or url or path) if channel == "web"
                 else (destination or path or url)) or None,
        "detail": detail or policy,
        "bytes_out": meta["bytes"] or None,
        "risk_score": risk,
        "signals": {k: v for k, v in meta.items() if v not in ("", None, [])},
    }
    return {"meta": meta, "event": row}


# ── suppression ────────────────────────────────────────────────────────────
def list_suppressions(tenant: str | None = None) -> list[dict]:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM dlp_suppressions WHERE 1=1%s ORDER BY id DESC LIMIT 1000" % w,
            args).fetchall()]


def add_suppression(kind: str, value: str, policy: str = "",
                    note: str = "", actor: str = "operator",
                    tenant: str = "default") -> dict:
    kind = str(kind or "").strip().lower()
    if kind not in ("user", "sender_domain", "recipient_domain", "url_domain",
                    "policy", "pattern"):
        raise ValueError("jenis suppression tidak valid")
    value = str(value or "").strip()[:256]
    if not value:
        raise ValueError("nilai suppression kosong")
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO dlp_suppressions(ts,kind,value,policy,note,created_by,tenant_id) "
            "VALUES(?,?,?,?,?,?,?)",
            (time.time(), kind, value, str(policy or "")[:128],
             str(note or "")[:400], str(actor)[:64], tenancy.normalize(tenant)))
        sid = int(cur.lastrowid)
    events.audit(actor, "DLP_SUPPRESS_ADD", "#%d %s=%s" % (sid, kind, value))
    return {"ok": True, "id": sid}


def delete_suppression(sid: int, actor: str = "operator",
                       tenant: str | None = None) -> dict:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        c.execute("DELETE FROM dlp_suppressions WHERE id=?%s" % w, [int(sid), *args])
    events.audit(actor, "DLP_SUPPRESS_DEL", "#%d" % int(sid))
    return {"ok": True}


class _Suppressions:
    """All rules of one tenant (L14), looked up by value so that thousands of rules do
    not slow ingest down. Only `pattern` rules have to be tried one by one."""

    def __init__(self, rows: list[dict]) -> None:
        self.exact: dict[tuple[str, str], list[dict]] = {}
        self.patterns: list[tuple[str, dict]] = []
        for r in rows:
            val = str(r.get("value") or "").lower()
            if val and r.get("kind") == "pattern":
                self.patterns.append((val, r))
            elif val:
                self.exact.setdefault((str(r.get("kind")), val), []).append(r)

    def match(self, meta: dict, raw: dict) -> dict | None:
        policy = meta.get("policy")
        keys = [(k, str(meta.get(k) or "")) for k in
                ("sender_domain", "recipient_domain", "url_domain")]
        keys.append(("policy", str(policy or "").lower()))
        for user in (meta.get("sender"), raw.get("user") or raw.get("actor")):
            user = str(user or "").strip().lower()
            keys += [("user", user), ("user", user.split("@", 1)[0])]
        for key in keys:
            for r in self.exact.get(key, ()):
                if not r.get("policy") or str(r["policy"]) == policy:
                    return r
        if self.patterns:
            blob = json.dumps(raw, ensure_ascii=False).lower()
            for val, r in self.patterns:
                if val in blob and (not r.get("policy") or str(r["policy"]) == policy):
                    return r
        return None


_SUP_LOCK = threading.Lock()
_SUP_CACHE: dict[str, tuple] = {}


def _suppressions(tenant: str) -> _Suppressions:
    """Cached until a rule is added or deleted (ids only grow, rules are never edited)."""
    with events.db() as c:
        r = c.execute("SELECT COUNT(*), COALESCE(MAX(id),0), COALESCE(SUM(id),0) "
                      "FROM dlp_suppressions WHERE tenant_id=?", (tenant,)).fetchone()
        key = (events.DB_PATH, *tuple(r))
        with _SUP_LOCK:
            hit = _SUP_CACHE.get(tenant)
        if hit and hit[0] == key:
            return hit[1]
        rows = [dict(x) for x in c.execute(
            "SELECT * FROM dlp_suppressions WHERE tenant_id=? ORDER BY id DESC",
            (tenant,)).fetchall()]
    sup = _Suppressions(rows)
    with _SUP_LOCK:
        _SUP_CACHE[tenant] = (key, sup)
    return sup


# ── parser format gateway ──────────────────────────────────────────────────
_CEF_KEYMAP = {
    "suser": "user", "src": "src_ip", "duser": "recipient", "act": "action",
    "msg": "detail", "request": "url", "dhost": "host", "cs1": "data_class",
    "cs1label": "data_class_label", "cn1": "bytes", "out": "bytes",
    "externalid": "message_id", "fname": "file", "device": "vendor",
}


def _parse_kv(text: str) -> dict:
    out = {}
    for m in re.finditer(r'([A-Za-z0-9_.@-]+)=("([^"]*)"|\S+)', text):
        key = m.group(1)
        val = m.group(3) if m.group(3) is not None else m.group(2)
        out[key] = val
    return out


def parse_line(channel: str, line: str) -> dict | None:
    """Parse satu baris log: JSON, CEF, atau key=value syslog."""
    line = str(line or "").strip()
    if not line:
        return None
    if line.startswith("{"):
        try:
            ev = json.loads(line)
            return ev if isinstance(ev, dict) else None
        except ValueError:
            return None
    if line.startswith("CEF:"):
        parts = line.split("|", 7)
        if len(parts) < 8:
            return None
        ev = {
            "vendor": parts[1], "product": parts[2], "severity": parts[6],
            "policy": parts[4] or parts[5], "detail": parts[5],
        }
        for k, v in _parse_kv(parts[7]).items():
            ev[_CEF_KEYMAP.get(k.lower(), k)] = v
        return ev
    ev = _parse_kv(line)
    return ev or None


# ── ingest ─────────────────────────────────────────────────────────────────
def _ensure_source(tenant: str, channel: str) -> str:
    name = "%s/%s" % (tenant, SOURCE_KIND[channel])
    with events.db(write=True) as c:
        r = c.execute("SELECT id FROM siem_sources WHERE name=?", (name,)).fetchone()
        if not r:
            c.execute(
                "INSERT INTO siem_sources(ts,name,kind,token,enabled,note,tenant_id) "
                "VALUES(?,?,?,NULL,1,?,?)",
                (time.time(), name, "dlp",
                 "DLP %s connector" % channel, tenant))
    return name


def _fingerprint(meta: dict, tenant: str = "default") -> str:
    if meta.get("event_id"):
        # Agent 2.6.0 already deduplicates on content hash + activity + destination +
        # time window; a second window here would hide a repeated exfiltration.
        return hashlib.sha256(("%s|%s|eid|%s" % (tenant or "default", meta.get("channel"),
                                                 meta["event_id"])).encode()).hexdigest()
    parts = [
        str(tenant or "default"),
        meta.get("channel") or "", str(meta.get("sender") or "").lower(),
        str(meta.get("policy") or "").lower(),
    ]
    if meta.get("channel") == "endpoint":
        parts.extend([
            str(meta.get("host") or "").lower(),
            str(meta.get("destination") or "").lower(),
            str(meta.get("path") or "").lower(),
            ",".join(meta.get("validators") or []),
            str(meta.get("playbook_id") or ""),
            str(meta.get("playbook_version") or ""),
        ])
    else:
        parts.append(str(meta.get("message_id") or meta.get("url")
                         or meta.get("subject") or ""))
        # browser extension: two files sent to the same page are two events. Only
        # added when present, so the fingerprint of other web sources is unchanged.
        extra = [str(meta.get(k) or "") for k in ("activity", "path", "sha256", "evidence")]
        if meta.get("channel") == "web" and any(extra):
            parts.append("|".join(extra))
    parts.append(str(int(float(meta.get("ts") or time.time()) // 21600)))
    return hashlib.sha256("|".join(parts).encode("utf-8", "replace")).hexdigest()


# CAKRA-40 M9: the agent masks evidence, but the server must not trust that. Same
# shape as agent/python/evidence_mask.py ("kind:ab12****34cd", "kind:****").
_EV_KIND = r"[a-z0-9_.\-]{1,40}"
_EV_MASKED = re.compile(r"^(%s):(?:\*{4}|[A-Za-z0-9]{1,4}\*{4}[A-Za-z0-9]{1,4})$" % _EV_KIND)
_EV_LABEL = re.compile(r"^(%s):[A-Z][A-Z ]{0,39}$" % _EV_KIND)
_EV_SECRET = {"password", "kata_sandi", "credential", "jwt", "token", "secret", "api_key",
              "password_assignment"}
_EV_LABEL_KINDS = {"kata_kunci_rahasia", "keyword", "banner", "classification"}


def safe_evidence(raw) -> str:
    """Evidence fit to store: every item that is not a mask becomes "redacted"."""
    text = str(raw or "").strip()
    if not text:
        return ""
    out = []
    for item in text.split(",")[:6]:
        item = item.strip()
        m = _EV_MASKED.match(item)
        if m and (m.group(1) not in _EV_SECRET or item.endswith(":****")):
            out.append(item)
        elif item == "private_key:header" or (
                _EV_LABEL.match(item) and item.split(":", 1)[0] in _EV_LABEL_KINDS):
            out.append(item)
        else:
            out.append("redacted")
    return ",".join(out)[:400]


_WEB_GROUP = re.compile(r"^[a-z_]{2,24} x\d{1,5}: (.+)$")


def safe_web_evidence(raw) -> str:
    """The browser extension writes "type xN: sample, sample; type xN: ..." with masked
    samples. A sample passes when it shows stars and little else; anything that does
    not look like that is replaced by "redacted"."""
    text = str(raw or "").strip()
    if not text:
        return ""
    out = []
    for group in text.split(";")[:8]:
        group = group.strip()
        m = _WEB_GROUP.match(group)
        ok = bool(m)
        if m:
            for smp in m.group(1).split(", "):
                if smp == "-----BEGIN PRIVATE KEY----- (isi disembunyikan)":
                    continue
                if "***" not in smp or sum(ch.isalnum() for ch in smp) > 12 or len(smp) > 40:
                    ok = False
                    break
        out.append(group if ok else "redacted")
    return "; ".join(out)[:400]


def _clean_stats_host(raw) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "", str(raw or ""))[:64]


def parse_decision_stats(raw, now: float | None = None) -> dict:
    """Strict check of the optional top-level decision_stats. Raises ValueError with a
    short reason; the events of the same request are stored anyway."""
    now = time.time() if now is None else now
    if not isinstance(raw, dict):
        raise ValueError("decision_stats harus objek")
    extra = set(raw) - {"window_start", "window_end", "counts", "samples", "host"}
    if extra:
        raise ValueError("decision_stats: kunci tidak dikenal: %s" % ", ".join(sorted(extra)[:5]))
    start, end = raw.get("window_start"), raw.get("window_end")
    for v in (start, end):
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
            raise ValueError("decision_stats: window_start dan window_end harus epoch")
    start, end = float(start), float(end)
    if end < start or end - start > STATS_MAX_WINDOW:
        raise ValueError("decision_stats: jendela waktu tidak valid")
    if end > now + 600 or start < now - STATS_KEEP_DAYS * 86400:
        raise ValueError("decision_stats: jendela waktu di luar batas")
    counts = raw.get("counts")
    if not isinstance(counts, dict) or len(counts) > STATS_MAX_CODES:
        raise ValueError("decision_stats: counts harus objek, maksimal %d alasan" % STATS_MAX_CODES)
    clean: dict[str, int] = {}
    for code, n in counts.items():
        if not isinstance(code, str) or not REASON_CODE.match(code):
            raise ValueError("decision_stats: kode alasan tidak valid")
        if isinstance(n, bool) or not isinstance(n, int) or not 0 <= n <= STATS_MAX_COUNT:
            raise ValueError("decision_stats: jumlah %s tidak valid" % code)
        if n:
            clean[code] = n
    if sum(clean.values()) > STATS_MAX_TOTAL:
        raise ValueError("decision_stats: jumlah total terlalu besar")
    samples = raw.get("samples", [])
    if samples is None:
        samples = []
    if not isinstance(samples, list) or len(samples) > STATS_MAX_SAMPLES:
        raise ValueError("decision_stats: samples maksimal %d" % STATS_MAX_SAMPLES)
    out_samples = []
    for smp in samples:
        if not isinstance(smp, dict) or set(smp) - {"reason_codes", "path_hash", "ext", "score"}:
            raise ValueError("decision_stats: sample tidak valid")
        codes = smp.get("reason_codes", [])
        if not isinstance(codes, list) or len(codes) > MAX_REASON_CODES or not all(
                isinstance(x, str) and REASON_CODE.match(x) for x in codes):
            raise ValueError("decision_stats: reason_codes sample tidak valid")
        item: dict = {"reason_codes": list(dict.fromkeys(codes))}
        ph = smp.get("path_hash")
        if ph not in (None, ""):
            if not isinstance(ph, str) or not _HEX64.match(ph.lower()):
                raise ValueError("decision_stats: path_hash harus sha256 hex")
            item["path_hash"] = ph.lower()
        ext = smp.get("ext")
        if ext not in (None, ""):
            if not isinstance(ext, str) or not _STAT_EXT.match(ext.lower()):
                raise ValueError("decision_stats: ext tidak valid")
            item["ext"] = ext.lower()
        score = smp.get("score")
        if score is not None:
            if _unit(score) is None:
                raise ValueError("decision_stats: score harus 0..1")
            item["score"] = _unit(score)
        out_samples.append(item)
    return {"window_start": start, "window_end": end, "counts": clean,
            "samples": out_samples, "host": _clean_stats_host(raw.get("host"))}


def _store_stats(c, tenant: str, host: str, st: dict, now: float) -> bool:
    """True when stored, False when this window of this PC is already there (a retry).

    CAKRA-40 M5: with an old shared token the host comes from the payload, so the
    table is bounded per host and per tenant, and a window that is already taken
    keeps its first answer. Since CAKRA-53 a per-PC token sets the host itself."""
    host = host or "unknown"
    known = c.execute("SELECT COUNT(*) FROM dlp_decision_stats WHERE tenant_id=? AND host=?",
                      (tenant, host)).fetchone()[0]
    if not known:
        hosts = c.execute("SELECT COUNT(DISTINCT host) FROM dlp_decision_stats WHERE tenant_id=?",
                          (tenant,)).fetchone()[0]
        if hosts >= STATS_MAX_HOSTS:
            raise ValueError("decision_stats: terlalu banyak host untuk tenant ini")
    stored = c.execute(
        "INSERT OR IGNORE INTO dlp_decision_stats(tenant_id,host,window_start,window_end,"
        "counts_json,samples_json,received) VALUES(?,?,?,?,?,?,?)",
        (tenant, host, st["window_start"], st["window_end"],
         json.dumps(st["counts"], sort_keys=True, separators=(",", ":")),
         json.dumps(st["samples"], separators=(",", ":")), now)).rowcount > 0
    if stored and known >= STATS_MAX_ROWS_HOST:
        c.execute("DELETE FROM dlp_decision_stats WHERE id IN (SELECT id FROM dlp_decision_stats "
                  "WHERE tenant_id=? AND host=? ORDER BY window_end ASC LIMIT ?)",
                  (tenant, host, known + 1 - STATS_MAX_ROWS_HOST))
    return stored


def ingest(channel: str, evs: list, actor: str = "dlp", tenant: str = "default",
           on_commit=None, decision_stats=None, host: str = "",
           token: dict | None = None) -> dict:
    """`on_commit(conn)` runs in the transaction that stores the events; when it raises,
    nothing is stored. The spool reader saves its position there.

    CAKRA-39: an event with an event_id is stored once per tenant; a repeat (the
    agent's retry) is acknowledged and counted under duplicates. decision_stats
    (drop counts of one agent for one time window) is stored once per tenant, PC and
    window; when it is malformed the events are still stored and the reply says why.

    CAKRA-53: `token` is the ingest token of the request. A per-PC token decides the
    PC: events and stats are stored under it, and a request naming another PC raises
    dlp_token_bind.HostMismatch before anything is stored."""
    bound = dlp_token_bind.enforce(token, host, (evs or [])[:INGEST_BATCH_CAP],
                                   decision_stats)
    dept = dlp_token_bind.department(token)  # CAKRA-54: from the web token, not the payload
    if bound:
        host = bound
        evs = [dict(ev, host=bound) if isinstance(ev, dict) else ev for ev in (evs or [])]
    tenant = tenancy.normalize(tenant)
    now = time.time()
    received = len(evs or [])
    truncated = max(0, received - INGEST_BATCH_CAP)
    items, skipped, dup, suppressed = [], 0, 0, 0
    stats_in, stats_out = None, None
    if decision_stats is not None:
        try:
            stats_in = parse_decision_stats(decision_stats, now)
            if bound:
                stats_in["host"] = bound
        except ValueError as exc:
            stats_out = {"stored": False, "error": str(exc)[:160]}
    # L5: settings and suppression rules are read once per batch, and all rows are
    # written in one transaction (one commit, not one per event).
    conf = settings()
    rules = _suppressions(tenant)
    skip_notes: list[dict] = []
    field_notes: list[dict] = []
    for idx, raw in enumerate((evs or [])[:INGEST_BATCH_CAP]):
        why: list = []
        ferr: list = []
        try:
            item = _normalize(channel, raw, now, conf, why, ferr)
        except Exception:  # one unreadable event must not reject the whole batch
            item, why = None, ["unreadable"]
        if not item:
            skipped += 1
            code = why[0] if why else "unreadable"
            if len(skip_notes) < MAX_INGEST_NOTES:
                skip_notes.append({"index": idx, "reason": code,
                                   "detail": SKIP_REASONS.get(code, code)})
            continue
        for field, msg in ferr:   # CAKRA-34: the event is kept, the field is not
            if len(field_notes) < MAX_INGEST_NOTES:
                field_notes.append({"index": idx, "field": field, "error": msg})
        dlp_token_bind.tag(item["meta"], item["event"], dept)
        if rules.match(item["meta"], raw):
            suppressed += 1
        else:
            items.append((_fingerprint(item["meta"], tenant), item["meta"].get("event_id"),
                          item["event"]))

    # L17: 'seen' and the events are stored together, so a failure keeps neither and
    # the sender's retry is not mistaken for a duplicate.
    src = _ensure_source(tenant, channel) if items else ""
    batch = None
    same_file = dlp_flow.index_batch([event for _, _, event in items], now)
    if items or on_commit or stats_in:
        with events.db(write=True) as c:
            fresh = []
            for fp, event_id, event in items:
                if event_id and c.execute(
                        "INSERT OR IGNORE INTO dlp_event_ids(tenant_id,event_id,ts) "
                        "VALUES(?,?,?)", (tenant, event_id, now)).rowcount == 0:
                    dup += 1
                    continue
                if c.execute("INSERT OR IGNORE INTO dlp_seen(fp,ts) VALUES(?,?)",
                             (fp, now)).rowcount > 0:
                    dlp_flow.link_origin(c, event, tenant, same_file, now)
                    fresh.append(event)
                else:
                    dup += 1
            if fresh:
                batch = siem.store_batch(src, fresh, tenant)
            if stats_in:
                where = stats_in["host"] or _clean_stats_host(host) or next(
                    (_clean_stats_host(e.get("host")) for _, _, e in items if e.get("host")), "")
                try:
                    stored = _store_stats(c, tenant, where, stats_in, now)
                    stats_out = {"stored": stored, "duplicate": not stored,
                                 "host": where or "unknown"}
                except ValueError as exc:  # events of the same request stay stored
                    stats_out = {"stored": False, "error": str(exc)[:160]}
            if on_commit:
                on_commit(c)
    accepted = len(batch["rows"]) if batch else 0
    dets = siem.evaluate_batch(batch) if batch else []
    events.audit(actor, "DLP_INGEST",
                 "%s accepted=%d skipped=%d dup=%d suppressed=%d det=%d truncated=%d%s" % (
                     channel, accepted, skipped, dup, suppressed, len(dets),
                     truncated, " stats=%s" % ("ok" if (stats_out or {}).get("stored")
                                               else "no") if stats_out else ""))
    out = {"ok": True, "channel": channel, "accepted": accepted,
           "skipped": skipped, "duplicates": dup, "suppressed": suppressed,
           "received": received, "truncated": truncated,
           "batch_cap": INGEST_BATCH_CAP,
           "detections": dets}
    if stats_out is not None:
        out["decision_stats"] = stats_out
    if skip_notes:
        out["skipped_events"] = skip_notes
    if field_notes:
        out["field_errors"] = field_notes
    return out


def ingest_lines(channel: str, lines: list[str], actor: str = "dlp",
                 tenant: str = "default", on_commit=None, decision_stats=None,
                 host: str = "", token: dict | None = None) -> dict:
    evs = []
    for ln in lines:
        try:
            ev = parse_line(channel, ln)
        except Exception:
            ev = None
        if ev:
            evs.append(ev)
    return ingest(channel, evs, actor=actor, tenant=tenant, on_commit=on_commit,
                  decision_stats=decision_stats, host=host, token=token)


# ── spool pull (email gateway / CASB export) ──────────────────────────────
# The read position belongs to the file itself (inode + hash of the bytes before the
# position), not to its name, so log rotation neither loses nor repeats lines (L16).
_SPOOL_EXT = (".jsonl", ".log", ".cef")
_SPOOL_SECONDS = 15.0            # per poll; the next poll goes on where this one stopped
_SPOOL_LINE_MAX = 4 * 1024 * 1024
_SPOOL_CHUNK_MAX = 16 * 1024 * 1024
_SPOOL_QUIET = 300.0             # a last line without newline counts after this silence
_SPOOL_LOCK = threading.Lock()
_SPOOL_ERRORS: dict[str, str] = {}


class _SpoolMoved(Exception):
    """Another process read this file in the meantime."""


def _spool_channel(name: str) -> str:
    return "web" if any(t in name.lower() for t in ("web", "proxy", "casb")) else "email"


def _spool_tail(fh, offset: int) -> str:
    start = max(0, offset - 1024)
    fh.seek(start)
    return hashlib.sha256(fh.read(offset - start)).hexdigest()


def _spool_same(path: str, row: dict) -> bool:
    """Does this file still start with what was read up to the stored position?"""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            return (f.tell() >= int(row["offset"] or 0)
                    and (not row["tail"] or _spool_tail(f, int(row["offset"] or 0)) == row["tail"]))
    except OSError:
        return False


def _spool_files(root: str) -> list[dict]:
    """Files with unread data, each with its position. A renamed file keeps the position
    of its inode, a copy (copytruncate) the position of the file it was copied from."""
    with events.db() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM dlp_spool").fetchall()]
    by_path = {r["path"]: r for r in rows}
    by_inode = {r["inode"]: r for r in rows if r["inode"]}
    found, moved = [], []
    for name in sorted(os.listdir(root)):
        path = os.path.join(root, name)
        try:
            if not os.path.isfile(path):
                continue
            st = os.stat(path)
        except OSError:
            continue
        inode = "%d:%d" % (st.st_dev, st.st_ino)
        known = by_inode.get(inode)
        offset = None
        if known and _spool_same(path, known):
            offset = int(known["offset"] or 0)
            if known["path"] != path:
                moved.append((path, offset, known["updated"], inode, known["tail"]))
        elif not known:
            row = by_path.get(path)
            if row and not row["inode"] and st.st_size >= int(row["offset"] or 0):
                offset = int(row["offset"] or 0)  # written before inodes were stored
                with open(path, "rb") as fh:
                    moved.append((path, offset, row["updated"], inode, _spool_tail(fh, offset)))
            else:
                base = [r for r in rows if r["tail"] and int(r["offset"] or 0) > 0
                        and name.startswith(os.path.splitext(os.path.basename(r["path"]))[0])
                        and _spool_channel(r["path"]) == _spool_channel(name)
                        and _spool_same(path, r)]
                if base:
                    src = max(base, key=lambda r: int(r["offset"]))
                    offset = int(src["offset"])
                    moved.append((path, offset, src["updated"], inode, src["tail"]))
        if offset is None:
            if not name.lower().endswith(_SPOOL_EXT):
                continue
            offset = 0
        if st.st_size > offset:
            found.append({"path": path, "name": name, "offset": offset, "inode": inode,
                          "size": st.st_size, "mtime": st.st_mtime,
                          "stored": int(known["offset"] or 0) if known else offset,
                          "updated": float((known or {}).get("updated") or 0)})
    if moved:
        with events.db(write=True) as c:
            for m in moved:
                c.execute("DELETE FROM dlp_spool WHERE inode=?", (m[3],))
            c.executemany("INSERT OR REPLACE INTO dlp_spool(path,offset,updated,inode,tail) "
                          "VALUES(?,?,?,?,?)", moved)
    return sorted(found, key=lambda f: (f["updated"], f["path"]))


def _spool_chunk(f: dict) -> tuple[list[str], int, str]:
    """Up to one batch of complete lines: (lines, new position, hash before it)."""
    lines, pos = [], f["offset"]
    with open(f["path"], "rb") as fh:
        fh.seek(pos)
        while len(lines) < INGEST_BATCH_CAP and pos - f["offset"] < _SPOOL_CHUNK_MAX:
            raw = fh.readline(_SPOOL_LINE_MAX)
            if not raw:
                break
            if not raw.endswith(b"\n") and len(raw) < _SPOOL_LINE_MAX and (
                    time.time() - f["mtime"] < _SPOOL_QUIET):
                break  # still being written
            lines.append(raw.decode("utf-8", "replace"))
            pos += len(raw)
        return lines, pos, _spool_tail(fh, pos)


def _spool_read(f: dict, actor: str, total: dict) -> bool:
    """Read one batch. Events and position are committed together. False = file done."""
    lines, pos, tail = _spool_chunk(f)
    if not lines:
        return False

    def save(c) -> None:
        row = c.execute("SELECT offset FROM dlp_spool WHERE inode=?", (f["inode"],)).fetchone()
        if (int(row["offset"] or 0) if row else 0) != f["stored"]:
            raise _SpoolMoved()
        c.execute("DELETE FROM dlp_spool WHERE inode=?", (f["inode"],))
        c.execute("INSERT OR REPLACE INTO dlp_spool(path,offset,updated,inode,tail) "
                  "VALUES(?,?,?,?,?)", (f["path"], pos, time.time(), f["inode"], tail))

    res = ingest_lines(_spool_channel(f["name"]), lines, actor=actor, on_commit=save)
    f["offset"] = f["stored"] = pos
    total["lines"] += len(lines)
    total["accepted"] += res["accepted"]
    total["detections"] += len(res["detections"])
    return pos < f["size"]


def poll_spool(path: str | None = None, actor: str = "dlp-spool") -> dict:
    root = path or os.environ.get("DLP_SPOOL_DIR", "/var/spool/cakra-dlp")
    total = {"files": 0, "lines": 0, "accepted": 0, "detections": 0}
    if not os.path.isdir(root):
        return {"ok": True, **total, "note": "spool dir belum ada: %s" % root}
    if not _SPOOL_LOCK.acquire(blocking=False):
        return {"ok": True, **total, "note": "spool sedang dibaca"}
    try:
        stop = time.monotonic() + _SPOOL_SECONDS
        for f in _spool_files(root):
            before = total["lines"]
            try:
                while _spool_read(f, actor, total) and time.monotonic() < stop:
                    pass
                _SPOOL_ERRORS.pop(f["path"], None)
            except _SpoolMoved:
                pass
            except Exception as exc:  # one bad file must not hold up the others
                msg = "%s: %s" % (type(exc).__name__, str(exc)[:200])
                if _SPOOL_ERRORS.get(f["path"]) != msg:
                    _SPOOL_ERRORS[f["path"]] = msg
                    events.audit(actor, "DLP_SPOOL_ERROR", "%s %s" % (f["name"], msg))
            total["files"] += 1 if total["lines"] > before else 0
            if time.monotonic() >= stop:
                break
    finally:
        _SPOOL_LOCK.release()
    if total["files"]:  # L28: no row for a poll without new lines
        events.audit(actor, "DLP_SPOOL", json.dumps(total, ensure_ascii=False))
    return {"ok": True, **total}


# ── label & aksi ───────────────────────────────────────────────────────────
def apply_label(entity: str, label: str, source: str = "soar",
                detection_id: int = 0, actor: str = "soar",
                tenant: str = "default") -> dict:
    label = _label(label)
    if not label:
        raise ValueError("label kosong")
    with events.db() as c:
        c.execute(
            "INSERT INTO dlp_labels(ts,entity,label,source,detection_id,actor,tenant_id) "
            "VALUES(?,?,?,?,?,?,?)",
            (time.time(), str(entity or "")[:256], label, str(source)[:32],
             int(detection_id or 0), str(actor)[:64], tenancy.normalize(tenant)))
    events.audit(actor, "DLP_LABEL", "%s=%s" % (str(entity)[:80], label))
    return {"ok": True, "entity": entity, "label": label}


def labels(limit: int = 100, tenant: str | None = None) -> list[dict]:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        return [dict(r) for r in c.execute(
            "SELECT label, COUNT(*) AS n, MAX(ts) AS last_ts FROM dlp_labels "
            "WHERE 1=1%s GROUP BY label ORDER BY n DESC LIMIT ?" % w,
            [*args, int(limit)]).fetchall()]


def record_action(kind: str, entity: str, message_id: str, status: str,
                  detail: str, actor: str = "soar",
                  tenant: str = "default") -> dict:
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO dlp_actions(ts,kind,entity,message_id,status,detail,actor,tenant_id) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (time.time(), str(kind)[:32], str(entity)[:256], str(message_id)[:256],
             str(status)[:32], str(detail)[:600], str(actor)[:64],
             tenancy.normalize(tenant)))
        return {"ok": True, "id": int(cur.lastrowid)}


def actions(limit: int = 100, tenant: str | None = None) -> list[dict]:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM dlp_actions WHERE 1=1%s ORDER BY id DESC LIMIT ?" % w,
            [*args, int(limit)]).fetchall()]


# ── ingest token & rate limit ──────────────────────────────────────────────
_RL_LOCK = threading.Lock()
_RL: dict[int, dict] = {}
_RL_CONF: dict[str, tuple] = {}  # "limits": (read at, (requests, events))
RATE_CONF_TTL = 5.0
LAST_USED_EVERY = 60.0


class RateLimitError(Exception):
    def __init__(self, retry_after: int, detail: str = "") -> None:
        super().__init__(detail or "rate limit terlampaui")
        self.retry_after = max(1, int(retry_after))
        self.detail = detail or "rate limit terlampaui"


def create_ingest_token(channel: str, name: str = "", note: str = "",
                        actor: str = "operator", tenant: str = "default",
                        expires_days: int = TOKEN_TTL_DAYS,
                        allow_legacy: bool = False, host: str = "",
                        shared: bool = False, unit_id=None) -> dict:
    """allow_legacy: also make email tokens (tests of the old-token path only).
    host (CAKRA-53): the PC an endpoint token belongs to; empty = the first PC
    that uses it. unit_id (CAKRA-54): the department (iam unit) of a web token,
    required. shared: an old-style token, endpoint for many PCs or web without a
    department (tests only)."""
    channel = str(channel or "").strip().lower()
    if channel not in (CHANNELS if allow_legacy else NEW_TOKEN_CHANNELS):
        raise ValueError("Token baru hanya untuk PC Windows: saluran endpoint "
                         "(agen DLP) atau web (ekstensi browser).")
    bound = dlp_token_bind.clean_host(host) if channel in dlp_token_bind.BOUND_CHANNELS else ""
    if str(host or "").strip() and channel in dlp_token_bind.BOUND_CHANNELS and not bound:
        raise ValueError("Nama PC hanya boleh huruf, angka, titik, garis bawah, dan tanda minus.")
    tenant = tenancy.normalize(tenant)
    dept = None
    if channel in dlp_token_bind.DEPT_CHANNELS and not (shared or allow_legacy):
        if unit_id in (None, "", 0, "0"):
            raise ValueError("Pilih departemen untuk token ekstensi browser.")
        dept = dlp_token_bind.unit(tenant, unit_id)
        if not dept:
            raise ValueError("Departemen tidak ditemukan.")
    raw = "cakra_dlp_" + secrets.token_urlsafe(32)
    th = hashlib.sha256(raw.encode()).hexdigest()
    try:
        days = int(expires_days)
    except (TypeError, ValueError):
        days = TOKEN_TTL_DAYS
    days = max(1, min(365, days))
    exp = time.time() + days * 86400
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO dlp_ingest_tokens(ts,name,channel,token_hash,tenant_id,"
            "enabled,note,created_by,expires_at,ttl_days,bound_host,bound_at,shared,"
            "dept_unit_id,dept_code,dept_name) VALUES(?,?,?,?,?,1,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), str(name or bound or (dept and dept["name"]) or channel)[:80],
             channel, th, tenant,
             str(note or "")[:256], str(actor)[:64], exp, days, bound or None,
             time.time() if bound else None,
             1 if shared and channel in dlp_token_bind.BOUND_CHANNELS else 0,
             dept and dept["id"], dept and dept["code"], dept and dept["name"]))
        tid = int(cur.lastrowid)
    events.audit(actor, "DLP_TOKEN_ADD", "#%d %s %s exp=%dd%s%s" % (
        tid, channel, tenant, days, " pc=%s" % bound if bound else "",
        " dept=%s" % dept["code"] if dept else ""))
    return {"ok": True, "id": tid, "channel": channel, "tenant": tenant,
            "token": raw, "expires_at": exp, "bound_host": bound,
            "department": dept and {"id": dept["id"], "code": dept["code"], "name": dept["name"]},
            "note": "simpan token ini sekali; tidak ditampilkan lagi"}


def list_ingest_tokens(tenant: str | None = None) -> list[dict]:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        rows = c.execute(
            "SELECT id,ts,name,channel,tenant_id,enabled,note,created_by,last_used,"
            "expires_at,ttl_days,shared,bound_host,bound_at,last_host,mismatch_count,"
            "last_mismatch_host,last_mismatch_at,dept_unit_id,dept_code,dept_name,"
            "enroll_code_id,reenroll_until,ring "
            "FROM dlp_ingest_tokens WHERE 1=1%s ORDER BY id DESC LIMIT 2000" % w,
            args).fetchall()
    out = [dict(r) for r in rows]
    seen = dlp_token_bind.hosts_of([t["id"] for t in out if t["channel"] == "endpoint"])
    for t in out:  # CAKRA-53: which PC(s) use the token
        t["binding"] = dlp_token_bind.binding(t)
        pcs = seen.get(int(t["id"]), [])
        t["host_count"] = len(pcs)
        t["hosts"] = pcs[:dlp_token_bind.BULK_MAX]
        t["department"] = dlp_token_bind.department(t)  # CAKRA-54
    from . import dlp_enroll  # CAKRA-91: PCs that came in with an enrollment code
    names = dlp_enroll.code_names(t.get("enroll_code_id") for t in out)
    for t in out:
        t["enroll_code"] = names.get(int(t.get("enroll_code_id") or 0), "")
        if t["channel"] == "endpoint" and t.get("dept_name"):
            t["unit"] = {"code": t.get("dept_code") or "", "name": t["dept_name"]}
    return out


def create_ingest_tokens_bulk(hosts, note: str = "", actor: str = "operator",
                              tenant: str = "default",
                              expires_days: int = TOKEN_TTL_DAYS) -> dict:
    """CAKRA-53: one endpoint token per PC name, e.g. to replace a shared token."""
    names = dlp_token_bind.parse_hosts(hosts)
    if not names:
        raise ValueError("Isi minimal satu nama PC.")
    if len(names) > dlp_token_bind.BULK_MAX:
        raise ValueError("Maksimal %d PC sekali buat." % dlp_token_bind.BULK_MAX)
    tenant = tenancy.normalize(tenant)
    have = {dlp_token_bind.canon(t.get("bound_host")) for t in list_ingest_tokens(tenant)
            if t.get("channel") == "endpoint" and t.get("bound_host")}
    made = []
    for h in names:
        r = create_ingest_token("endpoint", h, note, actor, tenant, expires_days, host=h)
        made.append({"id": r["id"], "host": h, "token": r["token"],
                     "expires_at": r["expires_at"],
                     "already_had_token": dlp_token_bind.canon(h) in have})
    return {"ok": True, "tokens": made, "count": len(made),
            "note": "simpan token ini sekali; tidak ditampilkan lagi"}


def revoke_ingest_token(tid: int, actor: str = "operator",
                        tenant: str | None = None, reason: str = "") -> dict:
    """reason (CAKRA-54): why, e.g. "PC hilang"; kept in the audit log."""
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db(write=True) as c:
        row = c.execute("SELECT * FROM dlp_ingest_tokens WHERE id=?%s" % w,
                        [int(tid), *args]).fetchone()
        gone = c.execute("DELETE FROM dlp_ingest_tokens WHERE id=?%s" % w,
                         [int(tid), *args]).rowcount
    if gone:
        dlp_token_bind.forget(tid)
    tok = dict(row) if row else {}
    dept = dlp_token_bind.department(tok) if tok else None
    why = " ".join(str(reason or "").split())[:120]
    events.audit(actor, "DLP_TOKEN_DEL", "#%d%s%s%s%s" % (
        int(tid), " %s" % tok["channel"] if tok else "",
        " pc=%s" % tok["bound_host"] if tok.get("bound_host") else "",
        " dept=%s" % dept["code"] if dept else "",
        " alasan=%s" % why if why else ""))
    return {"ok": True, "revoked": bool(gone)}


def agent_config(token: dict | None = None) -> dict:
    conf = settings()
    tok = token or {}
    tenant = tok.get("tenant_id") or "default"
    # CAKRA-35: the tenant's policy decides both lists (the defaults otherwise).
    prevent, report = dlp_policy.destinations(tenant)
    return {
        "ok": True,
        "channel": "endpoint",
        "mode": mode(),
        "tenant": tenant,
        "server_ts": time.time(),
        "confidence_min": conf["tuning"].get("endpoint_confidence_min", 85) / 100.0,
        "confidence_block": ENDPOINT_CONF_BLOCK,
        "risk_min": conf["tuning"].get("endpoint_risk_min", 80),
        "volume_hits": conf["tuning"].get("volume_hits", 3),
        "prevent_destinations": prevent,
        "report_destinations": report,
        "feature_playbooks": dlp_playbooks.enabled(),
        **dlp_playbooks.agent_payload(tenant),
        **dlp_policy.signed(tenant),
    }


def browser_config(tenant: str = "default", token: dict | None = None) -> dict:
    """What the browser extension may know: enough to show it is connected."""
    dept = dlp_token_bind.department(token)
    return {"ok": True, "channel": "web", "tenant": tenant, "mode": mode(),
            "department": dept["name"] if dept else "",
            "server_ts": time.time(), "report_only": True,
            "internal_domains_set": bool(settings()["internal_domains"])}


def verify_ingest_token(raw: str) -> dict | None:
    raw = str(raw or "").strip()
    if not raw:
        return None
    th = hashlib.sha256(raw.encode()).hexdigest()
    with events.db() as c:
        r = c.execute(
            "SELECT * FROM dlp_ingest_tokens WHERE token_hash=? AND enabled=1 LIMIT 1",
            (th,)).fetchone()
    if not r:
        return None
    row = dict(r)
    row.pop("token_hash", None)
    now = time.time()
    exp = float(row.get("expires_at") or 0)
    if exp and exp < now:
        return None
    ttl = int(row.get("ttl_days") or TOKEN_TTL_DAYS) * 86400
    renewed = exp - now < ttl / 3
    if renewed:
        row["expires_at"] = now + ttl
    # T12: one write per minute is enough for "last used"; the rest only reads
    if renewed or now - float(row.get("last_used") or 0) >= LAST_USED_EVERY:
        with events.db() as c:
            c.execute("UPDATE dlp_ingest_tokens SET last_used=?,expires_at=MAX(COALESCE(expires_at,0),?) "
                      "WHERE id=?", (now, row["expires_at"], int(row["id"])))
    if renewed:
        events.audit("dlp:%s" % row.get("name"), "DLP_TOKEN_RENEW",
                     "#%d +%dd" % (int(row["id"]), ttl // 86400))
    return row


def _rate_limits() -> tuple[int, int]:
    """(requests, events) per minute; read from the database every few seconds."""
    now = time.monotonic()
    read_at, limits = _RL_CONF.get("limits", (0.0, None))
    if limits is None or now - read_at >= RATE_CONF_TTL:
        snap = _all_settings()
        limits = (_get_int("ingest_rpm", DEFAULT_INGEST_RPM, snap),
                  _get_int("ingest_events_pm", DEFAULT_INGEST_EVENTS_PM, snap))
        _RL_CONF["limits"] = (now, limits)
    return limits


def check_ingest_rate(token_id: int, events_count: int = 0) -> None:
    """T14: sliding window. The previous minute counts for the part of it that is
    still inside the last 60 s, so there is no double burst at the minute mark.
    Refused requests do not count."""
    rpm, epm = _rate_limits()
    n = max(0, int(events_count or 0))
    with _RL_LOCK:
        now = time.monotonic()
        st = _RL.setdefault(int(token_id), {"start": now, "req": 0, "events": 0,
                                            "prev_req": 0, "prev_events": 0})
        age = now - st["start"]
        if age >= 60:
            old = age < 120  # otherwise the previous minute was silent
            st.update(prev_req=st["req"] if old else 0, prev_events=st["events"] if old else 0,
                      req=0, events=0, start=st["start"] + 60 if old else now)
            age = now - st["start"]
        left = 1 - age / 60
        if st["prev_req"] * left + st["req"] + 1 > rpm:
            raise RateLimitError(_retry_in(st["prev_req"], st["req"] + 1, rpm, age),
                                 "rate limit request: %d/menit" % rpm)
        if st["prev_events"] * left + st["events"] + n > epm:
            raise RateLimitError(_retry_in(st["prev_events"], st["events"] + n, epm, age),
                                 "rate limit event: %d/menit" % epm)
        st["req"] += 1
        st["events"] += n


def _retry_in(prev: int, cur: int, limit: int, age: float) -> int:
    """Seconds until prev * (1 - age/60) + cur fits into limit; when cur alone
    does not, until the current minute starts to fade."""
    if prev and cur <= limit:
        return math.ceil(60 * (1 - (limit - cur) / prev) - age)
    return math.ceil(60 - age) + 1


# ── false-positive feedback loop ───────────────────────────────────────────
def suppress_detection(det_id: int, actor: str = "operator",
                       tenant: str | None = None, scope: str = "auto") -> dict:
    det = siem.get_detection(det_id, tenant)
    if not det:
        raise ValueError("detection tidak ditemukan")
    ev = det.get("evidence") or {}
    user = str(ev.get("user") or "").strip()
    domain = str(ev.get("sender_domain") or "").strip()
    url_domain = str(ev.get("url_domain") or "").strip()
    policy = str(ev.get("policy") or "").strip()
    scope = str(scope or "auto").strip().lower()
    if scope == "user" and user:
        kind, value = "user", user
    elif scope == "domain" and domain:
        kind, value = "sender_domain", domain
    elif scope == "url" and url_domain:
        kind, value = "url_domain", url_domain
    elif scope == "policy" and policy:
        kind, value = "policy", policy
    elif user:
        kind, value = "user", user
    elif url_domain:
        kind, value = "url_domain", url_domain
    elif domain:
        kind, value = "sender_domain", domain
    elif policy:
        kind, value = "policy", policy
    else:
        raise ValueError("bukti detection tidak punya nilai yang bisa di-suppress")
    sup = add_suppression(kind, value, policy=policy,
                          note="false-positive dari detection #%d (scope=%s)" % (
                              int(det_id), scope),
                          actor=actor, tenant=tenancy.normalize(tenant))
    siem.set_detection_status(int(det_id), "false_positive", actor=actor)
    return {"ok": True, "suppression": sup, "kind": kind, "value": value,
            "scope": scope}


# ── state untuk UI ─────────────────────────────────────────────────────────
def _events(limit: int = 60, tenant: str | None = None) -> list[dict]:
    out = []
    for type_ in ("dlp_email", "dlp_web", "dlp_endpoint"):
        out.extend(siem.search_events(type_=type_, limit=limit, tenant=tenant))
    out.sort(key=lambda e: e.get("ts") or 0, reverse=True)
    for e in out:
        try:
            e["signals"] = json.loads(e.get("signals_json") or "{}")
        except ValueError:
            e["signals"] = {}
    return out[:limit]


def _endpoint_vectors(tenant: str | None = None, seconds: float = 86400) -> dict:
    counts = {name: 0 for name in ENDPOINT_DESTINATIONS}
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        # json_valid() guards rows whose signals_json is empty/corrupt (they count
        # as "local", like the old Python parse did).
        rows = c.execute(
            "SELECT CASE WHEN json_valid(signals_json) "
            "THEN json_extract(signals_json,'$.destination_type') END AS dest, "
            "COUNT(*) AS n FROM siem_events WHERE type='dlp_endpoint' "
            "AND ts>=?%s GROUP BY dest" % w,
            [time.time() - seconds, *args]).fetchall()
    for row in rows:
        dest = str(row["dest"] or "local").strip().lower() if isinstance(
            row["dest"], (str, type(None))) else "local"
        dest = dest or "local"
        if dest not in counts:
            dest = "local"
        counts[dest] += int(row["n"])
    return counts


def stats(tenant: str | None = None) -> dict:
    now = time.time()
    with events.db() as c:
        w = " AND tenant_id=?" if tenant else ""
        args = [tenant] if tenant else []
        # CAKRA-41: the headline numbers come from the shared summary (one definition)
        from . import summary
        base = summary.dlp_counts(c, tenant, now)
        ev24, blocked, det_open = base["events_24h"], base["blocked_24h"], base["alerts_open"]
        actions = int(c.execute(
            "SELECT COUNT(*) FROM dlp_actions WHERE status='ok' AND ts>=?%s" % w,
            [now - 86400, *args]).fetchone()[0])
        dspm_open = int(c.execute(
            "SELECT COUNT(*) FROM dspm_findings WHERE status='open'%s" % w,
            args).fetchone()[0]) if _table_exists(c, "dspm_findings") else 0
        det_total = int(c.execute(
            "SELECT COUNT(*) FROM siem_detections WHERE (rule_id LIKE 'DLP-%%' "
            "OR rule_id LIKE 'DSPM-%%')%s" % w, args).fetchone()[0])
        fp_total = int(c.execute(
            "SELECT COUNT(*) FROM siem_detections WHERE (rule_id LIKE 'DLP-%%' "
            "OR rule_id LIKE 'DSPM-%%') AND status='false_positive'%s" % w,
            args).fetchone()[0])
        try:
            run_row = c.execute(
                "SELECT COUNT(*) AS n, AVG(finished-started) AS avg "
                "FROM soar_runs WHERE finished IS NOT NULL AND started IS NOT NULL "
                "AND status IN ('done','partial')%s" % w, args).fetchone()
            run_n = int(run_row["n"] or 0)
            mttc = round(float(run_row["avg"] or 0) / 60.0, 1)
        except Exception:
            run_n, mttc = 0, 0.0
    try:
        from . import ueba
        high = int(ueba.state(tenant).get("high") or 0)
    except Exception:
        high = 0
    fp_rate = round((fp_total / det_total * 100.0), 1) if det_total else 0.0
    return {"events_24h": ev24, "blocked_24h": blocked, "detections_open": det_open,
            "reported_24h": base["reported_24h"], "alerts_24h": base["alerts_24h"],
            "encrypted_24h": base.get("encrypted_24h", 0),
            "actions_24h": actions, "dspm_open": dspm_open, "ueba_high": high,
            "detections_total": det_total, "false_positive": fp_total,
            "fp_rate": fp_rate, "runs_measured": run_n, "mttc_minutes": mttc,
            "endpoint_vectors": _endpoint_vectors(tenant)}


def reason_summary(tenant: str | None = None, period: str = "24h") -> dict:
    """CAKRA-39 "Alasan keputusan": per reason code, how many endpoint events passed
    with it and how many files the agents dropped with it (from decision_stats), plus
    how many events came from audit mode."""
    if period not in REASON_PERIODS:
        raise ValueError("periode harus 24h atau 7d")
    since = time.time() - REASON_PERIODS[period]
    w, args = tenancy.tenant_where("tenant_id", tenant)
    passed: dict[str, int] = {}
    dropped: dict[str, int] = {}
    with events.db() as c:
        sig = "CASE WHEN json_valid(signals_json) THEN signals_json ELSE '{}' END"
        row = c.execute(
            "SELECT COUNT(*) AS n, SUM(CASE WHEN json_extract(%s,'$.audit')=1 THEN 1 ELSE 0 "
            "END) AS audit, SUM(CASE WHEN json_extract(%s,'$.pipeline_version') IS NOT NULL "
            "THEN 1 ELSE 0 END) AS v2 FROM siem_events WHERE type='dlp_endpoint' "
            "AND ts>=?%s" % (sig, sig, w), [since, *args]).fetchone()
        for r in c.execute(
                "SELECT j.value AS code, COUNT(*) AS n FROM siem_events e, "
                "json_each(CASE WHEN json_valid(e.signals_json) AND json_type(e.signals_json,"
                "'$.reason_codes')='array' THEN json_extract(e.signals_json,'$.reason_codes') "
                "ELSE '[]' END) j WHERE e.type='dlp_endpoint' AND e.ts>=?%s GROUP BY j.value"
                % w.replace("tenant_id", "e.tenant_id"), [since, *args]):
            if isinstance(r["code"], str) and REASON_CODE.match(r["code"]):
                passed[r["code"]] = int(r["n"])
        hosts = set()
        windows = 0
        for r in c.execute("SELECT host, counts_json FROM dlp_decision_stats WHERE "
                           "window_end>=?%s" % w, [since, *args]):
            try:
                counts = json.loads(r["counts_json"] or "{}")
            except ValueError:
                continue
            windows += 1
            hosts.add(r["host"])
            for code, n in (counts.items() if isinstance(counts, dict) else ()):
                if isinstance(code, str) and REASON_CODE.match(code) and isinstance(n, int):
                    dropped[code] = dropped.get(code, 0) + max(0, n)
    rows = [{"code": code, "events": passed.get(code, 0), "drops": dropped.get(code, 0),
             "total": passed.get(code, 0) + dropped.get(code, 0)}
            for code in set(passed) | set(dropped)]
    rows.sort(key=lambda x: (-x["total"], x["code"]))
    return {"ok": True, "period": period, "since": since,
            "events": {"total": int(row["n"] or 0), "audit": int(row["audit"] or 0),
                       "pipeline_v2": int(row["v2"] or 0)},
            "drops": {"total": sum(dropped.values()), "hosts": len(hosts),
                      "windows": windows},
            "reasons": rows}


def _table_exists(conn, name: str) -> bool:
    return bool(conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())


def _connectors(tenant: str | None) -> list[dict]:
    try:
        from . import dlp_connectors
        return dlp_connectors.list_connectors(tenant)
    except Exception:
        return []


def _dlp_detections(limit: int = 80, tenant: str | None = None) -> list[dict]:
    """Deteksi DLP/DSPM terbaru — filter rule_prefix di SQL sebelum LIMIT."""
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        rows = c.execute(
            "SELECT * FROM siem_detections WHERE "
            "(rule_id LIKE 'DLP-%%' OR rule_id LIKE 'DSPM-%%')%s "
            "ORDER BY id DESC LIMIT ?" % w,
            [*args, int(limit)]).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["evidence"] = json.loads(d.get("evidence_json") or "{}")
        except Exception:
            d["evidence"] = {}
        try:
            d["mitre"] = json.loads(d.get("mitre_json") or "[]")
        except Exception:
            d["mitre"] = []
        out.append(d)
    return out


def state(tenant: str | None = None) -> dict:
    from . import dspm, ueba
    dets = _dlp_detections(80, tenant)
    try:
        from . import soar
        pbs = [p for p in soar.list_playbooks() if "dlp" in (
            str(p.get("name") or "") + str(p.get("description") or "")).lower()]
        runs = soar.list_runs(limit=40, tenant=tenant, playbook_ids=[p["id"] for p in pbs])
    except Exception:
        pbs, runs = [], []
    return {
        "ok": True,
        "ts": time.time(),
        "mode": mode(),
        "stats": stats(tenant),
        "events": _events(80, tenant),
        "detections": dets,
        "suppressions": list_suppressions(tenant),
        "labels": labels(tenant=tenant),
        "actions": actions(60, tenant),
        "tokens": list_ingest_tokens(tenant),
        "connectors": _connectors(tenant),
        "settings": settings(),
        "playbooks": pbs,
        "runs": runs,
        "dspm": dspm.state(tenant),
        "ueba": ueba.state(tenant),
    }
